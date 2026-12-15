#include "core/DmaBackend.hpp"
#include "core/DmaInternal.hpp"
#include "common/CryptoUtil.hpp"
#include "common/StringUtil.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <unordered_set>

namespace szd {

namespace {

using namespace dma_detail;

struct SehCallReport {
    bool faulted = false;
    DWORD exceptionCode = 0;
    std::uintptr_t faultAddr = 0;
};

int CaptureSehFault(EXCEPTION_POINTERS* ep, SehCallReport* outReport) noexcept {
    if (outReport != nullptr && ep != nullptr && ep->ExceptionRecord != nullptr) {
        outReport->faulted = true;
        outReport->exceptionCode = ep->ExceptionRecord->ExceptionCode;
        outReport->faultAddr = reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

VmmHandle CallInitializeExGuarded(
    DmaVmmApi::FnInitializeEx fnEx,
    DmaVmmApi::FnInitialize fnBasic,
    DWORD argc,
    LPSTR argv[],
    LcConfigErrorInfo** ppErrInfo,
    SehCallReport& outReport
) noexcept {
    __try {
        if (fnEx != nullptr) return fnEx(argc, argv, ppErrInfo);
        return fnBasic(argc, argv);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return nullptr;
    }
}

BOOL CallPidGetGuarded(
    DmaVmmApi::FnPidGetFromName fn, VmmHandle h, LPCSTR name, PDWORD outPid, SehCallReport& outReport
) noexcept {
    __try {
        return fn(h, name, outPid);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return FALSE;
    }
}

ULONG64 CallGetModuleBaseGuarded(
    DmaVmmApi::FnProcessGetModuleBaseU fn, VmmHandle h, DWORD pid, LPCSTR name, SehCallReport& outReport
) noexcept {
    __try {
        return fn(h, pid, name);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return 0;
    }
}

BOOL CallMemReadExGuarded(
    DmaVmmApi::FnMemReadEx fn,
    VmmHandle h,
    DWORD pid,
    ULONG64 va,
    PBYTE pb,
    DWORD cb,
    PDWORD pcbRead,
    ULONG64 flags,
    SehCallReport& outReport
) noexcept {
    __try {
        return fn(h, pid, va, pb, cb, pcbRead, flags);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return FALSE;
    }
}

BOOL CallMapGetThreadGuarded(
    DmaVmmApi::FnMapGetThread fn, VmmHandle h, DWORD pid, void** ppThreadMap, SehCallReport& outReport
) noexcept {
    __try {
        return fn(h, pid, ppThreadMap);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return FALSE;
    }
}

BOOL CallMapGetVadGuarded(
    DmaVmmApi::FnMapGetVadU fn, VmmHandle h, DWORD pid, BOOL fId, void** ppVad, SehCallReport& outReport
) noexcept {
    __try {
        return fn(h, pid, fId, ppVad);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return FALSE;
    }
}

void CallMemFreeGuarded(DmaVmmApi::FnMemFree fn, void* ptr) noexcept {
    if (fn == nullptr || ptr == nullptr) return;
    __try {
        fn(ptr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

class ScopedCurrentDirectory {
public:
    explicit ScopedCurrentDirectory(const std::wstring& targetDir) noexcept {
        if (targetDir.empty()) return;
        wchar_t buf[MAX_PATH]{};
        const DWORD len = GetCurrentDirectoryW(MAX_PATH, buf);
        if (len > 0 && len < MAX_PATH) {
            prevDir_.assign(buf, len);
            changed_ = (SetCurrentDirectoryW(targetDir.c_str()) != FALSE);
        }
    }
    ~ScopedCurrentDirectory() {
        if (changed_ && !prevDir_.empty()) SetCurrentDirectoryW(prevDir_.c_str());
    }
    ScopedCurrentDirectory(const ScopedCurrentDirectory&) = delete;
    ScopedCurrentDirectory& operator=(const ScopedCurrentDirectory&) = delete;

private:
    std::wstring prevDir_;
    bool changed_ = false;
};

} // namespace

struct DmaBackend::Impl {
    mutable std::mutex mutex;
    DmaVmmApi api{};
    VmmHandle handle = nullptr;
    std::string deviceArg{ "fpga" };
    std::uint32_t pid = 0;
    std::string processPath;
    mutable std::vector<MemoryRegionInfo> cachedRegions;
    mutable std::uint32_t cachedRegionsPid = 0;

    bool ConnectSingle(std::string_view dev, std::string_view memmapPath, std::string& outError, bool verbose) {
        if (!LoadDmaApi(api, outError)) return false;
        if (handle != nullptr) {
            api.close(handle);
            handle = nullptr;
        }
        pid = 0;
        processPath.clear();
        cachedRegions.clear();
        cachedRegionsPid = 0;

        std::vector<std::string> storage;
        storage.emplace_back("");
        storage.emplace_back("-device");
        const auto toks = SplitWhitespace(dev);
        if (toks.empty()) storage.emplace_back("fpga");
        else for (const auto& t : toks) storage.push_back(t);
        if (!memmapPath.empty()) {
            storage.emplace_back("-memmap");
            storage.emplace_back(memmapPath);
        }
        if (verbose) {
            storage.emplace_back("-printf");
        }
        std::vector<LPSTR> argv;
        argv.reserve(storage.size() + 1);
        for (auto& s : storage) argv.push_back(s.data());
        argv.push_back(nullptr);

        LcConfigErrorInfo* errInfo = nullptr;
        SehCallReport seh{};
        {
            ScopedCurrentDirectory cwdGuard(api.runtimeDir);
            handle = CallInitializeExGuarded(
                api.initializeEx, api.initialize,
                static_cast<DWORD>(storage.size()), argv.data(), &errInfo, seh);
        }
        if (api.lcMemFree == nullptr) {
            if (HMODULE hLc = GetModuleHandleW(L"leechcore.dll"); hLc != nullptr) {
                api.lcMemFree = reinterpret_cast<DmaVmmApi::FnMemFree>(GetProcAddress(hLc, "LcMemFree"));
            }
        }
        std::string extErr;
        if (errInfo != nullptr) {
            if (errInfo->cwszUserText > 0 && errInfo->wszUserText[0] != L'\0') {
                extErr = WideToUtf8(errInfo->wszUserText);
            }
            if (api.lcMemFree != nullptr) CallMemFreeGuarded(api.lcMemFree, errInfo);
            else if (api.memFree != nullptr) CallMemFreeGuarded(api.memFree, errInfo);
            errInfo = nullptr;
        }
        if (seh.faulted) {
            outError = "VMMDLL_InitializeEx raised SEH 0x" + std::to_string(seh.exceptionCode);
            return false;
        }
        if (handle == nullptr) {
            outError = "'" + std::string(dev) + "' failed";
            if (!extErr.empty()) outError += ": " + extErr;
            return false;
        }
        deviceArg = toks.empty() ? std::string("fpga") : std::string(dev);
        outError.clear();
        return true;
    }

    bool ReadVfsText(std::string_view vfsPath, std::string& outText, std::size_t maxBytes) const {
        outText.clear();
        if (handle == nullptr || api.vfsReadU == nullptr || vfsPath.empty()) return false;
        const std::string pStr(vfsPath);
        constexpr DWORD kChunk = 65536;
        std::vector<BYTE> buf(kChunk);
        ULONG64 off = 0;
        while (off < maxBytes) {
            DWORD br = 0;
            const LONG nt = api.vfsReadU(handle, pStr.c_str(), buf.data(), kChunk, &br, off);
            if (br > 0) {
                const std::size_t take = (std::min<std::size_t>)(br, maxBytes - outText.size());
                outText.append(reinterpret_cast<const char*>(buf.data()), take);
                off += take;
            }
            if (nt != 0 || br < kChunk) break;
        }
        return !outText.empty();
    }

    std::string QueryProcessImagePath(std::uint32_t targetPid) const {
        if (handle == nullptr || targetPid == 0) return {};
        if (api.processGetInformationString != nullptr) {
            for (DWORD opt : { 2U /*USER_IMAGE*/, 1U /*KERNEL_IMAGE*/ }) {
                LPSTR s = api.processGetInformationString(handle, static_cast<DWORD>(targetPid), opt);
                if (s != nullptr) {
                    std::string res = s;
                    if (api.memFree != nullptr) CallMemFreeGuarded(api.memFree, s);
                    if (!res.empty()) return res;
                }
            }
        }
        std::string cmd;
        char pbuf[96]{};
        std::snprintf(pbuf, sizeof(pbuf), "\\pid\\%u\\win-cmdline.txt", targetPid);
        if (!ReadVfsText(pbuf, cmd, 8192)) {
            std::snprintf(pbuf, sizeof(pbuf), "\\pid\\%u\\win\\cmdline.txt", targetPid);
            (void)ReadVfsText(pbuf, cmd, 8192);
        }
        while (!cmd.empty() && (cmd.back() == '\r' || cmd.back() == '\n' || cmd.back() == ' ')) {
            cmd.pop_back();
        }
        return cmd;
    }
};

DmaBackend::~DmaBackend() {
    Disconnect();
    delete impl_;
    impl_ = nullptr;
}

bool DmaBackend::Connect(std::string_view deviceArg, std::string& outError, bool verbose, std::string_view memmapPath) {
    if (impl_ == nullptr) impl_ = new Impl();
    std::scoped_lock lock(impl_->mutex);
    const std::vector<std::string> candidates = BuildDmaProbeCandidates(deviceArg);
    if (candidates.size() == 1) {
        if (impl_->ConnectSingle(candidates.front(), memmapPath, outError, verbose)) {
            return true;
        }
        outError = "VMMDLL_Initialize failed (" + outError +
                   "; check DMA USB3/PCIe link, FTD3XX/FTD2XX driver, Target PC VT-d/IOMMU, or try --memmap).";
        return false;
    }

    std::vector<std::string> errors;
    errors.reserve(candidates.size());
    for (std::size_t idx = 0; idx < candidates.size(); ++idx) {
        const std::string& preset = candidates[idx];
        if (verbose && idx > 0) {
            std::printf("[dma] Auto-probe fallback -> trying '%s'...\n", preset.c_str());
        }
        std::string err;
        if (impl_->ConnectSingle(preset, memmapPath, err, verbose)) {
            outError.clear();
            return true;
        }
        errors.push_back(std::move(err));
        if (!impl_->api.IsLoaded()) {
            // Runtime DLL loading itself failed; probing more device strings will not help.
            outError = errors.front();
            return false;
        }
    }

    std::string summary = "All DMA presets failed (" + std::to_string(errors.size()) + "): ";
    const std::size_t showN = (std::min<std::size_t>)(errors.size(), 4);
    for (std::size_t i = 0; i < showN; ++i) {
        if (i > 0) summary += "; ";
        summary += errors[i];
    }
    summary += ". Check DMA board USB3/PCIe link, FTD3XX/FTD2XX driver, Target PC power/VT-d/IOMMU, or try --memmap.";
    outError = std::move(summary);
    return false;
}

void DmaBackend::Disconnect() noexcept {
    if (impl_ == nullptr) return;
    std::scoped_lock lock(impl_->mutex);
    if (impl_->handle != nullptr && impl_->api.close != nullptr) {
        impl_->api.close(impl_->handle);
        impl_->handle = nullptr;
    }
    impl_->pid = 0;
    impl_->processPath.clear();
    impl_->cachedRegions.clear();
    impl_->cachedRegionsPid = 0;
    impl_->api.Unload();
}

bool DmaBackend::IsConnected() const noexcept {
    if (impl_ == nullptr) return false;
    std::scoped_lock lock(impl_->mutex);
    return impl_->handle != nullptr && impl_->api.IsLoaded();
}

std::string DmaBackend::ActiveDeviceArg() const {
    if (impl_ == nullptr) return {};
    std::scoped_lock lock(impl_->mutex);
    return impl_->deviceArg;
}

std::string DmaBackend::RuntimeSourceLabel() const {
    if (impl_ == nullptr) return {};
    std::scoped_lock lock(impl_->mutex);
    return impl_->api.sourceLabel;
}

bool DmaBackend::AttachByPid(std::uint32_t pid, std::string& outError) {
    if (impl_ == nullptr) {
        outError = "DMA device not initialized.";
        return false;
    }
    std::scoped_lock lock(impl_->mutex);
    if (impl_->handle == nullptr || !impl_->api.IsLoaded()) {
        outError = "DMA device is not connected.";
        return false;
    }
    impl_->pid = pid;
    impl_->cachedRegions.clear();
    impl_->cachedRegionsPid = 0;
    impl_->processPath = impl_->QueryProcessImagePath(pid);

    SehCallReport seh{};
    const ULONG64 ntdllBase = CallGetModuleBaseGuarded(
        impl_->api.processGetModuleBaseU, impl_->handle, pid, "ntdll.dll", seh);
    if (ntdllBase == 0) {
        impl_->pid = 0;
        impl_->processPath.clear();
        outError = "PID " + std::to_string(pid) + " is not accessible over DMA (ntdll.dll base == 0).";
        return false;
    }
    outError.clear();
    return true;
}

bool DmaBackend::AttachByName(std::string_view processName, std::string& outError) {
    if (impl_ == nullptr) {
        outError = "DMA device not initialized.";
        return false;
    }
    DWORD pid = 0;
    {
        std::scoped_lock lock(impl_->mutex);
        if (impl_->handle == nullptr || !impl_->api.IsLoaded()) {
            outError = "DMA device is not connected.";
            return false;
        }
        const std::string nameStr(processName);
        SehCallReport seh{};
        BOOL ok = CallPidGetGuarded(impl_->api.pidGetFromName, impl_->handle, nameStr.c_str(), &pid, seh);
        if ((ok == FALSE || pid == 0) && impl_->api.configSet != nullptr) {
            (void)impl_->api.configSet(impl_->handle, static_cast<ULONG64>(kVmmOptRefreshAll), 0ULL);
            ok = CallPidGetGuarded(impl_->api.pidGetFromName, impl_->handle, nameStr.c_str(), &pid, seh);
        }
        if (ok == FALSE || pid == 0) {
            outError = "Process '" + nameStr + "' not found over DMA.";
            return false;
        }
    }
    return AttachByPid(static_cast<std::uint32_t>(pid), outError);
}

bool DmaBackend::AttachAutoStalzone(std::string& outError) {
    if (AttachByName("stalzonew.exe", outError)) return true;
    if (AttachByName("stalzone.exe", outError)) return true;
    if (AttachByName("stalzoner.exe", outError)) return true;

    std::vector<DWORD> pids;
    {
        std::scoped_lock lock(impl_->mutex);
        if (impl_->handle == nullptr || !impl_->api.IsLoaded()) {
            outError = "DMA device is not connected.";
            return false;
        }
        if (impl_->api.pidList != nullptr) {
            SIZE_T count = 0;
            if (impl_->api.pidList(impl_->handle, nullptr, &count) != FALSE && count > 0 && count < 65536) {
                pids.resize(count);
                if (impl_->api.pidList(impl_->handle, pids.data(), &count) != FALSE) {
                    pids.resize(count);
                } else {
                    pids.clear();
                }
            }
        }
    }

    for (const char* fallbackName : { "javaw.exe", "java.exe" }) {
        std::string tmpErr;
        if (AttachByName(fallbackName, tmpErr)) {
            if (FindModule("jvm.dll").has_value()) {
                outError.clear();
                return true;
            }
            DetachProcess();
        }
    }

    for (DWORD candPid : pids) {
        if (candPid <= 4) continue;
        std::string name;
        {
            std::scoped_lock lock(impl_->mutex);
            char nb[64]{};
            std::snprintf(nb, sizeof(nb), "\\pid\\%u\\name.txt", static_cast<unsigned>(candPid));
            (void)impl_->ReadVfsText(nb, name, 256);
        }
        name = ToLowerAscii(name);
        if (name.find("stalzone") == std::string::npos && name.find("java") == std::string::npos) continue;
        std::string tmpErr;
        if (AttachByPid(static_cast<std::uint32_t>(candPid), tmpErr)) {
            if (FindModule("jvm.dll").has_value() || name.find("stalzone") != std::string::npos) {
                outError.clear();
                return true;
            }
            DetachProcess();
        }
    }

    outError = "STALZONE process ('stalzonew.exe' / 'stalzone.exe' / 'stalzoner.exe') not found on Target PC over DMA.";
    return false;
}

void DmaBackend::DetachProcess() noexcept {
    if (impl_ == nullptr) return;
    std::scoped_lock lock(impl_->mutex);
    impl_->pid = 0;
    impl_->processPath.clear();
    impl_->cachedRegions.clear();
    impl_->cachedRegionsPid = 0;
}

void DmaBackend::RefreshCaches() noexcept {
    if (impl_ == nullptr) return;
    std::scoped_lock lock(impl_->mutex);
    impl_->cachedRegions.clear();
    impl_->cachedRegionsPid = 0;
    if (impl_->handle != nullptr && impl_->api.configSet != nullptr) {
        (void)impl_->api.configSet(impl_->handle, static_cast<ULONG64>(kVmmOptRefreshAll), 0ULL);
    }
}

bool DmaBackend::IsAttached() const noexcept {
    if (impl_ == nullptr) return false;
    std::scoped_lock lock(impl_->mutex);
    return impl_->handle != nullptr && impl_->api.IsLoaded() && impl_->pid != 0;
}

std::uint32_t DmaBackend::Pid() const noexcept {
    if (impl_ == nullptr) return 0;
    std::scoped_lock lock(impl_->mutex);
    return impl_->pid;
}

std::string DmaBackend::ProcessPath() const {
    if (impl_ == nullptr) return {};
    std::scoped_lock lock(impl_->mutex);
    return impl_->processPath;
}

std::string DmaBackend::ReadCommandLine() const {
    if (impl_ == nullptr) return {};
    std::scoped_lock lock(impl_->mutex);
    if (impl_->handle == nullptr || !impl_->api.IsLoaded() || impl_->pid == 0) return {};
    std::string cmd;
    char pbuf[96]{};
    std::snprintf(pbuf, sizeof(pbuf), "\\pid\\%u\\win-cmdline.txt", impl_->pid);
    if (!impl_->ReadVfsText(pbuf, cmd, 8192)) {
        std::snprintf(pbuf, sizeof(pbuf), "\\pid\\%u\\win\\cmdline.txt", impl_->pid);
        (void)impl_->ReadVfsText(pbuf, cmd, 8192);
    }
    while (!cmd.empty() && (cmd.back() == '\r' || cmd.back() == '\n' || cmd.back() == ' ')) {
        cmd.pop_back();
    }
    return cmd;
}

bool DmaBackend::ReadRaw(std::uintptr_t va, void* outBuf, std::size_t size, bool noCache) const {
    if (impl_ == nullptr || va < 0x10000ULL || va > 0x00007FFFFFFFFFFFULL || outBuf == nullptr || size == 0) {
        return false;
    }
    std::scoped_lock lock(impl_->mutex);
    if (impl_->handle == nullptr || !impl_->api.IsLoaded() || impl_->pid == 0) return false;

    auto* dst = static_cast<std::uint8_t*>(outBuf);
    constexpr std::size_t kMaxChunk = 1024ULL * 1024ULL;
    const ULONG64 flags = noCache ? kVmmFlagNoCache : 0ULL;

    std::size_t offset = 0;
    while (offset < size) {
        const std::size_t chunk = (std::min)(size - offset, kMaxChunk);
        DWORD br = 0;
        SehCallReport seh{};
        const BOOL ok = CallMemReadExGuarded(
            impl_->api.memReadEx,
            impl_->handle,
            static_cast<DWORD>(impl_->pid),
            static_cast<ULONG64>(va + offset),
            dst + offset,
            static_cast<DWORD>(chunk),
            &br,
            flags,
            seh
        );
        if (seh.faulted || ok == FALSE || br != static_cast<DWORD>(chunk)) {
            return false;
        }
        offset += chunk;
    }
    return true;
}

void DmaBackend::ReadPagesScatter(
    const std::vector<std::uintptr_t>& pageBases,
    std::vector<std::vector<std::uint8_t>>& outPages,
    std::vector<bool>& outValid,
    bool noCache
) const {
    const std::size_t n = pageBases.size();
    outPages.assign(n, std::vector<std::uint8_t>(4096));
    outValid.assign(n, false);
    if (n == 0 || impl_ == nullptr) return;

    std::scoped_lock lock(impl_->mutex);
    if (impl_->handle == nullptr || !impl_->api.IsLoaded() || impl_->pid == 0) return;

    if (!impl_->api.HasScatter()) {
        const ULONG64 flags = noCache ? kVmmFlagNoCache : 0ULL;
        for (std::size_t i = 0; i < n; ++i) {
            DWORD br = 0;
            SehCallReport seh{};
            if (CallMemReadExGuarded(
                    impl_->api.memReadEx, impl_->handle, impl_->pid,
                    static_cast<ULONG64>(pageBases[i]), outPages[i].data(), 4096, &br, flags, seh) != FALSE &&
                !seh.faulted && br == 4096) {
                outValid[i] = true;
            }
        }
        return;
    }

    const DWORD flags = static_cast<DWORD>(noCache ? kVmmFlagNoCache : 0ULL);
    VmmScatterHandle hScatter = impl_->api.scatterInitialize(impl_->handle, static_cast<DWORD>(impl_->pid), flags);
    if (hScatter == nullptr) return;

    constexpr std::size_t kBatchSize = 512;
    std::vector<DWORD> bytesRead(kBatchSize, 0);
    for (std::size_t base = 0; base < n; base += kBatchSize) {
        const std::size_t cnt = (std::min)(kBatchSize, n - base);
        if (base != 0) {
            impl_->api.scatterClear(hScatter, static_cast<DWORD>(impl_->pid), flags);
        }
        std::fill(bytesRead.begin(), bytesRead.begin() + cnt, 0);
        for (std::size_t i = 0; i < cnt; ++i) {
            impl_->api.scatterPrepareEx(
                hScatter, static_cast<ULONG64>(pageBases[base + i]), 4096, outPages[base + i].data(), &bytesRead[i]);
        }
        if (impl_->api.scatterExecuteRead(hScatter) != FALSE) {
            for (std::size_t i = 0; i < cnt; ++i) {
                if (bytesRead[i] == 4096) outValid[base + i] = true;
            }
        }
    }
    impl_->api.scatterCloseHandle(hScatter);
}

std::optional<RemoteModuleInfo> DmaBackend::FindModule(std::string_view moduleName) const {
    if (impl_ == nullptr || moduleName.empty()) return std::nullopt;
    ULONG64 base = 0;
    std::string modNameStr(moduleName);
    {
        std::scoped_lock lock(impl_->mutex);
        if (impl_->handle == nullptr || !impl_->api.IsLoaded() || impl_->pid == 0) return std::nullopt;
        SehCallReport seh{};
        base = CallGetModuleBaseGuarded(
            impl_->api.processGetModuleBaseU, impl_->handle, impl_->pid, modNameStr.c_str(), seh);
    }
    if (base == 0) return std::nullopt;

    IMAGE_DOS_HEADER dos{};
    if (!ReadRaw(static_cast<std::uintptr_t>(base), &dos, sizeof(dos), false) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return std::nullopt;
    }
    const std::uintptr_t ntVa = static_cast<std::uintptr_t>(base) + static_cast<std::uintptr_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadRaw(ntVa, &nt, sizeof(nt), false) || nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.SizeOfImage == 0) {
        return std::nullopt;
    }

    RemoteModuleInfo info{};
    info.name = modNameStr;
    info.base = static_cast<std::uintptr_t>(base);
    info.imageSize = static_cast<std::size_t>(nt.OptionalHeader.SizeOfImage);
    info.timeDateStamp = nt.FileHeader.TimeDateStamp;

    const std::uintptr_t secVa = ntVa + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const WORD nSec = (std::min<WORD>)(nt.FileHeader.NumberOfSections, 64);
    std::vector<IMAGE_SECTION_HEADER> secs(nSec);
    if (nSec > 0 && ReadRaw(secVa, secs.data(), nSec * sizeof(IMAGE_SECTION_HEADER), false)) {
        for (const auto& sec : secs) {
            char sname[9]{};
            std::memcpy(sname, sec.Name, 8);
            const std::uintptr_t start = info.base + sec.VirtualAddress;
            const std::uintptr_t end = start + sec.Misc.VirtualSize;
            if (std::string_view(sname) == ".rdata") {
                info.rdataStart = start;
                info.rdataEnd = end;
            } else if (std::string_view(sname) == ".text") {
                info.textStart = start;
                info.textEnd = end;
            }
        }
    }
    return info;
}

std::vector<RemoteModuleInfo> DmaBackend::EnumerateModules() const {
    std::vector<RemoteModuleInfo> out;
    if (impl_ == nullptr) return out;
    std::uint32_t pid = 0;
    std::string modText;
    {
        std::scoped_lock lock(impl_->mutex);
        if (impl_->handle == nullptr || !impl_->api.IsLoaded() || impl_->pid == 0) return out;
        pid = impl_->pid;
        char mbuf[96]{};
        for (const char* fmt : {
                "\\pid\\%u\\modules\\modules.txt",
                "pid\\%u\\modules\\modules.txt",
                "\\pid\\%u\\win\\modules\\modules.txt" }) {
            std::snprintf(mbuf, sizeof(mbuf), fmt, pid);
            if (impl_->ReadVfsText(mbuf, modText, 2ULL * 1024ULL * 1024ULL)) break;
        }
    }

    std::unordered_set<std::string> seenNames;
    if (!modText.empty()) {
        std::size_t pos = 0;
        while (pos < modText.size()) {
            std::size_t nl = modText.find('\n', pos);
            if (nl == std::string_view::npos) nl = modText.size();
            const std::string_view line = TrimAscii(std::string_view(modText).substr(pos, nl - pos));
            pos = nl + 1;
            if (line.empty() || line.front() == '#' || line.front() == '-') continue;
            const auto toks = SplitWhitespace(line);
            if (toks.size() < 3) continue;

            std::uintptr_t base = 0;
            std::size_t imgSize = 0;
            std::string modName;
            std::string fullPath;
            for (std::size_t ti = 0; ti < toks.size(); ++ti) {
                std::uint64_t val = 0;
                if (base == 0 && toks[ti].size() >= 6 && ParseHexU64(toks[ti], val) && val >= 0x10000ULL) {
                    base = static_cast<std::uintptr_t>(val);
                    continue;
                }
                if (base != 0 && imgSize == 0 && toks[ti] != "+" && toks[ti] != "-" && ParseHexU64(toks[ti], val)) {
                    if (val > 0 && val <= 0x20000000ULL) {
                        imgSize = static_cast<std::size_t>(val);
                        continue;
                    }
                }
                const std::string lowTok = ToLowerAscii(toks[ti]);
                if (modName.empty() &&
                    (lowTok.ends_with(".dll") || lowTok.ends_with(".exe") || lowTok.ends_with(".sys"))) {
                    modName = toks[ti];
                } else if (!modName.empty() && fullPath.empty() &&
                           (toks[ti].find('\\') != std::string::npos || toks[ti].find('/') != std::string::npos)) {
                    fullPath = toks[ti];
                }
            }
            if (base != 0 && !modName.empty()) {
                const std::string key = ToLowerAscii(modName);
                if (seenNames.insert(key).second) {
                    RemoteModuleInfo info{};
                    info.name = std::move(modName);
                    info.fullPath = std::move(fullPath);
                    info.base = base;
                    info.imageSize = imgSize;
                    out.push_back(std::move(info));
                }
            }
        }
    }

    // Ensure critical JVM & graphics runtime modules are probed directly even if VFS text differs.
    static constexpr const char* kProbeModules[] = {
        "ntdll.dll", "jvm.dll",
        "d3d12.dll", "d3d12core.dll", "d3d11.dll", "dxgi.dll",
        "dxcompiler.dll", "dxil.dll", "vulkan-1.dll", "opengl32.dll",
        "glfw3_64.dll", "lwjgl_opengl.dll", "lwjgl_vulkan.dll"
    };
    for (const char* name : kProbeModules) {
        const std::string key = ToLowerAscii(name);
        if (seenNames.count(key)) continue;
        if (auto m = FindModule(name)) {
            seenNames.insert(key);
            out.push_back(std::move(*m));
        }
    }
    return out;
}

std::vector<MemoryRegionInfo> DmaBackend::QueryRegions(std::uintptr_t minVa, std::uintptr_t maxVa) const {
    std::vector<MemoryRegionInfo> out;
    if (impl_ == nullptr) return out;
    std::scoped_lock lock(impl_->mutex);
    if (impl_->handle == nullptr || !impl_->api.IsLoaded() || impl_->pid == 0) return out;

    if (impl_->cachedRegionsPid == impl_->pid && !impl_->cachedRegions.empty()) {
        for (const auto& r : impl_->cachedRegions) {
            if (r.End() > minVa && r.base < maxVa) out.push_back(r);
        }
        return out;
    }

    std::vector<VadSpan> vads;
    if (impl_->api.mapGetVadU != nullptr && impl_->api.memFree != nullptr) {
        void* rawVad = nullptr;
        SehCallReport seh{};
        if (CallMapGetVadGuarded(impl_->api.mapGetVadU, impl_->handle, impl_->pid, TRUE, &rawVad, seh) != FALSE &&
            !seh.faulted && rawVad != nullptr) {
            vads = ParseVadEntriesBuffer(static_cast<const std::uint8_t*>(rawVad), true);
            CallMemFreeGuarded(impl_->api.memFree, rawVad);
        }
    }

    std::string pteText;
    char pbuf[64]{};
    std::snprintf(pbuf, sizeof(pbuf), "\\pid\\%u\\memmap\\pte.txt", impl_->pid);
    if (!impl_->ReadVfsText(pbuf, pteText, 8ULL * 1024ULL * 1024ULL)) {
        std::snprintf(pbuf, sizeof(pbuf), "pid\\%u\\memmap\\pte.txt", impl_->pid);
        (void)impl_->ReadVfsText(pbuf, pteText, 8ULL * 1024ULL * 1024ULL);
    }

    impl_->cachedRegions = BuildMergedRegions(std::move(vads), ParsePteText(pteText));
    impl_->cachedRegionsPid = impl_->pid;
    for (const auto& r : impl_->cachedRegions) {
        if (r.End() > minVa && r.base < maxVa) out.push_back(r);
    }
    return out;
}

std::optional<MemoryRegionInfo> DmaBackend::QueryRegionAt(std::uintptr_t va) const {
    const auto all = QueryRegions(va, va + 4096ULL);
    for (const auto& r : all) {
        if (va >= r.base && va < r.End()) return r;
    }
    return std::nullopt;
}

std::vector<std::uintptr_t> DmaBackend::EnumerateThreadTebs() const {
    std::vector<std::uintptr_t> candidateTebs;
    std::uint32_t pid = 0;
    {
        if (impl_ == nullptr) return {};
        std::scoped_lock lock(impl_->mutex);
        if (impl_->handle == nullptr || !impl_->api.IsLoaded() || impl_->pid == 0) return {};
        pid = impl_->pid;

        std::unordered_set<std::uintptr_t> seen;
        auto pushCand = [&](std::uint64_t val) {
            if (candidateTebs.size() >= 4096) return;
            if (val >= 0x10000ULL && val < 0x00007FFFFFFFFFFFULL && (val & 0xFFFULL) == 0ULL) {
                const std::uintptr_t va = static_cast<std::uintptr_t>(val);
                if (seen.insert(va).second) candidateTebs.push_back(va);
            }
        };

        if (impl_->api.mapGetThread != nullptr && impl_->api.memFree != nullptr) {
            void* rawThr = nullptr;
            SehCallReport seh{};
            if (CallMapGetThreadGuarded(impl_->api.mapGetThread, impl_->handle, pid, &rawThr, seh) != FALSE &&
                !seh.faulted && rawThr != nullptr) {
                const auto* basePtr = static_cast<const std::uint8_t*>(rawThr);
                std::uint32_t dwVer = 0, cMap = 0;
                std::memcpy(&dwVer, basePtr + 0x00, 4);
                std::memcpy(&cMap, basePtr + 0x24, 4);
                if (dwVer == 4U && cMap > 0 && cMap <= 65536U) {
                    const std::uint8_t* entries = basePtr + 0x28;
                    for (std::uint32_t i = 0; i < cMap; ++i) {
                        const std::uint8_t* e = entries + static_cast<std::size_t>(i) * 0xC0;
                        std::uint64_t vaTeb = 0;
                        std::memcpy(&vaTeb, e + 0x18, 8);
                        pushCand(vaTeb);
                    }
                }
                CallMemFreeGuarded(impl_->api.memFree, rawThr);
            }
        }

        std::string thrText;
        char tbuf[64]{};
        for (const char* fmt : {
                "\\pid\\%u\\threads\\threads.txt",
                "pid\\%u\\threads\\threads.txt",
                "\\pid\\%u\\win\\threads\\threads.txt" }) {
            std::snprintf(tbuf, sizeof(tbuf), fmt, pid);
            if (impl_->ReadVfsText(tbuf, thrText, 2ULL * 1024ULL * 1024ULL)) break;
        }
        if (!thrText.empty()) {
            ParseThreadsTextTebs(thrText, candidateTebs, seen);
        }

        if (candidateTebs.empty() && impl_->api.mapGetVadU != nullptr && impl_->api.memFree != nullptr) {
            void* rawVad = nullptr;
            SehCallReport seh{};
            if (CallMapGetVadGuarded(impl_->api.mapGetVadU, impl_->handle, pid, FALSE, &rawVad, seh) != FALSE &&
                !seh.faulted && rawVad != nullptr) {
                const auto* basePtr = static_cast<const std::uint8_t*>(rawVad);
                std::uint32_t dwVer = 0, cMap = 0;
                std::memcpy(&dwVer, basePtr + 0x00, 4);
                std::memcpy(&cMap, basePtr + 0x24, 4);
                if (dwVer == 6U && cMap > 0 && cMap <= 250000U) {
                    const std::uint8_t* entries = basePtr + 0x28;
                    for (std::uint32_t i = 0; i < cMap; ++i) {
                        const std::uint8_t* e = entries + static_cast<std::size_t>(i) * 0x60;
                        std::uint64_t vs = 0, ve = 0;
                        std::uint32_t dw0 = 0;
                        std::memcpy(&vs, e + 0x00, 8);
                        std::memcpy(&ve, e + 0x08, 8);
                        std::memcpy(&dw0, e + 0x18, 4);
                        const std::uint64_t span = (ve >= vs) ? ((ve - vs) + 1ULL) : 0ULL;
                        const bool fPriv = (dw0 & (1U << 11)) != 0;
                        const bool fTeb = (dw0 & (1U << 12)) != 0;
                        const std::uint32_t prot = (dw0 >> 3) & 7U;
                        if (vs >= 0x10000ULL && (fTeb || (fPriv && (prot == 4U || prot == 6U))) &&
                            span >= 0x1000ULL && span <= 0x200000ULL) {
                            for (std::uint64_t p = vs; p <= ve && (p - vs) < 0x40000ULL; p += 0x1000ULL) {
                                pushCand(p);
                            }
                        }
                    }
                }
                CallMemFreeGuarded(impl_->api.memFree, rawVad);
            }
        }
    }

    if (candidateTebs.empty()) return {};

    std::vector<std::vector<std::uint8_t>> pages;
    std::vector<bool> valid;
    ReadPagesScatter(candidateTebs, pages, valid, false);
    std::size_t scatterValidCount = 0;
    for (bool v : valid) {
        if (v) ++scatterValidCount;
    }
    if (scatterValidCount == 0) {
        const std::size_t fallbackCap = (std::min<std::size_t>)(candidateTebs.size(), 512);
        for (std::size_t i = 0; i < fallbackCap; ++i) {
            if (ReadRaw(candidateTebs[i], pages[i].data(), 0x68, false)) {
                valid[i] = true;
            }
        }
    }

    std::vector<std::uintptr_t> verifiedTlsFirst;
    std::vector<std::uintptr_t> verifiedRest;
    for (std::size_t i = 0; i < candidateTebs.size(); ++i) {
        if (!valid[i] || pages[i].size() < 0x68) continue;
        std::uint64_t selfPtr = 0, tlsPtr = 0;
        std::uint32_t tebPid = 0;
        std::memcpy(&selfPtr, pages[i].data() + 0x30, 8);
        std::memcpy(&tebPid, pages[i].data() + 0x40, 4);
        std::memcpy(&tlsPtr, pages[i].data() + 0x58, 8);
        if (selfPtr == candidateTebs[i] && tebPid == pid) {
            if (tlsPtr != 0) verifiedTlsFirst.push_back(candidateTebs[i]);
            else verifiedRest.push_back(candidateTebs[i]);
        }
    }
    verifiedTlsFirst.insert(verifiedTlsFirst.end(), verifiedRest.begin(), verifiedRest.end());
    return verifiedTlsFirst;
}

std::string DmaBackend::ComputeModuleDigestSha256(const RemoteModuleInfo& mod) const {
    if (mod.base == 0) return {};
    IMAGE_DOS_HEADER dos{};
    if (!ReadRaw(mod.base, &dos, sizeof(dos), false) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return {};
    }
    const std::uintptr_t ntVa = mod.base + static_cast<std::uintptr_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadRaw(ntVa, &nt, sizeof(nt), false) || nt.Signature != IMAGE_NT_SIGNATURE) {
        return {};
    }
    std::vector<std::uint8_t> fingerprint;
    auto pushVal = [&](const void* p, std::size_t sz) {
        const auto* b = static_cast<const std::uint8_t*>(p);
        fingerprint.insert(fingerprint.end(), b, b + sz);
    };
    const char tag[] = "SZDMA-PE-ID-V1";
    pushVal(tag, sizeof(tag));
    pushVal(&nt.FileHeader.Machine, sizeof(nt.FileHeader.Machine));
    pushVal(&nt.FileHeader.NumberOfSections, sizeof(nt.FileHeader.NumberOfSections));
    pushVal(&nt.FileHeader.TimeDateStamp, sizeof(nt.FileHeader.TimeDateStamp));
    pushVal(&nt.OptionalHeader.SizeOfCode, sizeof(nt.OptionalHeader.SizeOfCode));
    pushVal(&nt.OptionalHeader.AddressOfEntryPoint, sizeof(nt.OptionalHeader.AddressOfEntryPoint));
    pushVal(&nt.OptionalHeader.SizeOfImage, sizeof(nt.OptionalHeader.SizeOfImage));
    pushVal(&nt.OptionalHeader.CheckSum, sizeof(nt.OptionalHeader.CheckSum));

    const WORD nSec = (std::min<WORD>)(nt.FileHeader.NumberOfSections, 64);
    const std::uintptr_t secVa = ntVa + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    std::vector<IMAGE_SECTION_HEADER> secs(nSec);
    if (nSec > 0 && ReadRaw(secVa, secs.data(), nSec * sizeof(IMAGE_SECTION_HEADER), false)) {
        pushVal(secs.data(), secs.size() * sizeof(IMAGE_SECTION_HEADER));
    }
    return ComputeSha256Hex(fingerprint);
}

bool IsDmaRuntimeAvailable() noexcept {
    return dma_detail::HasDmaRuntimeResourcesOrFiles();
}

} // namespace szd
