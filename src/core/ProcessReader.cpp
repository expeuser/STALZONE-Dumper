#include "core/ProcessReader.hpp"
#include "core/DmaBackend.hpp"
#include "common/CryptoUtil.hpp"
#include "common/StringUtil.hpp"

#include <TlHelp32.h>
#include <Psapi.h>
#include <algorithm>
#include <cctype>
#include <vector>

namespace szd {

namespace {

[[nodiscard]] bool IsValidUserPtr(std::uintptr_t va) noexcept {
    return va >= 0x10000ULL && va <= 0x00007FFFFFFFFFFFULL;
}

} // namespace

ProcessReader::ProcessReader() noexcept = default;

ProcessReader::ProcessReader(std::shared_ptr<IMemoryAccessor> customAccessor) noexcept {
    SetCustomAccessor(std::move(customAccessor));
}

ProcessReader::~ProcessReader() {
    Detach();
    DisableDmaMode();
    custom_.reset();
}

void ProcessReader::SetCustomAccessor(std::shared_ptr<IMemoryAccessor> customAccessor) noexcept {
    Detach();
    DisableDmaMode();
    custom_ = std::move(customAccessor);
    mode_ = custom_ ? AccessMode::Custom : AccessMode::LocalRpm;
}

void ProcessReader::ClearCustomAccessor() noexcept {
    ClearPageCache();
    custom_.reset();
    if (mode_ == AccessMode::Custom) {
        mode_ = AccessMode::LocalRpm;
    }
}

bool ProcessReader::EnableDmaMode(std::string_view deviceArg, std::string& outError, bool verbose, std::string_view memmapPath) {
    ClearCustomAccessor();
    Detach();
    if (!dma_) dma_ = std::make_unique<DmaBackend>();
    if (!dma_->Connect(deviceArg, outError, verbose, memmapPath)) {
        dma_.reset();
        mode_ = AccessMode::LocalRpm;
        return false;
    }
    mode_ = AccessMode::DmaFpga;
    outError.clear();
    return true;
}

void ProcessReader::DisableDmaMode() noexcept {
    Detach();
    if (dma_) {
        dma_->Disconnect();
        dma_.reset();
    }
    if (mode_ == AccessMode::DmaFpga) {
        mode_ = AccessMode::LocalRpm;
    }
}

std::string ProcessReader::DmaDeviceArg() const {
    return dma_ ? dma_->ActiveDeviceArg() : std::string{};
}

std::string ProcessReader::ModeLabel() const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->ModeLabel() : std::string("Custom (Mock)");
    }
    if (mode_ == AccessMode::DmaFpga) {
        const std::string dev = DmaDeviceArg();
        return "DMA (" + (dev.empty() ? std::string("fpga") : dev) + ")";
    }
    return "RPM (Local PC)";
}

bool ProcessReader::IsAttached() const noexcept {
    if (mode_ == AccessMode::Custom) {
        return custom_ != nullptr && custom_->IsAttached();
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ != nullptr && dma_->IsAttached();
    }
    return process_.IsValid() && pid_ != 0;
}

std::uint32_t ProcessReader::Pid() const noexcept {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->Pid() : 0;
    }
    return (mode_ == AccessMode::DmaFpga && dma_) ? dma_->Pid() : pid_;
}

std::string ProcessReader::ProcessPath() const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->ProcessPath() : std::string{};
    }
    return (mode_ == AccessMode::DmaFpga && dma_) ? dma_->ProcessPath() : processPath_;
}

bool ProcessReader::AttachByName(std::string_view processName, std::string& outError) {
    if (mode_ == AccessMode::Custom) {
        ClearPageCache();
        if (custom_ && custom_->IsAttached()) {
            outError.clear();
            return true;
        }
        outError = "Custom memory accessor is not attached.";
        return false;
    }
    if (mode_ == AccessMode::DmaFpga) {
        ClearPageCache();
        if (!dma_) {
            outError = "DMA backend is not connected.";
            return false;
        }
        return dma_->AttachByName(processName, outError);
    }
    Detach();
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.IsValid()) {
        outError = "CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) failed (" +
                   FormatWin32ErrorMessage(GetLastError()) + ").";
        return false;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snap.Get(), &entry)) {
        outError = "Process32FirstW failed (" + FormatWin32ErrorMessage(GetLastError()) + ").";
        return false;
    }

    std::uint32_t firstFailedPid = 0;
    std::string firstAttachErr;
    do {
        const std::string exeName = WideToUtf8(entry.szExeFile);
        if (EqualsIgnoreCaseAscii(exeName, processName)) {
            std::string tmpErr;
            if (AttachByPid(entry.th32ProcessID, tmpErr)) {
                outError.clear();
                return true;
            }
            if (firstFailedPid == 0) {
                firstFailedPid = entry.th32ProcessID;
                firstAttachErr = tmpErr;
            }
        }
    } while (Process32NextW(snap.Get(), &entry));

    if (firstFailedPid == 0) {
        outError = "Target process '" + std::string(processName) + "' is not running.";
        return false;
    }
    outError = firstAttachErr;
    return false;
}

bool ProcessReader::AttachAutoStalzone(std::string& outError) {
    if (mode_ == AccessMode::Custom) {
        ClearPageCache();
        if (custom_ && custom_->IsAttached()) {
            outError.clear();
            return true;
        }
        outError = "Custom memory accessor is not attached.";
        return false;
    }
    if (mode_ == AccessMode::DmaFpga) {
        ClearPageCache();
        if (!dma_) {
            outError = "DMA backend is not connected.";
            return false;
        }
        return dma_->AttachAutoStalzone(outError);
    }

    std::string primaryErr;
    if (AttachByName("stalzonew.exe", primaryErr)) {
        outError.clear();
        return true;
    }
    std::string secondaryErr;
    if (AttachByName("stalzone.exe", secondaryErr)) {
        outError.clear();
        return true;
    }
    std::string tertiaryErr;
    if (AttachByName("stalzoner.exe", tertiaryErr)) {
        outError.clear();
        return true;
    }

    // Preserve real OpenProcess errors (e.g. ERROR_ACCESS_DENIED when game is elevated or protected by AC).
    std::string diagnosticErr;
    auto recordIfSpecific = [&](const std::string& candidateErr) {
        if (diagnosticErr.empty() && !candidateErr.empty() &&
            candidateErr.find("is not running") == std::string::npos) {
            diagnosticErr = candidateErr;
        }
    };
    recordIfSpecific(primaryErr);
    recordIfSpecific(secondaryErr);
    recordIfSpecific(tertiaryErr);

    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.IsValid()) {
        outError = !diagnosticErr.empty()
            ? diagnosticErr
            : "STALZONE process not running (failed to enumerate processes: " +
              FormatWin32ErrorMessage(GetLastError()) + ").";
        return false;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snap.Get(), &entry)) {
        outError = !diagnosticErr.empty() ? diagnosticErr : "STALZONE process not running.";
        return false;
    }

    std::uint32_t fallbackJvmPid = 0;
    std::uint32_t fallbackNativeStalzonePid = 0;
    bool sawStalzoneCandidate = !diagnosticErr.empty();
    do {
        const std::string exeName = WideToUtf8(entry.szExeFile);
        const std::string lower = ToLowerAscii(exeName);
        const bool isStalzoneName = (lower.find("stalzone") != std::string::npos);
        if (!isStalzoneName && lower != "javaw.exe" && lower != "java.exe") {
            continue;
        }
        if (isStalzoneName) sawStalzoneCandidate = true;
        std::string tmpErr;
        if (AttachByPid(entry.th32ProcessID, tmpErr)) {
            if (FindModule("jvm.dll").has_value()) {
                const std::string pathLower = ToLowerAscii(processPath_);
                if (pathLower.find("stalzone") != std::string::npos) {
                    outError.clear();
                    return true;
                }
                if (fallbackJvmPid == 0) fallbackJvmPid = entry.th32ProcessID;
            } else if (isStalzoneName && fallbackNativeStalzonePid == 0) {
                // Native non-JVM client (e.g. stalzoner.exe) without jvm.dll
                if (FindModule("ntdll.dll").has_value()) {
                    fallbackNativeStalzonePid = entry.th32ProcessID;
                }
            }
            Detach();
        } else {
            recordIfSpecific("Candidate '" + exeName + "' (PID=" + std::to_string(entry.th32ProcessID) + "): " + tmpErr);
        }
    } while (Process32NextW(snap.Get(), &entry));

    if (fallbackNativeStalzonePid != 0) {
        return AttachByPid(fallbackNativeStalzonePid, outError);
    }
    if (!sawStalzoneCandidate && fallbackJvmPid != 0) {
        return AttachByPid(fallbackJvmPid, outError);
    }

    if (!diagnosticErr.empty()) {
        outError = diagnosticErr;
        return false;
    }

    outError = "Target process 'stalzonew.exe' / 'stalzone.exe' / 'stalzoner.exe' is not running. Start the game first.";
    return false;
}

bool ProcessReader::AttachByPid(std::uint32_t pid, std::string& outError) {
    if (mode_ == AccessMode::Custom) {
        ClearPageCache();
        if (custom_ && custom_->IsAttached()) {
            outError.clear();
            return true;
        }
        outError = "Custom memory accessor is not attached.";
        return false;
    }
    if (mode_ == AccessMode::DmaFpga) {
        ClearPageCache();
        if (!dma_) {
            outError = "DMA backend is not connected.";
            return false;
        }
        return dma_->AttachByPid(pid, outError);
    }
    Detach();
    UniqueHandle proc(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc.IsValid()) {
        proc.Reset(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
    }
    if (!proc.IsValid()) {
        const DWORD err = GetLastError();
        outError = "OpenProcess(PID=" + std::to_string(pid) + ") failed: " +
                   FormatWin32ErrorMessage(err) + ".";
        if (err == ERROR_ACCESS_DENIED) {
            outError += " Local --rpm cannot read elevated or kernel-protected (e.g. EAC) processes; run elevated if needed, or use --dma from a 2nd PC.";
        }
        return false;
    }

    wchar_t pathBuf[MAX_PATH * 2]{};
    DWORD len = static_cast<DWORD>(std::size(pathBuf));
    if (QueryFullProcessImageNameW(proc.Get(), 0, pathBuf, &len) != FALSE) {
        processPath_ = WideToUtf8(std::wstring_view(pathBuf, len));
    }

    process_ = std::move(proc);
    pid_ = pid;
    outError.clear();
    return true;
}

void ProcessReader::Detach() noexcept {
    if (dma_) dma_->DetachProcess();
    process_.Reset();
    pid_ = 0;
    processPath_.clear();
    ClearPageCache();
}

void ProcessReader::CachePageStore(std::uintptr_t pageBase, const std::uint8_t bytes[4096]) const {
    if (auto it = pageCache_.find(pageBase); it != pageCache_.end()) {
        std::memcpy(it->second.bytes, bytes, 4096);
        cacheOrder_.splice(cacheOrder_.begin(), cacheOrder_, it->second.orderIt);
        return;
    }
    while (pageCache_.size() >= kMaxCachedPages && !cacheOrder_.empty()) {
        const std::uintptr_t oldest = cacheOrder_.back();
        cacheOrder_.pop_back();
        pageCache_.erase(oldest);
    }
    cacheOrder_.push_front(pageBase);
    CachedPage cp{};
    std::memcpy(cp.bytes, bytes, 4096);
    cp.orderIt = cacheOrder_.begin();
    pageCache_.emplace(pageBase, std::move(cp));
}

void ProcessReader::PrefetchRange(std::uintptr_t va, std::size_t size) const {
    if (mode_ != AccessMode::DmaFpga || !dma_ || !dma_->IsAttached() || size == 0 || !IsValidUserPtr(va)) {
        return;
    }
    constexpr std::size_t kMaxPrefetchSpan = 2048ULL * 4096ULL;
    const std::size_t clampedSize = (std::min)(size, kMaxPrefetchSpan);
    const std::uintptr_t endAddr = (clampedSize - 1 > (0x00007FFFFFFFFFFFULL - va))
        ? 0x00007FFFFFFFFFFFULL
        : (va + clampedSize - 1);
    const std::uintptr_t firstPage = va & ~0xFFFULL;
    const std::uintptr_t lastPage = endAddr & ~0xFFFULL;
    std::vector<std::uintptr_t> missing;
    for (std::uintptr_t p = firstPage; p <= lastPage; p += 0x1000ULL) {
        if (pageCache_.find(p) == pageCache_.end()) {
            missing.push_back(p);
        }
        if (missing.size() >= 2048) break;
    }
    if (missing.size() <= 1) return;
    std::vector<std::vector<std::uint8_t>> pages;
    std::vector<bool> valid;
    dma_->ReadPagesScatter(missing, pages, valid, false);
    for (std::size_t i = 0; i < missing.size(); ++i) {
        if (valid[i] && pages[i].size() == 4096) {
            CachePageStore(missing[i], pages[i].data());
        }
    }
}

bool ProcessReader::ReadRaw(std::uintptr_t va, void* outBuf, std::size_t size) const {
    if (outBuf == nullptr || size == 0 || !IsValidUserPtr(va)) {
        return false;
    }
    if (mode_ == AccessMode::Custom) {
        return custom_ != nullptr && custom_->ReadRaw(va, outBuf, size);
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ != nullptr && dma_->ReadRaw(va, outBuf, size, true);
    }
    if (!process_.IsValid()) {
        return false;
    }
    SIZE_T bytesRead = 0;
    if (ReadProcessMemory(process_.Get(), reinterpret_cast<LPCVOID>(va), outBuf, size, &bytesRead) == FALSE) {
        return false;
    }
    return bytesRead == size;
}

bool ProcessReader::ReadPage(std::uintptr_t pageAlignedVa, std::uint8_t outPage[4096]) const {
    const std::uintptr_t base = pageAlignedVa & ~0xFFFULL;
    auto it = pageCache_.find(base);
    if (it != pageCache_.end()) {
        cacheOrder_.splice(cacheOrder_.begin(), cacheOrder_, it->second.orderIt);
        std::memcpy(outPage, it->second.bytes, 4096);
        return true;
    }

    std::uint8_t buf[4096]{};
    if (mode_ == AccessMode::Custom) {
        if (custom_ != nullptr && IsValidUserPtr(base) && custom_->ReadRaw(base, buf, 4096)) {
            CachePageStore(base, buf);
            std::memcpy(outPage, buf, 4096);
            return true;
        }
        return false;
    }
    if (mode_ == AccessMode::DmaFpga) {
        if (dma_ != nullptr && IsValidUserPtr(base) && dma_->ReadRaw(base, buf, 4096, false)) {
            CachePageStore(base, buf);
            std::memcpy(outPage, buf, 4096);
            return true;
        }
        return false;
    }
    SIZE_T bytesRead = 0;
    if (process_.IsValid() && IsValidUserPtr(base) &&
        ReadProcessMemory(process_.Get(), reinterpret_cast<LPCVOID>(base), buf, 4096, &bytesRead) != FALSE &&
        bytesRead == 4096) {
        CachePageStore(base, buf);
        std::memcpy(outPage, buf, 4096);
        return true;
    }

    return false;
}

bool ProcessReader::ReadCached(std::uintptr_t va, void* outBuf, std::size_t size) const {
    if (!IsAttached() || outBuf == nullptr || size == 0 || !IsValidUserPtr(va)) {
        return false;
    }
    if (mode_ == AccessMode::DmaFpga && size > 4096) {
        PrefetchRange(va, size);
    }
    auto* dst = static_cast<std::uint8_t*>(outBuf);
    std::size_t remaining = size;
    std::uintptr_t cur = va;
    std::uint8_t pageBuf[4096]{};

    while (remaining > 0) {
        const std::uintptr_t pageBase = cur & ~0xFFFULL;
        const std::size_t offset = static_cast<std::size_t>(cur & 0xFFFULL);
        const std::size_t take = (std::min)(remaining, static_cast<std::size_t>(4096ULL - offset));
        if (!ReadPage(pageBase, pageBuf)) {
            return false;
        }
        std::memcpy(dst, pageBuf + offset, take);
        dst += take;
        cur += take;
        remaining -= take;
    }
    return true;
}

std::optional<RemoteModuleInfo> ProcessReader::FindModule(std::string_view moduleName) const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->FindModule(moduleName) : std::nullopt;
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ ? dma_->FindModule(moduleName) : std::nullopt;
    }
    if (!process_.IsValid()) {
        return std::nullopt;
    }

    UniqueHandle snap;
    for (int attempt = 0; attempt < 5; ++attempt) {
        snap.Reset(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_));
        if (snap.IsValid()) break;
        if (GetLastError() != ERROR_BAD_LENGTH) break;
        Sleep(5);
    }
    if (!snap.IsValid()) {
        return std::nullopt;
    }

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (!Module32FirstW(snap.Get(), &me)) {
        return std::nullopt;
    }

    std::optional<RemoteModuleInfo> result;
    do {
        const std::string modUtf8 = WideToUtf8(me.szModule);
        if (EqualsIgnoreCaseAscii(modUtf8, moduleName)) {
            RemoteModuleInfo info{};
            info.name = modUtf8;
            info.fullPath = WideToUtf8(me.szExePath);
            info.base = reinterpret_cast<std::uintptr_t>(me.modBaseAddr);
            info.imageSize = static_cast<std::size_t>(me.modBaseSize);

            const auto dos = Read<IMAGE_DOS_HEADER>(info.base, false);
            if (dos.has_value() && dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0) {
                const std::uintptr_t ntVa = info.base + static_cast<std::uintptr_t>(dos->e_lfanew);
                const auto nt = Read<IMAGE_NT_HEADERS64>(ntVa, false);
                if (nt.has_value() && nt->Signature == IMAGE_NT_SIGNATURE) {
                    info.timeDateStamp = nt->FileHeader.TimeDateStamp;
                    const std::uintptr_t secVa = ntVa + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                                                 nt->FileHeader.SizeOfOptionalHeader;
                    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                        const auto sec = Read<IMAGE_SECTION_HEADER>(
                            secVa + static_cast<std::size_t>(i) * sizeof(IMAGE_SECTION_HEADER), false);
                        if (!sec.has_value()) {
                            continue;
                        }
                        char sname[9]{};
                        std::memcpy(sname, sec->Name, 8);
                        const std::uintptr_t start = info.base + sec->VirtualAddress;
                        const std::uintptr_t end = start + sec->Misc.VirtualSize;
                        if (std::string_view(sname) == ".rdata") {
                            info.rdataStart = start;
                            info.rdataEnd = end;
                        } else if (std::string_view(sname) == ".text") {
                            info.textStart = start;
                            info.textEnd = end;
                        }
                    }
                }
            }
            result = std::move(info);
            break;
        }
    } while (Module32NextW(snap.Get(), &me));

    return result;
}

std::vector<RemoteModuleInfo> ProcessReader::EnumerateModules() const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->EnumerateModules() : std::vector<RemoteModuleInfo>{};
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ ? dma_->EnumerateModules() : std::vector<RemoteModuleInfo>{};
    }
    std::vector<RemoteModuleInfo> out;
    if (!process_.IsValid()) {
        return out;
    }

    UniqueHandle snap;
    for (int attempt = 0; attempt < 5; ++attempt) {
        snap.Reset(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_));
        if (snap.IsValid()) break;
        if (GetLastError() != ERROR_BAD_LENGTH) break;
        Sleep(5);
    }
    if (!snap.IsValid()) {
        return out;
    }

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (!Module32FirstW(snap.Get(), &me)) {
        return out;
    }
    do {
        RemoteModuleInfo info{};
        info.name = WideToUtf8(me.szModule);
        info.fullPath = WideToUtf8(me.szExePath);
        info.base = reinterpret_cast<std::uintptr_t>(me.modBaseAddr);
        info.imageSize = static_cast<std::size_t>(me.modBaseSize);
        out.push_back(std::move(info));
    } while (Module32NextW(snap.Get(), &me));
    return out;
}

std::string ProcessReader::ReadCommandLine() const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->ReadCommandLine() : std::string{};
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ ? dma_->ReadCommandLine() : std::string{};
    }
    if (!process_.IsValid()) {
        return {};
    }

    struct UnicodeStr {
        USHORT Length;
        USHORT MaximumLength;
        PWSTR Buffer;
    };
    using FnNtQueryInfoProc = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto fnQuery = ntdll != nullptr
        ? reinterpret_cast<FnNtQueryInfoProc>(GetProcAddress(ntdll, "NtQueryInformationProcess"))
        : nullptr;
    if (fnQuery == nullptr) {
        return {};
    }

    // ProcessCommandLineInformation = 60
    ULONG needed = 0;
    (void)fnQuery(process_.Get(), 60, nullptr, 0, &needed);
    if (needed >= sizeof(UnicodeStr) && needed <= 65536) {
        std::vector<std::uint8_t> buf(needed);
        ULONG retLen = 0;
        if (fnQuery(process_.Get(), 60, buf.data(), needed, &retLen) >= 0) {
            UnicodeStr us{};
            std::memcpy(&us, buf.data(), sizeof(us));
            if (us.Buffer != nullptr && us.Length > 0 && (us.Length % 2) == 0) {
                const auto* base = reinterpret_cast<const std::uint8_t*>(us.Buffer);
                if (base >= buf.data() && base + us.Length <= buf.data() + buf.size()) {
                    std::wstring ws(us.Length / 2, L'\0');
                    std::memcpy(ws.data(), base, us.Length);
                    return WideToUtf8(ws);
                }
            }
        }
    }

    // Fallback via PEB.ProcessParameters -> CommandLine (ProcessBasicInformation = 0)
    struct Pbi {
        ULONG_PTR Reserved1;
        ULONG_PTR PebBaseAddress;
        ULONG_PTR Reserved2[2];
        ULONG_PTR UniqueProcessId;
        ULONG_PTR Reserved3;
    } pbi{};
    if (fnQuery(process_.Get(), 0, &pbi, sizeof(pbi), nullptr) < 0 || pbi.PebBaseAddress == 0) {
        return {};
    }
    std::uintptr_t procParams = 0;
    if (!ReadRaw(static_cast<std::uintptr_t>(pbi.PebBaseAddress) + 0x20, &procParams, sizeof(procParams)) ||
        procParams == 0) {
        return {};
    }
    UnicodeStr cmd{};
    if (!ReadRaw(procParams + 0x70, &cmd, sizeof(cmd)) || cmd.Buffer == nullptr || cmd.Length == 0 || cmd.Length > 32768) {
        return {};
    }
    std::wstring ws(cmd.Length / 2, L'\0');
    if (!ReadRaw(reinterpret_cast<std::uintptr_t>(cmd.Buffer), ws.data(), cmd.Length)) {
        return {};
    }
    return WideToUtf8(ws);
}

std::vector<MemoryRegionInfo> ProcessReader::QueryRegions(std::uintptr_t minVa, std::uintptr_t maxVa) const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->QueryRegions(minVa, maxVa) : std::vector<MemoryRegionInfo>{};
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ ? dma_->QueryRegions(minVa, maxVa) : std::vector<MemoryRegionInfo>{};
    }
    std::vector<MemoryRegionInfo> regions;
    if (!process_.IsValid()) {
        return regions;
    }

    std::uintptr_t cur = minVa;
    while (cur < maxVa) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(process_.Get(), reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi)) != sizeof(mbi)) {
            break;
        }
        const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
        const std::size_t sz = static_cast<std::size_t>(mbi.RegionSize);
        if (sz == 0) {
            break;
        }
        regions.push_back(MemoryRegionInfo{
            base,
            reinterpret_cast<std::uintptr_t>(mbi.AllocationBase),
            sz,
            mbi.State,
            mbi.Type,
            mbi.Protect
        });
        if (base >= maxVa - sz) {
            break;
        }
        cur = base + sz;
    }
    return regions;
}

std::optional<MemoryRegionInfo> ProcessReader::QueryRegionAt(std::uintptr_t va) const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->QueryRegionAt(va) : std::nullopt;
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ ? dma_->QueryRegionAt(va) : std::nullopt;
    }
    if (!process_.IsValid()) {
        return std::nullopt;
    }
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(process_.Get(), reinterpret_cast<LPCVOID>(va), &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return std::nullopt;
    }
    return MemoryRegionInfo{
        reinterpret_cast<std::uintptr_t>(mbi.BaseAddress),
        reinterpret_cast<std::uintptr_t>(mbi.AllocationBase),
        static_cast<std::size_t>(mbi.RegionSize),
        mbi.State,
        mbi.Type,
        mbi.Protect
    };
}

std::vector<std::uintptr_t> ProcessReader::EnumerateThreadTebs() const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->EnumerateThreadTebs() : std::vector<std::uintptr_t>{};
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ ? dma_->EnumerateThreadTebs() : std::vector<std::uintptr_t>{};
    }
    std::vector<std::uintptr_t> tebs;
    if (!process_.IsValid() || pid_ == 0) {
        return tebs;
    }

    using FnNtQueryInfoThread = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto fnQuery = ntdll != nullptr
        ? reinterpret_cast<FnNtQueryInfoThread>(GetProcAddress(ntdll, "NtQueryInformationThread"))
        : nullptr;
    if (fnQuery == nullptr) {
        return tebs;
    }

    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!snap.IsValid()) {
        return tebs;
    }

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (!Thread32First(snap.Get(), &te)) {
        return tebs;
    }

    do {
        if (te.th32OwnerProcessID != pid_) {
            continue;
        }
        UniqueHandle th(OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID));
        if (!th.IsValid()) {
            continue;
        }
        std::uintptr_t info[6]{};
        if (fnQuery(th.Get(), 0, info, sizeof(info), nullptr) >= 0 && info[1] != 0) {
            tebs.push_back(info[1]);
        }
    } while (Thread32Next(snap.Get(), &te));

    return tebs;
}

std::string ProcessReader::ComputeModuleFileSha256(const RemoteModuleInfo& mod) const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->ComputeModuleFileSha256(mod) : std::string{};
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ ? dma_->ComputeModuleDigestSha256(mod) : std::string{};
    }
    if (mod.fullPath.empty()) {
        return {};
    }
    return ComputeFileSha256HexW(Utf8ToWide(mod.fullPath));
}

std::string ProcessReader::ComputeModulePeFingerprint(const RemoteModuleInfo& mod) const {
    if (mode_ == AccessMode::Custom) {
        return custom_ ? custom_->ComputeModulePeFingerprint(mod) : std::string{};
    }
    if (mode_ == AccessMode::DmaFpga) {
        return dma_ ? dma_->ComputeModuleDigestSha256(mod) : std::string{};
    }
    if (mod.base == 0) {
        return {};
    }
    IMAGE_DOS_HEADER dos{};
    if (!ReadRaw(mod.base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return {};
    }
    const std::uintptr_t ntVa = mod.base + static_cast<std::uintptr_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadRaw(ntVa, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) {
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
    if (nSec > 0 && ReadRaw(secVa, secs.data(), nSec * sizeof(IMAGE_SECTION_HEADER))) {
        pushVal(secs.data(), secs.size() * sizeof(IMAGE_SECTION_HEADER));
    }
    return ComputeSha256Hex(fingerprint);
}

} // namespace szd
