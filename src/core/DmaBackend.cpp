#include "core/DmaBackend.hpp"
#include "resources/ResourceIds.hpp"

#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace szd {

namespace {

using VmmHandle = void*;
using VmmScatterHandle = void*;

inline constexpr std::uint64_t kVmmFlagNoCache = 0x0001ULL;
inline constexpr std::uint64_t kVmmOptRefreshAll = 0x2001FFFF00000000ULL;

struct LcConfigErrorInfo {
    DWORD dwVersion;
    DWORD cbStruct;
    DWORD _FutureUse[16];
    BOOL fUserInputRequest;
    DWORD cwszUserText;
    WCHAR wszUserText[1];
};

struct DmaVmmApi {
    using FnInitialize = VmmHandle(WINAPI*)(DWORD argc, LPSTR argv[]);
    using FnInitializeEx = VmmHandle(WINAPI*)(DWORD argc, LPSTR argv[], LcConfigErrorInfo** ppLcErrorInfo);
    using FnClose = void(WINAPI*)(VmmHandle hVMM);
    using FnMemFree = void(WINAPI*)(void* pvMem);
    using FnConfigSet = BOOL(WINAPI*)(VmmHandle hVMM, ULONG64 fOption, ULONG64 qwValue);
    using FnPidGetFromName = BOOL(WINAPI*)(VmmHandle hVMM, LPCSTR szProcName, PDWORD pdwPID);
    using FnPidList = BOOL(WINAPI*)(VmmHandle hVMM, PDWORD pPidList, PSIZE_T pcPids);
    using FnProcessGetModuleBaseU = ULONG64(WINAPI*)(VmmHandle hVMM, DWORD dwPID, LPCSTR uszModuleName);
    using FnProcessGetInformationString = LPSTR(WINAPI*)(VmmHandle hVMM, DWORD dwPID, DWORD fOptionString);
    using FnMapGetThread = BOOL(WINAPI*)(VmmHandle hVMM, DWORD dwPID, void** ppThreadMap);
    using FnMapGetVadU = BOOL(WINAPI*)(VmmHandle hVMM, DWORD dwPID, BOOL fIdentifyModules, void** ppVadMap);
    using FnVfsReadU = LONG(WINAPI*)(VmmHandle hVMM, LPCSTR uszFileName, PBYTE pb, DWORD cb, PDWORD pcbRead, ULONG64 cbOffset);
    using FnMemReadEx = BOOL(WINAPI*)(VmmHandle hVMM, DWORD dwPID, ULONG64 qwA, PBYTE pb, DWORD cb, PDWORD pcbReadOpt, ULONG64 flags);
    using FnScatterInitialize = VmmScatterHandle(WINAPI*)(VmmHandle hVMM, DWORD dwPID, DWORD flags);
    using FnScatterPrepareEx = BOOL(WINAPI*)(VmmScatterHandle hS, ULONG64 va, DWORD cb, PBYTE pb, PDWORD pcbRead);
    using FnScatterExecuteRead = BOOL(WINAPI*)(VmmScatterHandle hS);
    using FnScatterClear = BOOL(WINAPI*)(VmmScatterHandle hS, DWORD dwPID, DWORD flags);
    using FnScatterCloseHandle = void(WINAPI*)(VmmScatterHandle hS);

    HMODULE vcruntimeModule = nullptr;
    HMODULE module = nullptr;
    std::wstring runtimeDir;
    std::string sourceLabel;

    FnInitialize initialize = nullptr;
    FnInitializeEx initializeEx = nullptr;
    FnClose close = nullptr;
    FnMemFree memFree = nullptr;
    FnMemFree lcMemFree = nullptr;
    FnConfigSet configSet = nullptr;
    FnPidGetFromName pidGetFromName = nullptr;
    FnPidList pidList = nullptr;
    FnProcessGetModuleBaseU processGetModuleBaseU = nullptr;
    FnProcessGetInformationString processGetInformationString = nullptr;
    FnMapGetThread mapGetThread = nullptr;
    FnMapGetVadU mapGetVadU = nullptr;
    FnVfsReadU vfsReadU = nullptr;
    FnMemReadEx memReadEx = nullptr;
    FnScatterInitialize scatterInitialize = nullptr;
    FnScatterPrepareEx scatterPrepareEx = nullptr;
    FnScatterExecuteRead scatterExecuteRead = nullptr;
    FnScatterClear scatterClear = nullptr;
    FnScatterCloseHandle scatterCloseHandle = nullptr;

    [[nodiscard]] bool IsLoaded() const noexcept {
        return module != nullptr &&
               (initialize != nullptr || initializeEx != nullptr) &&
               close != nullptr &&
               pidGetFromName != nullptr &&
               processGetModuleBaseU != nullptr &&
               memReadEx != nullptr;
    }

    [[nodiscard]] bool HasScatter() const noexcept {
        return scatterInitialize != nullptr &&
               scatterPrepareEx != nullptr &&
               scatterExecuteRead != nullptr &&
               scatterClear != nullptr &&
               scatterCloseHandle != nullptr;
    }

    void Unload() noexcept {
        if (module != nullptr) {
            FreeLibrary(module);
            module = nullptr;
        }
        if (vcruntimeModule != nullptr) {
            FreeLibrary(vcruntimeModule);
            vcruntimeModule = nullptr;
        }
        runtimeDir.clear();
        sourceLabel.clear();
        initialize = nullptr;
        initializeEx = nullptr;
        close = nullptr;
        memFree = nullptr;
        lcMemFree = nullptr;
        configSet = nullptr;
        pidGetFromName = nullptr;
        pidList = nullptr;
        processGetModuleBaseU = nullptr;
        processGetInformationString = nullptr;
        mapGetThread = nullptr;
        mapGetVadU = nullptr;
        vfsReadU = nullptr;
        memReadEx = nullptr;
        scatterInitialize = nullptr;
        scatterPrepareEx = nullptr;
        scatterExecuteRead = nullptr;
        scatterClear = nullptr;
        scatterCloseHandle = nullptr;
    }
};

struct EmbeddedDllEntry {
    int resourceId;
    const wchar_t* fileName;
};

constexpr std::array<EmbeddedDllEntry, 4> kEmbeddedRuntimeDlls{{
    { IDR_DLL_FTD3XXWU,  L"FTD3XXWU.dll" },
    { IDR_DLL_FTD3XX,    L"FTD3XX.dll" },
    { IDR_DLL_LEECHCORE, L"leechcore.dll" },
    { IDR_DLL_VMM,       L"vmm.dll" }
}};

[[nodiscard]] std::string ToLowerAscii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

[[nodiscard]] std::string_view TrimAscii(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) sv.remove_suffix(1);
    return sv;
}

void PrependDirectoryToProcessPath(const std::wstring& dir) {
    if (dir.empty()) return;
    const DWORD need = GetEnvironmentVariableW(L"PATH", nullptr, 0);
    std::wstring cur;
    if (need > 0) {
        cur.resize(need);
        const DWORD got = GetEnvironmentVariableW(L"PATH", cur.data(), need);
        cur.resize(got);
    }
    const std::wstring needle = dir + L";";
    if (cur.size() >= needle.size() && _wcsnicmp(cur.c_str(), needle.c_str(), needle.size()) == 0) {
        return;
    }
    std::wstring updated = dir;
    if (!cur.empty()) {
        updated.push_back(L';');
        updated.append(cur);
    }
    SetEnvironmentVariableW(L"PATH", updated.c_str());
}

[[nodiscard]] std::vector<std::string> BuildDmaProbeCandidates(std::string_view rawArg) {
    const std::string_view trimmed = TrimAscii(rawArg);
    const std::string low = ToLowerAscii(trimmed);

    static constexpr const char* kUniversalPresets[] = {
        "fpga",
        "fpga://algo=0",
        "fpga://algo=2",
        "fpga://algo=3",
        "fpga://algo=1",
        "fpga://device=ft2232h",
        "usb3380"
    };
    static constexpr const char* kFt601FpgaPresets[] = {
        "fpga",
        "fpga://algo=0",
        "fpga://algo=2",
        "fpga://algo=3",
        "fpga://algo=1"
    };

    if (low.empty() || low == "auto" || low == "all") {
        return { std::begin(kUniversalPresets), std::end(kUniversalPresets) };
    }
    if (low == "fpga" || low == "ft601" ||
        low == "captain" || low == "captaindma" || low == "captain35t" || low == "captain75t" || low == "captain100t" ||
        low == "35t" || low == "75t" || low == "100t" ||
        low == "screamer" || low == "screamerm2" || low == "screamerm2x4" || low == "pciescreamer" ||
        low == "squirrel" || low == "pciesquirrel" ||
        low == "enigma" || low == "enigmax1" ||
        low == "zdma" || low == "stark" || low == "starkdma" ||
        low == "raptor" || low == "raptordma" || low == "lambdaconcept" ||
        low == "sp605" || low == "ac701" || low == "pcileech") {
        return { std::begin(kFt601FpgaPresets), std::end(kFt601FpgaPresets) };
    }
    if (low == "algo0" || low == "algo=0") return { "fpga://algo=0" };
    if (low == "algo1" || low == "algo=1") return { "fpga://algo=1" };
    if (low == "algo2" || low == "algo=2") return { "fpga://algo=2" };
    if (low == "algo3" || low == "algo=3") return { "fpga://algo=3" };
    if (low == "ft2232h" || low == "ft2232") return { "fpga://device=ft2232h" };
    return { std::string(trimmed) };
}

[[nodiscard]] bool FileExistsWin32(const std::wstring& path) noexcept {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

[[nodiscard]] std::wstring GetExecutableDirectory() {
    wchar_t buf[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return {};
    std::wstring p(buf, len);
    const std::size_t slash = p.find_last_of(L"\\/");
    if (slash != std::wstring::npos) p.resize(slash);
    return p;
}

[[nodiscard]] std::wstring GetRuntimeStagingDirectory() {
    wchar_t baseBuf[MAX_PATH]{};
    DWORD len = GetEnvironmentVariableW(L"LOCALAPPDATA", baseBuf, MAX_PATH);
    if (len == 0 || len >= MAX_PATH - 48) len = GetTempPathW(MAX_PATH, baseBuf);
    if (len == 0 || len >= MAX_PATH - 48) return {};
    std::wstring dir(baseBuf, len);
    if (!dir.empty() && dir.back() != L'\\' && dir.back() != L'/') dir.push_back(L'\\');
    dir.append(L"sz_dumper");
    CreateDirectoryW(dir.c_str(), nullptr);
    dir.append(L"\\runtime");
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

[[nodiscard]] std::uint64_t ComputeFnv1a64(const std::uint8_t* data, std::size_t size) noexcept {
    std::uint64_t h = 14695981039346656037ULL;
    for (std::size_t i = 0; i < size; ++i) {
        h ^= static_cast<std::uint64_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

[[nodiscard]] bool FileMatchesBytes(const std::wstring& path, const std::uint8_t* data, std::size_t size) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER fsz{};
    if (GetFileSizeEx(f, &fsz) == FALSE || fsz.QuadPart <= 0 ||
        static_cast<std::uint64_t>(fsz.QuadPart) != static_cast<std::uint64_t>(size)) {
        CloseHandle(f);
        return false;
    }
    std::vector<std::uint8_t> buf(size);
    DWORD total = 0;
    while (total < size) {
        DWORD chunk = 0;
        if (ReadFile(f, buf.data() + total, static_cast<DWORD>(size - total), &chunk, nullptr) == FALSE || chunk == 0) {
            CloseHandle(f);
            return false;
        }
        total += chunk;
    }
    CloseHandle(f);
    return ComputeFnv1a64(buf.data(), buf.size()) == ComputeFnv1a64(data, size);
}

[[nodiscard]] bool ExtractResourceToFile(HMODULE selfMod, int resourceId, const std::wstring& targetPath, std::string& outError) {
    HRSRC resInfo = FindResourceW(selfMod, MAKEINTRESOURCEW(resourceId), RT_RCDATA);
    if (resInfo == nullptr) {
        outError = "Embedded DMA resource ID " + std::to_string(resourceId) + " not found.";
        return false;
    }
    const DWORD resSize = SizeofResource(selfMod, resInfo);
    HGLOBAL resHandle = LoadResource(selfMod, resInfo);
    if (resHandle == nullptr || resSize == 0) {
        outError = "Failed to load embedded DMA resource ID " + std::to_string(resourceId) + ".";
        return false;
    }
    const auto* bytes = static_cast<const std::uint8_t*>(LockResource(resHandle));
    if (bytes == nullptr) {
        outError = "Failed to lock embedded DMA resource ID " + std::to_string(resourceId) + ".";
        return false;
    }
    if (FileMatchesBytes(targetPath, bytes, static_cast<std::size_t>(resSize))) {
        return true;
    }
    HANDLE outFile = CreateFileW(targetPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (outFile == INVALID_HANDLE_VALUE) {
        if (FileExistsWin32(targetPath)) return true;
        outError = "Failed to stage DMA DLL (Win32 error " + std::to_string(GetLastError()) + ").";
        return false;
    }
    DWORD written = 0;
    while (written < resSize) {
        DWORD chunk = 0;
        if (WriteFile(outFile, bytes + written, resSize - written, &chunk, nullptr) == FALSE || chunk == 0) {
            const DWORD err = GetLastError();
            CloseHandle(outFile);
            outError = "Failed writing staged DMA DLL (Win32 error " + std::to_string(err) + ").";
            return false;
        }
        written += chunk;
    }
    CloseHandle(outFile);
    return true;
}

[[nodiscard]] bool IsSystemVcRuntimeAvailable() noexcept {
    HMODULE mod = LoadLibraryW(L"VCRUNTIME140.dll");
    if (mod != nullptr) {
        FreeLibrary(mod);
        return true;
    }
    return false;
}

[[nodiscard]] bool HasAllRuntimeDllsInDir(const std::wstring& dir) noexcept {
    if (dir.empty()) return false;
    return FileExistsWin32(dir + L"\\vmm.dll") &&
           FileExistsWin32(dir + L"\\leechcore.dll") &&
           FileExistsWin32(dir + L"\\FTD3XX.dll") &&
           FileExistsWin32(dir + L"\\FTD3XXWU.dll");
}

struct StagedRuntime {
    bool ok = false;
    std::wstring dir;
    std::wstring vmmPath;
    std::wstring vcruntimePath;
    std::string sourceLabel;
    std::string error;
};

[[nodiscard]] StagedRuntime PrepareDmaRuntime() {
    StagedRuntime out{};
    HMODULE selfMod = GetModuleHandleW(nullptr);
    const bool hasSysVc = IsSystemVcRuntimeAvailable();

    const std::wstring exeDir = GetExecutableDirectory();
    std::vector<std::pair<std::wstring, const char*>> searchDirs;
    if (!exeDir.empty()) {
        searchDirs.emplace_back(exeDir, "local-exe-dir");
        searchDirs.emplace_back(exeDir + L"\\runtime", "local-runtime-dir");
        std::error_code ec;
        const auto parent = std::filesystem::path(exeDir).parent_path();
        if (!parent.empty() && std::filesystem::exists(parent / "runtime", ec)) {
            searchDirs.emplace_back((parent / "runtime").wstring(), "repo-runtime-dir");
        }
    }
    for (const auto& [dir, lbl] : searchDirs) {
        if (HasAllRuntimeDllsInDir(dir)) {
            if (!hasSysVc && FileExistsWin32(dir + L"\\vcruntime140.dll")) {
                out.vcruntimePath = dir + L"\\vcruntime140.dll";
            }
            SetDllDirectoryW(dir.c_str());
            out.ok = true;
            out.dir = dir;
            out.vmmPath = dir + L"\\vmm.dll";
            out.sourceLabel = lbl;
            return out;
        }
    }

    // Extract embedded RCDATA runtime DLLs when present.
    if (FindResourceW(selfMod, MAKEINTRESOURCEW(IDR_DLL_VMM), RT_RCDATA) != nullptr) {
        const std::wstring stageDir = GetRuntimeStagingDirectory();
        if (stageDir.empty()) {
            out.error = "Unable to resolve LOCALAPPDATA/TEMP directory for DMA runtime staging.";
            return out;
        }
        if (!hasSysVc) {
            const std::wstring vcPath = stageDir + L"\\vcruntime140.dll";
            std::string err;
            if (!ExtractResourceToFile(selfMod, IDR_DLL_VCRUNTIME140, vcPath, err)) {
                out.error = err;
                return out;
            }
            out.vcruntimePath = vcPath;
        }
        for (const auto& entry : kEmbeddedRuntimeDlls) {
            std::string err;
            if (!ExtractResourceToFile(selfMod, entry.resourceId, stageDir + L"\\" + entry.fileName, err)) {
                out.error = err;
                return out;
            }
        }
        // Expose executable dir via PATH so user-provided plugins (FTD2XX.dll, leechcore_device_*.dll) also resolve.
        if (!exeDir.empty()) {
            PrependDirectoryToProcessPath(exeDir);
        }
        SetDllDirectoryW(stageDir.c_str());
        out.ok = true;
        out.dir = stageDir;
        out.vmmPath = stageDir + L"\\vmm.dll";
        out.sourceLabel = "embedded-rcdata";
        return out;
    }

    out.error = "vmm.dll / leechcore.dll / FTD3XX.dll not found next to exe, in runtime/, or embedded.";
    return out;
}

bool LoadDmaApi(DmaVmmApi& api, std::string& outError) {
    if (api.IsLoaded()) return true;
    api.Unload();
    const StagedRuntime staged = PrepareDmaRuntime();
    if (!staged.ok) {
        outError = staged.error;
        return false;
    }
    if (!staged.vcruntimePath.empty()) {
        api.vcruntimeModule = LoadLibraryExW(staged.vcruntimePath.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (api.vcruntimeModule == nullptr) {
            outError = "Failed to load staged vcruntime140.dll (Win32 error " + std::to_string(GetLastError()) + ").";
            api.Unload();
            return false;
        }
    }
    api.module = LoadLibraryExW(staged.vmmPath.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (api.module == nullptr) {
        outError = "Failed to load vmm.dll (Win32 error " + std::to_string(GetLastError()) + ").";
        api.Unload();
        return false;
    }
    api.runtimeDir = staged.dir;
    api.sourceLabel = staged.sourceLabel;

    auto loadFn = [&](const char* nm) noexcept -> FARPROC { return GetProcAddress(api.module, nm); };
    api.initialize = reinterpret_cast<DmaVmmApi::FnInitialize>(loadFn("VMMDLL_Initialize"));
    api.initializeEx = reinterpret_cast<DmaVmmApi::FnInitializeEx>(loadFn("VMMDLL_InitializeEx"));
    api.close = reinterpret_cast<DmaVmmApi::FnClose>(loadFn("VMMDLL_Close"));
    api.memFree = reinterpret_cast<DmaVmmApi::FnMemFree>(loadFn("VMMDLL_MemFree"));
    if (HMODULE hLc = GetModuleHandleW(L"leechcore.dll"); hLc != nullptr) {
        api.lcMemFree = reinterpret_cast<DmaVmmApi::FnMemFree>(GetProcAddress(hLc, "LcMemFree"));
    }
    api.configSet = reinterpret_cast<DmaVmmApi::FnConfigSet>(loadFn("VMMDLL_ConfigSet"));
    api.pidGetFromName = reinterpret_cast<DmaVmmApi::FnPidGetFromName>(loadFn("VMMDLL_PidGetFromName"));
    api.pidList = reinterpret_cast<DmaVmmApi::FnPidList>(loadFn("VMMDLL_PidList"));
    api.processGetModuleBaseU = reinterpret_cast<DmaVmmApi::FnProcessGetModuleBaseU>(loadFn("VMMDLL_ProcessGetModuleBaseU"));
    api.processGetInformationString = reinterpret_cast<DmaVmmApi::FnProcessGetInformationString>(loadFn("VMMDLL_ProcessGetInformationString"));
    api.mapGetThread = reinterpret_cast<DmaVmmApi::FnMapGetThread>(loadFn("VMMDLL_Map_GetThread"));
    api.mapGetVadU = reinterpret_cast<DmaVmmApi::FnMapGetVadU>(loadFn("VMMDLL_Map_GetVadU"));
    api.vfsReadU = reinterpret_cast<DmaVmmApi::FnVfsReadU>(loadFn("VMMDLL_VfsReadU"));
    api.memReadEx = reinterpret_cast<DmaVmmApi::FnMemReadEx>(loadFn("VMMDLL_MemReadEx"));
    api.scatterInitialize = reinterpret_cast<DmaVmmApi::FnScatterInitialize>(loadFn("VMMDLL_Scatter_Initialize"));
    api.scatterPrepareEx = reinterpret_cast<DmaVmmApi::FnScatterPrepareEx>(loadFn("VMMDLL_Scatter_PrepareEx"));
    api.scatterExecuteRead = reinterpret_cast<DmaVmmApi::FnScatterExecuteRead>(loadFn("VMMDLL_Scatter_ExecuteRead"));
    api.scatterClear = reinterpret_cast<DmaVmmApi::FnScatterClear>(loadFn("VMMDLL_Scatter_Clear"));
    api.scatterCloseHandle = reinterpret_cast<DmaVmmApi::FnScatterCloseHandle>(loadFn("VMMDLL_Scatter_CloseHandle"));

    if (!api.IsLoaded()) {
        api.Unload();
        outError = "vmm.dll is missing required VMMDLL_* exports.";
        return false;
    }
    return true;
}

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

BOOL CallPidGetGuarded(DmaVmmApi::FnPidGetFromName fn, VmmHandle h, LPCSTR name, PDWORD outPid, SehCallReport& outReport) noexcept {
    __try {
        return fn(h, name, outPid);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return FALSE;
    }
}

ULONG64 CallGetModuleBaseGuarded(DmaVmmApi::FnProcessGetModuleBaseU fn, VmmHandle h, DWORD pid, LPCSTR name, SehCallReport& outReport) noexcept {
    __try {
        return fn(h, pid, name);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return 0;
    }
}

BOOL CallMemReadExGuarded(DmaVmmApi::FnMemReadEx fn, VmmHandle h, DWORD pid, ULONG64 va, PBYTE pb, DWORD cb, PDWORD pcbRead, ULONG64 flags, SehCallReport& outReport) noexcept {
    __try {
        return fn(h, pid, va, pb, cb, pcbRead, flags);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return FALSE;
    }
}

BOOL CallMapGetThreadGuarded(DmaVmmApi::FnMapGetThread fn, VmmHandle h, DWORD pid, void** ppThreadMap, SehCallReport& outReport) noexcept {
    __try {
        return fn(h, pid, ppThreadMap);
    } __except (CaptureSehFault(GetExceptionInformation(), &outReport)) {
        return FALSE;
    }
}

BOOL CallMapGetVadGuarded(DmaVmmApi::FnMapGetVadU fn, VmmHandle h, DWORD pid, BOOL fId, void** ppVad, SehCallReport& outReport) noexcept {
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

[[nodiscard]] std::string WideToUtf8(const wchar_t* wstr) {
    if (wstr == nullptr || wstr[0] == L'\0') return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out(static_cast<std::size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, out.data(), n, nullptr, nullptr);
    return out;
}

[[nodiscard]] std::vector<std::string> SplitWhitespace(std::string_view text) {
    std::vector<std::string> toks;
    std::size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) ++i;
        if (i >= text.size()) break;
        const std::size_t s = i;
        while (i < text.size() && text[i] != ' ' && text[i] != '\t') ++i;
        toks.emplace_back(text.substr(s, i - s));
    }
    return toks;
}

[[nodiscard]] bool ParseHexU64(std::string_view sv, std::uint64_t& out) noexcept {
    if (sv.rfind("0x", 0) == 0 || sv.rfind("0X", 0) == 0) sv.remove_prefix(2);
    if (sv.empty() || sv.size() > 16) return false;
    std::uint64_t v = 0;
    for (char c : sv) {
        std::uint64_t d = 0;
        if (c >= '0' && c <= '9') d = static_cast<std::uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') d = 10ULL + static_cast<std::uint64_t>(c - 'a');
        else if (c >= 'A' && c <= 'F') d = 10ULL + static_cast<std::uint64_t>(c - 'A');
        else return false;
        v = (v << 4) | d;
    }
    out = v;
    return true;
}

[[nodiscard]] DWORD VadProtToWin32(std::uint32_t prot) noexcept {
    switch (prot & 7U) {
    case 1U: return PAGE_READONLY;
    case 2U: return PAGE_EXECUTE;
    case 3U: return PAGE_EXECUTE_READ;
    case 4U: return PAGE_READWRITE;
    case 5U: return PAGE_WRITECOPY;
    case 6U: return PAGE_EXECUTE_READWRITE;
    case 7U: return PAGE_EXECUTE_WRITECOPY;
    default: return PAGE_NOACCESS;
    }
}

[[nodiscard]] std::string Sha256Bytes(const std::vector<std::uint8_t>& bytes) {
    if (bytes.empty()) return {};
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return {};
    DWORD hashObjLen = 0, cbData = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjLen), sizeof(DWORD), &cbData, 0);
    std::vector<std::uint8_t> hashObj(hashObjLen);
    std::uint8_t digest[32]{};
    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), hashObjLen, nullptr, 0, 0) < 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }
    BCryptHashData(hHash, const_cast<PUCHAR>(bytes.data()), static_cast<ULONG>(bytes.size()), 0);
    BCryptFinishHash(hHash, digest, 32, 0);
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (std::uint8_t b : digest) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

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
            outError = "VMMDLL_Initialize failed for '" + std::string(dev) + "'";
            if (!extErr.empty()) outError += ": " + extErr;
            else outError += " (check DMA board USB3/PCIe link, FTD3XX/FTD2XX driver, Target PC power/VT-d/IOMMU, or try algo0/2/3 / --memmap).";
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
        if (!cmd.empty()) {
            while (!cmd.empty() && (cmd.back() == '\r' || cmd.back() == '\n' || cmd.back() == ' ')) cmd.pop_back();
            return cmd;
        }
        return {};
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
        return impl_->ConnectSingle(candidates.front(), memmapPath, outError, verbose);
    }
    std::string firstErr;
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
        if (firstErr.empty()) firstErr = std::move(err);
    }
    outError = firstErr.empty() ? "Failed to initialize any MemProcFS DMA device." : firstErr;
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
    // Verify PID has readable PEB/modules (e.g. ntdll.dll) over DMA.
    SehCallReport seh{};
    const ULONG64 ntdllBase = CallGetModuleBaseGuarded(impl_->api.processGetModuleBaseU, impl_->handle, pid, "ntdll.dll", seh);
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
        for (char& ch : name) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        if (name.find("stalzone") == std::string::npos && name.find("java") == std::string::npos) continue;
        std::string tmpErr;
        if (AttachByPid(static_cast<std::uint32_t>(candPid), tmpErr)) {
            if (FindModule("jvm.dll").has_value()) {
                outError.clear();
                return true;
            }
            DetachProcess();
        }
    }

    outError = "STALZONE process ('stalzonew.exe' / 'stalzone.exe' with jvm.dll) not found on Target PC over DMA.";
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
            if (CallMemReadExGuarded(impl_->api.memReadEx, impl_->handle, impl_->pid,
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
            impl_->api.scatterPrepareEx(hScatter, static_cast<ULONG64>(pageBases[base + i]), 4096, outPages[base + i].data(), &bytesRead[i]);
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
        base = CallGetModuleBaseGuarded(impl_->api.processGetModuleBaseU, impl_->handle, impl_->pid, modNameStr.c_str(), seh);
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

    // Parse MemProcFS VMMDLL_Map_GetVadU (dwVersion == 6, stride == 0x60) + VFS pte.txt mapped ranges.
    struct VadSpan {
        std::uintptr_t start = 0;
        std::uintptr_t end = 0; // exclusive
        DWORD type = MEM_PRIVATE;
        DWORD protect = PAGE_NOACCESS;
        std::uint32_t commitPages = 0;
        bool memCommit = false;
        bool isLargePriv = false;
    };
    std::vector<VadSpan> vads;
    if (impl_->api.mapGetVadU != nullptr && impl_->api.memFree != nullptr) {
        void* rawVad = nullptr;
        SehCallReport seh{};
        if (CallMapGetVadGuarded(impl_->api.mapGetVadU, impl_->handle, impl_->pid, TRUE, &rawVad, seh) != FALSE &&
            !seh.faulted && rawVad != nullptr) {
            const auto* basePtr = static_cast<const std::uint8_t*>(rawVad);
            std::uint32_t dwVer = 0, cMap = 0;
            std::memcpy(&dwVer, basePtr + 0x00, 4);
            std::memcpy(&cMap, basePtr + 0x24, 4);
            if (dwVer == 6U && cMap > 0 && cMap <= 250000U) {
                const std::uint8_t* entries = basePtr + 0x28;
                vads.reserve(cMap);
                for (std::uint32_t i = 0; i < cMap; ++i) {
                    const std::uint8_t* e = entries + static_cast<std::size_t>(i) * 0x60;
                    std::uint64_t vs = 0, ve = 0;
                    std::uint32_t dw0 = 0, dw1 = 0;
                    std::memcpy(&vs, e + 0x00, 8);
                    std::memcpy(&ve, e + 0x08, 8);
                    std::memcpy(&dw0, e + 0x18, 4);
                    std::memcpy(&dw1, e + 0x1C, 4);
                    if (vs < 0x10000ULL || ve <= vs || ve >= 0x00007FE000000000ULL) continue;

                    const bool fImage = (dw0 & (1U << 8)) != 0;
                    const bool fFile = (dw0 & (1U << 9)) != 0;
                    const bool fPriv = (dw0 & (1U << 11)) != 0;
                    const std::uint64_t endEx = ve + 1ULL;
                    VadSpan vd{};
                    vd.start = static_cast<std::uintptr_t>(vs);
                    vd.end = static_cast<std::uintptr_t>(endEx);
                    vd.type = fImage ? MEM_IMAGE : ((fPriv && !fFile) ? MEM_PRIVATE : MEM_MAPPED);
                    vd.protect = VadProtToWin32((dw0 >> 3) & 7U);
                    vd.commitPages = dw1 & 0x7FFFFFFFU;
                    vd.memCommit = (dw1 >> 31) != 0;
                    vd.isLargePriv = (vd.type == MEM_PRIVATE && (endEx - vs) >= 0x4000000ULL);
                    vads.push_back(vd);
                }
            }
            CallMemFreeGuarded(impl_->api.memFree, rawVad);
        }
    }

    // Parse MemProcFS VFS pte.txt to split large private reservations (e.g. 1 GB CompressedClassSpace) into committed PTEs + trailing reserve.
    struct PteRange {
        std::uintptr_t start = 0;
        std::uintptr_t end = 0;
        DWORD protect = PAGE_READONLY;
    };
    std::vector<PteRange> ptes;
    {
        std::string pteText;
        char pbuf[64]{};
        std::snprintf(pbuf, sizeof(pbuf), "\\pid\\%u\\memmap\\pte.txt", impl_->pid);
        if (!impl_->ReadVfsText(pbuf, pteText, 8ULL * 1024ULL * 1024ULL)) {
            std::snprintf(pbuf, sizeof(pbuf), "pid\\%u\\memmap\\pte.txt", impl_->pid);
            (void)impl_->ReadVfsText(pbuf, pteText, 8ULL * 1024ULL * 1024ULL);
        }
        std::size_t pos = 0;
        while (pos < pteText.size()) {
            std::size_t nl = pteText.find('\n', pos);
            if (nl == std::string::npos) nl = pteText.size();
            const std::string_view line(pteText.data() + pos, nl - pos);
            pos = nl + 1;
            const std::size_t dash = line.find('-');
            if (dash == std::string_view::npos || dash == 0) continue;
            std::size_t s = dash;
            while (s > 0 && line[s - 1] != ' ' && line[s - 1] != '\t') --s;
            std::size_t e = dash + 1;
            while (e < line.size() && line[e] != ' ' && line[e] != '\t' && line[e] != '\r') ++e;
            std::uint64_t lo = 0, hi = 0;
            if (!ParseHexU64(line.substr(s, dash - s), lo) || !ParseHexU64(line.substr(dash + 1, e - (dash + 1)), hi)) continue;
            if (hi < lo || lo < 0x10000ULL) continue;
            const std::uint64_t endEx = (hi + 1ULL + 0xFFFULL) & ~0xFFFULL;
            const std::string_view tail = line.substr(e);
            DWORD prot = PAGE_READONLY;
            if (tail.find("rwx") != std::string_view::npos || tail.find("RWX") != std::string_view::npos) prot = PAGE_EXECUTE_READWRITE;
            else if (tail.find("rw") != std::string_view::npos || tail.find("RW") != std::string_view::npos) prot = PAGE_READWRITE;
            else if (tail.find("rx") != std::string_view::npos || tail.find("RX") != std::string_view::npos) prot = PAGE_EXECUTE_READ;
            ptes.push_back(PteRange{ static_cast<std::uintptr_t>(lo), static_cast<std::uintptr_t>(endEx), prot });
        }
        std::sort(ptes.begin(), ptes.end(), [](const PteRange& a, const PteRange& b) { return a.start < b.start; });
    }

    std::vector<MemoryRegionInfo> built;
    std::sort(vads.begin(), vads.end(), [](const VadSpan& a, const VadSpan& b) { return a.start < b.start; });
    for (const auto& vad : vads) {
        if (!vad.isLargePriv) {
            const std::size_t span = vad.end - vad.start;
            const DWORD st = (vad.commitPages > 0 || vad.memCommit || vad.type != MEM_PRIVATE) ? MEM_COMMIT : MEM_RESERVE;
            built.push_back(MemoryRegionInfo{ vad.start, vad.start, span, st, vad.type, vad.protect });
            continue;
        }
        // Large private VAD: intersect with sorted ptes inside [vad.start, vad.end) preserving allocBase == vad.start!
        std::uintptr_t cursor = vad.start;
        auto it = std::lower_bound(ptes.begin(), ptes.end(), vad.start, [](const PteRange& p, std::uintptr_t key) {
            return p.end <= key;
        });
        for (; it != ptes.end() && it->start < vad.end; ++it) {
            const std::uintptr_t ps = (std::max)(it->start, vad.start);
            const std::uintptr_t pe = (std::min)(it->end, vad.end);
            if (ps >= pe) continue;
            if (ps > cursor) {
                built.push_back(MemoryRegionInfo{ cursor, vad.start, ps - cursor, MEM_RESERVE, vad.type, PAGE_NOACCESS });
            }
            built.push_back(MemoryRegionInfo{ ps, vad.start, pe - ps, MEM_COMMIT, vad.type, it->protect });
            cursor = pe;
        }
        if (cursor == vad.start && vad.commitPages > 0) {
            const std::size_t comBytes = (std::min)(vad.end - vad.start, static_cast<std::size_t>(vad.commitPages) * 4096ULL);
            built.push_back(MemoryRegionInfo{ vad.start, vad.start, comBytes, MEM_COMMIT, vad.type, vad.protect });
            cursor = vad.start + comBytes;
        }
        if (cursor < vad.end) {
            built.push_back(MemoryRegionInfo{ cursor, vad.start, vad.end - cursor, MEM_RESERVE, vad.type, PAGE_NOACCESS });
        }
    }

    impl_->cachedRegions = std::move(built);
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

        // 1. Direct MemProcFS C API: VMMDLL_Map_GetThread (dwVersion == 4, cMap at +0x24, stride 0xC0 at +0x28, vaTeb at +0x18).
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

        // 2. Parse MemProcFS VFS \pid\<pid>\threads\threads.txt (-- <TEB> : ...).
        std::string thrText;
        char tbuf[64]{};
        for (const char* fmt : { "\\pid\\%u\\threads\\threads.txt", "pid\\%u\\threads\\threads.txt", "\\pid\\%u\\win\\threads\\threads.txt" }) {
            std::snprintf(tbuf, sizeof(tbuf), fmt, pid);
            if (impl_->ReadVfsText(tbuf, thrText, 2ULL * 1024ULL * 1024ULL)) break;
        }
        if (!thrText.empty()) {
            std::size_t pos = 0;
            while (pos < thrText.size()) {
                std::size_t nl = thrText.find('\n', pos);
                if (nl == std::string::npos) nl = thrText.size();
                const std::string_view line(thrText.data() + pos, nl - pos);
                pos = nl + 1;
                if (line.empty() || line.front() == '#') continue;
                const auto toks = SplitWhitespace(line);
                for (std::size_t ti = 0; ti < toks.size(); ++ti) {
                    if (toks[ti] == "--" && ti + 1 < toks.size()) {
                        std::uint64_t val = 0;
                        if (ParseHexU64(toks[ti + 1], val)) pushCand(val);
                    }
                    std::uint64_t val = 0;
                    if (toks[ti].size() >= 8 && ParseHexU64(toks[ti], val)) pushCand(val);
                }
            }
        }

        // 3. Fallback: gather fTeb / private RW/RWX VADs (including batched Win11 multi-TEB VADs up to 2 MB).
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

    // Verify candidates in a scatter pass: NtTib.Self ([va+0x30] == va) && UniqueProcess ([va+0x40] == pid).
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
    // Over DMA the Gaming PC's disk file is unreachable; hash immutable PE header + section layout bytes (ASLR-independent).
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
    return Sha256Bytes(fingerprint);
}

bool IsDmaRuntimeAvailable() noexcept {
    HMODULE selfMod = GetModuleHandleW(nullptr);
    if (FindResourceW(selfMod, MAKEINTRESOURCEW(IDR_DLL_VMM), RT_RCDATA) != nullptr) return true;
    const std::wstring exeDir = GetExecutableDirectory();
    if (!exeDir.empty()) {
        if (HasAllRuntimeDllsInDir(exeDir) || HasAllRuntimeDllsInDir(exeDir + L"\\runtime")) return true;
        std::error_code ec;
        const auto parent = std::filesystem::path(exeDir).parent_path();
        if (!parent.empty() && HasAllRuntimeDllsInDir((parent / "runtime").wstring())) return true;
    }
    return false;
}

} // namespace szd
