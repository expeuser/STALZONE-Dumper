#include "core/DmaInternal.hpp"
#include "common/CryptoUtil.hpp"
#include "common/StringUtil.hpp"
#include "resources/ResourceIds.hpp"

#include <array>
#include <filesystem>
#include <utility>

namespace szd::dma_detail {

namespace {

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
    HANDLE f = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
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

[[nodiscard]] bool ExtractResourceToFile(
    HMODULE selfMod,
    int resourceId,
    const std::wstring& targetPath,
    const wchar_t* displayName,
    std::string& outError
) {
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
    HANDLE outFile = CreateFileW(
        targetPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (outFile == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        if (FileMatchesBytes(targetPath, bytes, static_cast<std::size_t>(resSize))) {
            return true;
        }
        if (FileExistsWin32(targetPath)) {
            outError = "Staged DMA DLL '" + WideToUtf8(displayName) +
                       "' is locked by another process and differs from the embedded build (" +
                       FormatWin32ErrorMessage(err) + "). Close other sz_dumper instances and retry.";
            return false;
        }
        outError = "Failed to stage DMA DLL '" + WideToUtf8(displayName) + "': " + FormatWin32ErrorMessage(err) + ".";
        return false;
    }
    DWORD written = 0;
    while (written < resSize) {
        DWORD chunk = 0;
        if (WriteFile(outFile, bytes + written, resSize - written, &chunk, nullptr) == FALSE || chunk == 0) {
            const DWORD err = GetLastError();
            CloseHandle(outFile);
            outError = "Failed writing staged DMA DLL '" + WideToUtf8(displayName) + "': " + FormatWin32ErrorMessage(err) + ".";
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

} // namespace

void DmaVmmApi::Unload() noexcept {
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

std::vector<std::string> BuildDmaProbeCandidates(std::string_view rawArg) {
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

StagedRuntime PrepareDmaRuntime() {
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

    if (FindResourceW(selfMod, MAKEINTRESOURCEW(IDR_DLL_VMM), RT_RCDATA) != nullptr) {
        const std::wstring stageDir = GetRuntimeStagingDirectory();
        if (stageDir.empty()) {
            out.error = "Unable to resolve LOCALAPPDATA/TEMP directory for DMA runtime staging.";
            return out;
        }
        if (!hasSysVc) {
            const std::wstring vcPath = stageDir + L"\\vcruntime140.dll";
            std::string err;
            if (!ExtractResourceToFile(selfMod, IDR_DLL_VCRUNTIME140, vcPath, L"vcruntime140.dll", err)) {
                out.error = err;
                return out;
            }
            out.vcruntimePath = vcPath;
        }
        for (const auto& entry : kEmbeddedRuntimeDlls) {
            std::string err;
            if (!ExtractResourceToFile(
                    selfMod, entry.resourceId, stageDir + L"\\" + entry.fileName, entry.fileName, err)) {
                out.error = err;
                return out;
            }
        }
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
            outError = "Failed to load staged vcruntime140.dll: " + FormatWin32ErrorMessage(GetLastError()) + ".";
            api.Unload();
            return false;
        }
    }
    api.module = LoadLibraryExW(staged.vmmPath.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (api.module == nullptr) {
        outError = "Failed to load '" + WideToUtf8(staged.vmmPath) + "': " + FormatWin32ErrorMessage(GetLastError()) + ".";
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

bool HasDmaRuntimeResourcesOrFiles() noexcept {
    HMODULE selfMod = GetModuleHandleW(nullptr);
    if (FindResourceW(selfMod, MAKEINTRESOURCEW(IDR_DLL_VMM), RT_RCDATA) != nullptr) return true;
    const std::wstring exeDir = GetExecutableDirectory();
    if (!exeDir.empty()) {
        if (HasAllRuntimeDllsInDir(exeDir) || HasAllRuntimeDllsInDir(exeDir + L"\\runtime")) return true;
        const auto parent = std::filesystem::path(exeDir).parent_path();
        if (!parent.empty() && HasAllRuntimeDllsInDir((parent / "runtime").wstring())) return true;
    }
    return false;
}

} // namespace szd::dma_detail
