#pragma once

#include "core/MemoryAccessor.hpp"

#include <Windows.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace szd::dma_detail {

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

    void Unload() noexcept;
};

struct StagedRuntime {
    bool ok = false;
    std::wstring dir;
    std::wstring vmmPath;
    std::wstring vcruntimePath;
    std::string sourceLabel;
    std::string error;
};

[[nodiscard]] StagedRuntime PrepareDmaRuntime();
[[nodiscard]] bool LoadDmaApi(DmaVmmApi& api, std::string& outError);
[[nodiscard]] bool HasDmaRuntimeResourcesOrFiles() noexcept;
[[nodiscard]] std::vector<std::string> BuildDmaProbeCandidates(std::string_view rawArg);

struct VadSpan {
    std::uintptr_t start = 0;
    std::uintptr_t end = 0; // exclusive
    DWORD type = MEM_PRIVATE;
    DWORD protect = PAGE_NOACCESS;
    std::uint32_t commitPages = 0;
    bool memCommit = false;
    bool isLargePriv = false;
};

struct PteRange {
    std::uintptr_t start = 0;
    std::uintptr_t end = 0;
    DWORD protect = PAGE_READONLY;
};

[[nodiscard]] DWORD VadProtToWin32(std::uint32_t prot) noexcept;
[[nodiscard]] std::vector<VadSpan> ParseVadEntriesBuffer(const std::uint8_t* rawVad, bool splitLargePriv = true);
[[nodiscard]] std::vector<PteRange> ParsePteText(std::string_view pteText);
[[nodiscard]] std::vector<MemoryRegionInfo> BuildMergedRegions(
    std::vector<VadSpan> vads,
    std::vector<PteRange> ptes
);
void ParseThreadsTextTebs(
    std::string_view thrText,
    std::vector<std::uintptr_t>& outCandidates,
    std::unordered_set<std::uintptr_t>& seen
);

} // namespace szd::dma_detail
