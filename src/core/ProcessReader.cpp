#include "core/ProcessReader.hpp"

#include <TlHelp32.h>
#include <Psapi.h>
#include <bcrypt.h>
#include <algorithm>
#include <cctype>
#include <vector>

namespace szd {

namespace {

[[nodiscard]] bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::string WideToUtf8(std::wstring_view ws) {
    if (ws.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

[[nodiscard]] bool IsValidUserPtr(std::uintptr_t va) noexcept {
    return va >= 0x10000ULL && va <= 0x00007FFFFFFFFFFFULL;
}

} // namespace

bool ProcessReader::AttachByName(std::string_view processName, std::string& outError) {
    Detach();
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.IsValid()) {
        outError = "CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS) failed.";
        return false;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snap.Get(), &entry)) {
        outError = "Process32FirstW failed.";
        return false;
    }

    std::uint32_t matchedPid = 0;
    do {
        const std::string exeName = WideToUtf8(entry.szExeFile);
        if (EqualsIgnoreCaseAscii(exeName, processName)) {
            matchedPid = entry.th32ProcessID;
            break;
        }
    } while (Process32NextW(snap.Get(), &entry));

    if (matchedPid == 0) {
        outError = "Target process '" + std::string(processName) + "' is not running.";
        return false;
    }
    return AttachByPid(matchedPid, outError);
}

bool ProcessReader::AttachAutoStalzone(std::string& outError) {
    if (AttachByName("stalzonew.exe", outError)) return true;
    if (AttachByName("stalzone.exe", outError)) return true;

    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.IsValid()) {
        outError = "STALZONE process not running (failed to enumerate processes).";
        return false;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snap.Get(), &entry)) {
        outError = "STALZONE process not running.";
        return false;
    }

    std::uint32_t fallbackJvmPid = 0;
    do {
        const std::string exeName = WideToUtf8(entry.szExeFile);
        std::string lower = exeName;
        for (char& ch : lower) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        if (lower.find("stalzone") == std::string::npos &&
            lower != "javaw.exe" && lower != "java.exe") {
            continue;
        }
        std::string tmpErr;
        if (AttachByPid(entry.th32ProcessID, tmpErr)) {
            if (FindModule("jvm.dll").has_value()) {
                std::string pathLower = processPath_;
                for (char& ch : pathLower) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                if (pathLower.find("stalzone") != std::string::npos) {
                    outError.clear();
                    return true;
                }
                if (fallbackJvmPid == 0) fallbackJvmPid = entry.th32ProcessID;
            }
            Detach();
        }
    } while (Process32NextW(snap.Get(), &entry));

    if (fallbackJvmPid != 0) {
        return AttachByPid(fallbackJvmPid, outError);
    }

    outError = "Target process 'stalzonew.exe' / 'stalzone.exe' (with jvm.dll) is not running. Start the game first.";
    return false;
}

bool ProcessReader::AttachByPid(std::uint32_t pid, std::string& outError) {
    Detach();
    UniqueHandle proc(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
    if (!proc.IsValid()) {
        const DWORD err = GetLastError();
        outError = "OpenProcess(PID=" + std::to_string(pid) + ") failed (Win32 error " + std::to_string(err) + "). Run as Administrator if elevated.";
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
    process_.Reset();
    pid_ = 0;
    processPath_.clear();
    pageCache_.clear();
}

bool ProcessReader::ReadRaw(std::uintptr_t va, void* outBuf, std::size_t size) const {
    if (!process_.IsValid() || outBuf == nullptr || size == 0 || !IsValidUserPtr(va)) {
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
        if (!it->second.valid) {
            return false;
        }
        std::memcpy(outPage, it->second.bytes, 4096);
        return true;
    }

    CachedPage cp{};
    SIZE_T bytesRead = 0;
    if (process_.IsValid() && IsValidUserPtr(base) &&
        ReadProcessMemory(process_.Get(), reinterpret_cast<LPCVOID>(base), cp.bytes, 4096, &bytesRead) != FALSE &&
        bytesRead == 4096) {
        cp.valid = true;
        pageCache_.emplace(base, cp);
        std::memcpy(outPage, cp.bytes, 4096);
        return true;
    }

    cp.valid = false;
    pageCache_.emplace(base, cp);
    return false;
}

bool ProcessReader::ReadCached(std::uintptr_t va, void* outBuf, std::size_t size) const {
    if (!process_.IsValid() || outBuf == nullptr || size == 0 || !IsValidUserPtr(va)) {
        return false;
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
    if (!process_.IsValid()) {
        return std::nullopt;
    }

    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_));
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
                        const auto sec = Read<IMAGE_SECTION_HEADER>(secVa + static_cast<std::size_t>(i) * sizeof(IMAGE_SECTION_HEADER), false);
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

std::vector<MemoryRegionInfo> ProcessReader::QueryRegions(std::uintptr_t minVa, std::uintptr_t maxVa) const {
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
    if (mod.fullPath.empty()) {
        return {};
    }
    const int wlen = MultiByteToWideChar(CP_UTF8, 0, mod.fullPath.data(), static_cast<int>(mod.fullPath.size()), nullptr, 0);
    if (wlen <= 0) {
        return {};
    }
    std::wstring wpath(static_cast<std::size_t>(wlen), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, mod.fullPath.data(), static_cast<int>(mod.fullPath.size()), wpath.data(), wlen);

    UniqueHandle file(CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.IsValid()) {
        return {};
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
        return {};
    }

    DWORD hashObjLen = 0;
    DWORD cbData = 0;
    BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjLen), sizeof(DWORD), &cbData, 0);
    std::vector<std::uint8_t> hashObj(hashObjLen);
    std::uint8_t digest[32]{};

    if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), hashObjLen, nullptr, 0, 0) < 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return {};
    }

    std::vector<std::uint8_t> buf(65536);
    DWORD bytesRead = 0;
    while (ReadFile(file.Get(), buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr) != FALSE && bytesRead > 0) {
        BCryptHashData(hHash, buf.data(), bytesRead, 0);
    }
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

} // namespace szd
