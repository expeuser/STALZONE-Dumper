#pragma once

#include <Windows.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace szd {

class DmaBackend;

enum class AccessMode {
    LocalRpm,
    DmaFpga
};

class UniqueHandle {
public:
    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE h) noexcept : handle_(h) {}
    ~UniqueHandle() { Reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.Release()) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            Reset(other.Release());
        }
        return *this;
    }

    void Reset(HANDLE newHandle = nullptr) noexcept {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
        handle_ = newHandle;
    }

    HANDLE Release() noexcept {
        HANDLE h = handle_;
        handle_ = nullptr;
        return h;
    }

    [[nodiscard]] HANDLE Get() const noexcept { return handle_; }
    [[nodiscard]] bool IsValid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE handle_ = nullptr;
};

struct RemoteModuleInfo {
    std::string name;
    std::string fullPath;
    std::uintptr_t base = 0;
    std::size_t imageSize = 0;
    std::uint32_t timeDateStamp = 0;
    std::uintptr_t rdataStart = 0;
    std::uintptr_t rdataEnd = 0;
    std::uintptr_t textStart = 0;
    std::uintptr_t textEnd = 0;
};

struct MemoryRegionInfo {
    std::uintptr_t base = 0;
    std::uintptr_t allocBase = 0;
    std::size_t size = 0;
    DWORD state = 0;
    DWORD type = 0;
    DWORD protect = 0;

    [[nodiscard]] std::uintptr_t End() const noexcept { return base + size; }
    [[nodiscard]] bool IsCommittedReadable() const noexcept {
        if (state != MEM_COMMIT || (protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
            return false;
        }
        const DWORD p = protect & 0xFFU;
        return p == PAGE_READONLY || p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
               p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
    }
};

// Read-only external Windows process memory accessor with 4 KB page caching.
// Supports both local ReadProcessMemory and remote universal MemProcFS/LeechCore DMA.
class ProcessReader {
public:
    ProcessReader() noexcept;
    ~ProcessReader();

    ProcessReader(const ProcessReader&) = delete;
    ProcessReader& operator=(const ProcessReader&) = delete;

    bool EnableDmaMode(
        std::string_view deviceArg,
        std::string& outError,
        bool verbose = false,
        std::string_view memmapPath = {}
    );
    void DisableDmaMode() noexcept;
    [[nodiscard]] AccessMode Mode() const noexcept { return mode_; }
    [[nodiscard]] bool IsDmaMode() const noexcept { return mode_ == AccessMode::DmaFpga; }
    [[nodiscard]] std::string DmaDeviceArg() const;
    [[nodiscard]] std::string ModeLabel() const;

    bool AttachByName(std::string_view processName, std::string& outError);
    bool AttachAutoStalzone(std::string& outError);
    bool AttachByPid(std::uint32_t pid, std::string& outError);
    void Detach() noexcept;

    [[nodiscard]] bool IsAttached() const noexcept;
    [[nodiscard]] std::uint32_t Pid() const noexcept;
    [[nodiscard]] std::string ProcessPath() const;

    void ClearPageCache() noexcept {
        pageCache_.clear();
        cacheOrder_.clear();
    }
    void PrefetchRange(std::uintptr_t va, std::size_t size) const;

    [[nodiscard]] bool ReadRaw(std::uintptr_t va, void* outBuf, std::size_t size) const;
    [[nodiscard]] bool ReadCached(std::uintptr_t va, void* outBuf, std::size_t size) const;
    [[nodiscard]] bool ReadPage(std::uintptr_t pageAlignedVa, std::uint8_t outPage[4096]) const;

    template <typename T>
    [[nodiscard]] std::optional<T> Read(std::uintptr_t va, bool useCache = true) const {
        T val{};
        const bool ok = useCache ? ReadCached(va, &val, sizeof(T)) : ReadRaw(va, &val, sizeof(T));
        if (!ok) {
            return std::nullopt;
        }
        return val;
    }

    [[nodiscard]] std::optional<RemoteModuleInfo> FindModule(std::string_view moduleName) const;
    [[nodiscard]] std::vector<MemoryRegionInfo> QueryRegions(std::uintptr_t minVa = 0, std::uintptr_t maxVa = 0x00007FFFFFFFFFFFULL) const;
    [[nodiscard]] std::optional<MemoryRegionInfo> QueryRegionAt(std::uintptr_t va) const;
    [[nodiscard]] std::vector<std::uintptr_t> EnumerateThreadTebs() const;
    [[nodiscard]] std::string ComputeModuleFileSha256(const RemoteModuleInfo& mod) const;
    [[nodiscard]] std::string ComputeModulePeFingerprint(const RemoteModuleInfo& mod) const;

    // Test / diagnostic helper: current cached 4 KB page count.
    [[nodiscard]] std::size_t CachedPageCount() const noexcept { return pageCache_.size(); }

private:
    static constexpr std::size_t kMaxCachedPages = 16384; // ~64 MB cap

    void CachePageStore(std::uintptr_t pageBase, const std::uint8_t bytes[4096]) const;

    AccessMode mode_ = AccessMode::LocalRpm;
    std::unique_ptr<DmaBackend> dma_;
    UniqueHandle process_;
    std::uint32_t pid_ = 0;
    std::string processPath_;

    struct CachedPage {
        std::uint8_t bytes[4096]{};
        std::list<std::uintptr_t>::iterator orderIt;
    };
    mutable std::list<std::uintptr_t> cacheOrder_;
    mutable std::unordered_map<std::uintptr_t, CachedPage> pageCache_;
};

} // namespace szd
