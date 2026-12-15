#pragma once

#include <Windows.h>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace szd {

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

// Abstract read-only target process memory interface (RPM, DMA, or offline mock fixtures).
class IMemoryAccessor {
public:
    virtual ~IMemoryAccessor() = default;

    [[nodiscard]] virtual bool IsAttached() const noexcept = 0;
    [[nodiscard]] virtual std::uint32_t Pid() const noexcept = 0;
    [[nodiscard]] virtual std::string ProcessPath() const = 0;
    [[nodiscard]] virtual std::string ModeLabel() const = 0;
    [[nodiscard]] virtual std::string ReadCommandLine() const { return {}; }

    [[nodiscard]] virtual bool ReadRaw(std::uintptr_t va, void* outBuf, std::size_t size) const = 0;
    [[nodiscard]] virtual std::optional<RemoteModuleInfo> FindModule(std::string_view moduleName) const = 0;
    [[nodiscard]] virtual std::vector<RemoteModuleInfo> EnumerateModules() const { return {}; }
    [[nodiscard]] virtual std::vector<MemoryRegionInfo> QueryRegions(std::uintptr_t minVa, std::uintptr_t maxVa) const = 0;
    [[nodiscard]] virtual std::optional<MemoryRegionInfo> QueryRegionAt(std::uintptr_t va) const = 0;
    [[nodiscard]] virtual std::vector<std::uintptr_t> EnumerateThreadTebs() const = 0;
    [[nodiscard]] virtual std::string ComputeModuleFileSha256(const RemoteModuleInfo& mod) const = 0;
    [[nodiscard]] virtual std::string ComputeModulePeFingerprint(const RemoteModuleInfo& mod) const = 0;
};

} // namespace szd
