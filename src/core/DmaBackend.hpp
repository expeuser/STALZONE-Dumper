#pragma once

#include "core/ProcessReader.hpp"

#include <Windows.h>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace szd {

// Dynamically loads MemProcFS (vmm.dll / leechcore.dll / FTD3XX*.dll) on demand and
// executes all process/module/memory/VAD/TEB primitives over universal DMA hardware
// (CaptainDMA 35T/75T/100T, ScreamerM2, PCIeSquirrel, Enigma X1, ZDMA, StarkDMA, RaptorDMA,
// Xilinx SP605/AC701, FT2232H, USB3380, RawUDP, and any LeechCore device/dump).
class DmaBackend {
public:
    DmaBackend() = default;
    ~DmaBackend();

    DmaBackend(const DmaBackend&) = delete;
    DmaBackend& operator=(const DmaBackend&) = delete;

    // Connects to MemProcFS DMA device. Empty/"auto" probes all popular FPGA/DMA presets;
    // board aliases (captain, screamer, squirrel, enigma, zdma, etc.) probe FT601 algorithms.
    bool Connect(
        std::string_view deviceArg,
        std::string& outError,
        bool verbose = false,
        std::string_view memmapPath = {}
    );
    void Disconnect() noexcept;

    [[nodiscard]] bool IsConnected() const noexcept;
    [[nodiscard]] std::string ActiveDeviceArg() const;
    [[nodiscard]] std::string RuntimeSourceLabel() const;

    bool AttachByName(std::string_view processName, std::string& outError);
    bool AttachAutoStalzone(std::string& outError);
    bool AttachByPid(std::uint32_t pid, std::string& outError);
    void DetachProcess() noexcept;
    void RefreshCaches() noexcept;

    [[nodiscard]] bool IsAttached() const noexcept;
    [[nodiscard]] std::uint32_t Pid() const noexcept;
    [[nodiscard]] std::string ProcessPath() const;
    [[nodiscard]] std::string ReadCommandLine() const;

    [[nodiscard]] bool ReadRaw(std::uintptr_t va, void* outBuf, std::size_t size, bool noCache = true) const;
    // Fetches multiple 4 KB aligned pages in minimal USB3/PCIe scatter round-trips.
    void ReadPagesScatter(
        const std::vector<std::uintptr_t>& pageBases,
        std::vector<std::vector<std::uint8_t>>& outPages,
        std::vector<bool>& outValid,
        bool noCache = false
    ) const;

    [[nodiscard]] std::optional<RemoteModuleInfo> FindModule(std::string_view moduleName) const;
    [[nodiscard]] std::vector<RemoteModuleInfo> EnumerateModules() const;
    [[nodiscard]] std::vector<MemoryRegionInfo> QueryRegions(std::uintptr_t minVa, std::uintptr_t maxVa) const;
    [[nodiscard]] std::optional<MemoryRegionInfo> QueryRegionAt(std::uintptr_t va) const;
    [[nodiscard]] std::vector<std::uintptr_t> EnumerateThreadTebs() const;
    [[nodiscard]] std::string ComputeModuleDigestSha256(const RemoteModuleInfo& mod) const;

private:
    struct Impl;
    Impl* impl_ = nullptr;
};

// Returns true if MemProcFS DLLs are available (side-by-side, runtime/, or embedded RCDATA resources).
[[nodiscard]] bool IsDmaRuntimeAvailable() noexcept;

} // namespace szd
