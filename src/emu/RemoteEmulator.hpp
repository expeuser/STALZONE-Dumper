#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <unordered_map>
#include <vector>

struct uc_struct;
using uc_engine = struct uc_struct;

namespace szd {

class ProcessReader;

// Register snapshot: RAX RCX RDX RBX RSI RDI RBP R8 R9 R10 R11 R12 R13 R14 R15
using Regs15 = std::array<std::uint64_t, 15>;
using StopPredicate = std::function<std::optional<std::uintptr_t>(const Regs15&)>;

struct EmulatedCallSite {
    std::uintptr_t target = 0;
    std::uintptr_t rcx = 0;
};

// Local x86-64 Unicorn emulator backed on-demand by external ProcessReader pages.
class RemoteEmulator {
public:
    explicit RemoteEmulator(const ProcessReader& proc) noexcept;
    ~RemoteEmulator();

    RemoteEmulator(const RemoteEmulator&) = delete;
    RemoteEmulator& operator=(const RemoteEmulator&) = delete;

    [[nodiscard]] std::optional<std::uintptr_t> EmulateUntil(
        std::uintptr_t entry,
        std::uintptr_t rcx,
        const StopPredicate& stop,
        bool tryAllTebs = true,
        std::size_t maxInstructions = 60000
    );

    [[nodiscard]] std::optional<std::uint64_t> EmulateCall(
        std::uintptr_t entry,
        std::uintptr_t rcx,
        std::size_t maxInstructions = 25000
    );

    [[nodiscard]] std::vector<EmulatedCallSite> TraceCalls(
        std::uintptr_t entry,
        std::uintptr_t rcx,
        bool passDummyStreamInRdx = true,
        std::size_t maxInstructions = 25000
    );

    [[nodiscard]] bool EmulateJitMethod(
        std::uintptr_t entry,
        std::uintptr_t rdx,
        std::uint64_t r8,
        std::uint64_t r9,
        std::uint64_t xmm0Bits,
        std::uintptr_t r12Base,
        std::uint64_t& outRax,
        std::uint64_t& outXmm0Bits,
        std::uint64_t* outLastFailRip = nullptr,
        std::size_t maxInstructions = 25000,
        std::vector<std::uint64_t>* traceRips = nullptr
    );

    [[nodiscard]] std::uintptr_t WorkingTeb() const noexcept { return workingTeb_; }
    [[nodiscard]] std::size_t TebCount() const noexcept { return tebs_.size(); }

private:
    bool EnsureMachine();
    void DestroyMachine() noexcept;
    bool RunAttempt(
        std::uintptr_t entry,
        std::uintptr_t rcx,
        std::uintptr_t teb,
        const StopPredicate& stop,
        std::size_t maxInstructions,
        bool forceHooked,
        std::optional<std::uintptr_t>& outMatch
    );

    static bool OnUnmapped(uc_engine* uc, int type, std::uint64_t addr, int size, std::int64_t value, void* userData);
    static void OnMemWrite(uc_engine* uc, int type, std::uint64_t addr, int size, std::int64_t value, void* userData);
    static void OnCodeHook(uc_engine* uc, std::uint64_t addr, std::uint32_t size, void* userData);

    const ProcessReader& proc_;
    uc_engine* uc_ = nullptr;
    std::size_t mappedPages_ = 0;
    std::vector<std::uintptr_t> tebs_;
    std::uintptr_t workingTeb_ = 0;
    std::unordered_map<std::uintptr_t, std::uintptr_t> checkpoints_;
    std::vector<std::uintptr_t> dirtyPages_;

    // Per-run transient state for hooks
    const StopPredicate* activeStop_ = nullptr;
    std::optional<std::uintptr_t> activeMatch_;
    std::uintptr_t matchedRip_ = 0;
};

} // namespace szd
