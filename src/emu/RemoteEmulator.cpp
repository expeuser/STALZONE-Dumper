#include "emu/RemoteEmulator.hpp"

#include "core/ProcessReader.hpp"

#include <unicorn/unicorn.h>
#include <unicorn/x86.h>
#include <algorithm>
#include <cstring>

namespace szd {

namespace {

constexpr std::uint64_t kArenaBase = 0x100000000000ULL;
constexpr std::size_t kArenaSize = 0x20000;
constexpr std::uint64_t kDummyObj = kArenaBase + 0x1000ULL;
constexpr std::uint64_t kDummyVtable = kArenaBase + 0x2000ULL;
constexpr std::uint64_t kDummyRet = kArenaBase + 0x2800ULL;
constexpr std::uint64_t kStackTop = kArenaBase + 0x18008ULL;
constexpr std::uint64_t kReturnAddr = kArenaBase + 0x1F000ULL;
constexpr std::size_t kMaxMappedGamePages = 512;

constexpr std::array<int, 15> kGprIds{{
    UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
    UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_R8,
    UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12,
    UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
}};

} // namespace

RemoteEmulator::RemoteEmulator(const ProcessReader& proc) noexcept
    : proc_(proc) {}

RemoteEmulator::~RemoteEmulator() {
    DestroyMachine();
}

void RemoteEmulator::DestroyMachine() noexcept {
    if (uc_ != nullptr) {
        uc_close(uc_);
        uc_ = nullptr;
    }
    mappedPages_ = 0;
    dirtyPages_.clear();
}

bool RemoteEmulator::EnsureMachine() {
    if (uc_ != nullptr && mappedPages_ > kMaxMappedGamePages) {
        DestroyMachine();
    }
    if (uc_ != nullptr) {
        // Restore any dirty game pages modified by scratch writes inside helper calls.
        std::uint8_t pageBuf[4096]{};
        for (std::uintptr_t pg : dirtyPages_) {
            if (proc_.ReadPage(pg, pageBuf)) {
                uc_mem_write(uc_, pg, pageBuf, 4096);
            }
        }
        dirtyPages_.clear();
        return true;
    }

    if (uc_open(UC_ARCH_X86, UC_MODE_64, &uc_) != UC_ERR_OK || uc_ == nullptr) {
        uc_ = nullptr;
        return false;
    }
    (void)uc_ctl_set_cpu_model(uc_, UC_CPU_X86_HASWELL);
    if (uc_mem_map(uc_, kArenaBase, kArenaSize, UC_PROT_ALL) != UC_ERR_OK) {
        DestroyMachine();
        return false;
    }

    uc_hook hUnmapped = 0;
    uc_hook hWrite = 0;
    uc_hook_add(uc_, &hUnmapped, UC_HOOK_MEM_UNMAPPED, reinterpret_cast<void*>(&RemoteEmulator::OnUnmapped), this, 1, 0);
    uc_hook_add(uc_, &hWrite, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(&RemoteEmulator::OnMemWrite), this, 1, 0);
    return true;
}

bool RemoteEmulator::OnUnmapped(uc_engine* uc, int, std::uint64_t addr, int size, std::int64_t, void* userData) {
    auto* self = static_cast<RemoteEmulator*>(userData);
    if (self == nullptr || self->uc_ != uc || size <= 0) {
        return false;
    }
    const std::uint64_t first = addr & ~0xFFFULL;
    const std::uint64_t last = (addr + static_cast<std::uint64_t>(size) - 1ULL) & ~0xFFFULL;
    std::uint8_t pageBuf[4096]{};
    for (std::uint64_t pg = first;; pg += 0x1000ULL) {
        std::uint8_t existingByte = 0;
        if (uc_mem_read(uc, pg, &existingByte, 1) != UC_ERR_OK) {
            if (!self->proc_.ReadPage(static_cast<std::uintptr_t>(pg), pageBuf)) {
                return false;
            }
            const uc_err mapErr = uc_mem_map(uc, pg, 0x1000ULL, UC_PROT_ALL);
            if (mapErr != UC_ERR_OK && mapErr != UC_ERR_MAP) {
                return false;
            }
            if (mapErr == UC_ERR_OK) {
                uc_mem_write(uc, pg, pageBuf, 0x1000ULL);
                ++self->mappedPages_;
            }
        }
        if (pg == last) {
            break;
        }
    }
    return true;
}

void RemoteEmulator::OnMemWrite(uc_engine*, int, std::uint64_t addr, int size, std::int64_t, void* userData) {
    auto* self = static_cast<RemoteEmulator*>(userData);
    if (self == nullptr || size <= 0) {
        return;
    }
    if (addr >= kArenaBase && addr < kArenaBase + kArenaSize) {
        return;
    }
    const std::uintptr_t pg = static_cast<std::uintptr_t>(addr & ~0xFFFULL);
    if (std::find(self->dirtyPages_.begin(), self->dirtyPages_.end(), pg) == self->dirtyPages_.end()) {
        self->dirtyPages_.push_back(pg);
    }
}

void RemoteEmulator::OnCodeHook(uc_engine* uc, std::uint64_t addr, std::uint32_t, void* userData) {
    auto* self = static_cast<RemoteEmulator*>(userData);
    if (self == nullptr || self->activeStop_ == nullptr) {
        return;
    }
    Regs15 regs{};
    for (std::size_t i = 0; i < kGprIds.size(); ++i) {
        uc_reg_read(uc, kGprIds[i], &regs[i]);
    }
    if (const auto hit = (*self->activeStop_)(regs); hit.has_value()) {
        self->activeMatch_ = *hit;
        self->matchedRip_ = static_cast<std::uintptr_t>(addr);
        uc_emu_stop(uc);
    }
}

bool RemoteEmulator::RunAttempt(
    std::uintptr_t entry,
    std::uintptr_t rcx,
    std::uintptr_t teb,
    const StopPredicate& stop,
    std::size_t maxInstructions,
    bool forceHooked,
    std::optional<std::uintptr_t>& outMatch
) {
    outMatch.reset();
    if (!EnsureMachine()) {
        return false;
    }

    static const std::vector<std::uint8_t> zeros(kArenaSize, 0);
    uc_mem_write(uc_, kArenaBase, zeros.data(), kArenaSize);
    const std::uint64_t retAddr = kReturnAddr;
    uc_mem_write(uc_, kStackTop, &retAddr, sizeof(retAddr));

    std::uint64_t zero = 0;
    for (int reg : kGprIds) {
        uc_reg_write(uc_, reg, &zero);
    }
    std::uint64_t rflags = 2;
    std::uint64_t rsp = kStackTop;
    std::uint64_t rcxVal = static_cast<std::uint64_t>(rcx);
    std::uint64_t gsBase = static_cast<std::uint64_t>(teb);
    uc_reg_write(uc_, UC_X86_REG_RFLAGS, &rflags);
    uc_reg_write(uc_, UC_X86_REG_RSP, &rsp);
    uc_reg_write(uc_, UC_X86_REG_RCX, &rcxVal);
    uc_reg_write(uc_, UC_X86_REG_GS_BASE, &gsBase);

    if (!forceHooked) {
        if (const auto cpIt = checkpoints_.find(entry); cpIt != checkpoints_.end()) {
            const uc_err err = uc_emu_start(uc_, entry, cpIt->second, 0, maxInstructions);
            std::uint64_t rip = 0;
            uc_reg_read(uc_, UC_X86_REG_RIP, &rip);
            if (err == UC_ERR_OK && rip == cpIt->second) {
                Regs15 regs{};
                for (std::size_t i = 0; i < kGprIds.size(); ++i) {
                    uc_reg_read(uc_, kGprIds[i], &regs[i]);
                }
                if (const auto hit = stop(regs); hit.has_value()) {
                    outMatch = *hit;
                    return true;
                }
            }
            return RunAttempt(entry, rcx, teb, stop, maxInstructions, true, outMatch);
        }
    }

    activeStop_ = &stop;
    activeMatch_.reset();
    matchedRip_ = 0;

    uc_hook hCode = 0;
    uc_hook_add(uc_, &hCode, UC_HOOK_CODE, reinterpret_cast<void*>(&RemoteEmulator::OnCodeHook), this, 1, 0);
    (void)uc_emu_start(uc_, entry, kReturnAddr, 0, maxInstructions);
    uc_hook_del(uc_, hCode);
    activeStop_ = nullptr;

    if (activeMatch_.has_value()) {
        checkpoints_[entry] = matchedRip_;
        outMatch = activeMatch_;
        return true;
    }
    return false;
}

std::optional<std::uintptr_t> RemoteEmulator::EmulateUntil(
    std::uintptr_t entry,
    std::uintptr_t rcx,
    const StopPredicate& stop,
    bool tryAllTebs,
    std::size_t maxInstructions
) {
    if (entry == 0 || rcx == 0 || !stop) {
        return std::nullopt;
    }
    if (tebs_.empty()) {
        tebs_ = proc_.EnumerateThreadTebs();
    }

    if (workingTeb_ != 0) {
        std::optional<std::uintptr_t> match;
        if (RunAttempt(entry, rcx, workingTeb_, stop, maxInstructions, false, match)) {
            return match;
        }
        if (!tryAllTebs) {
            return std::nullopt;
        }
    }

    if (tebs_.empty()) {
        std::optional<std::uintptr_t> match;
        if (RunAttempt(entry, rcx, 0, stop, maxInstructions, false, match)) {
            return match;
        }
        return std::nullopt;
    }

    const std::size_t maxTebs = (std::min<std::size_t>)(tebs_.size(), 128);
    for (std::size_t i = 0; i < maxTebs; ++i) {
        const std::uintptr_t teb = tebs_[i];
        if (teb == workingTeb_) {
            continue;
        }
        std::optional<std::uintptr_t> match;
        if (RunAttempt(entry, rcx, teb, stop, maxInstructions, false, match)) {
            workingTeb_ = teb;
            return match;
        }
    }
    return std::nullopt;
}

namespace {

void InitArenaAndRegisters(
    uc_engine* uc,
    std::uintptr_t rcx,
    std::uintptr_t rdx,
    std::uintptr_t teb
) {
    static const std::vector<std::uint8_t> zeros(kArenaSize, 0);
    uc_mem_write(uc, kArenaBase, zeros.data(), kArenaSize);
    const std::uint64_t retAddr = kReturnAddr;
    uc_mem_write(uc, kStackTop, &retAddr, sizeof(retAddr));

    const std::uint64_t vt = kDummyVtable;
    uc_mem_write(uc, kDummyObj, &vt, sizeof(vt));
    std::array<std::uint64_t, 64> vtSlots{};
    vtSlots.fill(kDummyRet);
    uc_mem_write(uc, kDummyVtable, vtSlots.data(), sizeof(vtSlots));
    const std::uint8_t retByte = 0xC3U;
    uc_mem_write(uc, kDummyRet, &retByte, sizeof(retByte));

    std::uint64_t zero = 0;
    for (int reg : kGprIds) {
        uc_reg_write(uc, reg, &zero);
    }
    std::uint64_t rflags = 2;
    std::uint64_t rsp = kStackTop;
    std::uint64_t rcxVal = static_cast<std::uint64_t>(rcx);
    std::uint64_t rdxVal = static_cast<std::uint64_t>(rdx);
    std::uint64_t gsBase = static_cast<std::uint64_t>(teb);
    uc_reg_write(uc, UC_X86_REG_RFLAGS, &rflags);
    uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
    uc_reg_write(uc, UC_X86_REG_RCX, &rcxVal);
    uc_reg_write(uc, UC_X86_REG_RDX, &rdxVal);
    uc_reg_write(uc, UC_X86_REG_GS_BASE, &gsBase);
}

struct TraceState {
    std::vector<EmulatedCallSite>* sites = nullptr;
    bool pending = false;
    std::uintptr_t pendingRcx = 0;
};

void OnTraceCodeHook(uc_engine* uc, std::uint64_t addr, std::uint32_t size, void* userData) {
    auto* st = static_cast<TraceState*>(userData);
    if (st == nullptr || st->sites == nullptr) return;
    if (st->pending) {
        st->sites->push_back(EmulatedCallSite{ static_cast<std::uintptr_t>(addr), st->pendingRcx });
        st->pending = false;
    }
    std::array<std::uint8_t, 4> bytes{};
    const std::uint32_t take = (std::min<std::uint32_t>)(size, 4U);
    if (take < 2 || uc_mem_read(uc, addr, bytes.data(), take) != UC_ERR_OK) return;
    std::size_t at = ((bytes[0] & 0xF0U) == 0x40U) ? 1U : 0U;
    if (at >= take) return;
    const bool isCall = (bytes[at] == 0xE8U) ||
        (bytes[at] == 0xFFU && at + 1 < take && ((bytes[at + 1] >> 3U) & 7U) == 2U);
    if (isCall) {
        std::uint64_t rcxVal = 0;
        uc_reg_read(uc, UC_X86_REG_RCX, &rcxVal);
        st->pending = true;
        st->pendingRcx = static_cast<std::uintptr_t>(rcxVal);
    }
}

} // namespace

std::optional<std::uint64_t> RemoteEmulator::EmulateCall(
    std::uintptr_t entry,
    std::uintptr_t rcx,
    std::size_t maxInstructions
) {
    if (entry == 0) {
        return std::nullopt;
    }
    if (tebs_.empty()) {
        tebs_ = proc_.EnumerateThreadTebs();
    }

    auto tryTeb = [&](std::uintptr_t teb) -> std::optional<std::uint64_t> {
        if (!EnsureMachine()) return std::nullopt;
        InitArenaAndRegisters(uc_, rcx, static_cast<std::uintptr_t>(kDummyObj), teb);
        const uc_err err = uc_emu_start(uc_, entry, kReturnAddr, 0, maxInstructions);
        std::uint64_t rip = 0;
        uc_reg_read(uc_, UC_X86_REG_RIP, &rip);
        if (err != UC_ERR_OK || rip != kReturnAddr) {
            return std::nullopt;
        }
        std::uint64_t rax = 0;
        uc_reg_read(uc_, UC_X86_REG_RAX, &rax);
        return rax;
    };

    if (workingTeb_ != 0) {
        if (const auto res = tryTeb(workingTeb_); res.has_value()) {
            return res;
        }
    }
    if (tebs_.empty()) {
        return tryTeb(0);
    }
    const std::size_t maxTebs = (std::min<std::size_t>)(tebs_.size(), 64);
    for (std::size_t i = 0; i < maxTebs; ++i) {
        if (tebs_[i] == workingTeb_) continue;
        if (const auto res = tryTeb(tebs_[i]); res.has_value()) {
            workingTeb_ = tebs_[i];
            return res;
        }
    }
    return std::nullopt;
}

std::vector<EmulatedCallSite> RemoteEmulator::TraceCalls(
    std::uintptr_t entry,
    std::uintptr_t rcx,
    bool passDummyStreamInRdx,
    std::size_t maxInstructions
) {
    std::vector<EmulatedCallSite> best;
    if (entry == 0) return best;
    if (tebs_.empty()) {
        tebs_ = proc_.EnumerateThreadTebs();
    }

    const std::uintptr_t rdx = passDummyStreamInRdx ? static_cast<std::uintptr_t>(kDummyObj) : 0;
    auto runOnce = [&](std::uintptr_t teb, bool& returned) -> std::vector<EmulatedCallSite> {
        returned = false;
        std::vector<EmulatedCallSite> calls;
        if (!EnsureMachine()) return calls;
        InitArenaAndRegisters(uc_, rcx, rdx, teb);
        TraceState state{ &calls, false, 0 };
        uc_hook hCode = 0;
        uc_hook_add(uc_, &hCode, UC_HOOK_CODE, reinterpret_cast<void*>(&OnTraceCodeHook), &state, 1, 0);
        const uc_err err = uc_emu_start(uc_, entry, kReturnAddr, 0, maxInstructions);
        uc_hook_del(uc_, hCode);
        std::uint64_t rip = 0;
        uc_reg_read(uc_, UC_X86_REG_RIP, &rip);
        returned = (err == UC_ERR_OK && rip == kReturnAddr);
        return calls;
    };

    std::vector<std::uintptr_t> order;
    if (workingTeb_ != 0) order.push_back(workingTeb_);
    for (std::uintptr_t t : tebs_) {
        if (t != workingTeb_) order.push_back(t);
        if (order.size() >= 24) break;
    }
    if (order.empty()) order.push_back(0);

    for (std::uintptr_t teb : order) {
        bool returned = false;
        auto calls = runOnce(teb, returned);
        if (returned) {
            workingTeb_ = teb;
            return calls;
        }
        if (calls.size() > best.size()) {
            best = std::move(calls);
        }
    }
    return best;
}

bool RemoteEmulator::EmulateJitMethod(
    std::uintptr_t entry,
    std::uintptr_t rdx,
    std::uint64_t r8,
    std::uint64_t r9,
    std::uint64_t xmm0Bits,
    std::uintptr_t r12Base,
    std::uint64_t& outRax,
    std::uint64_t& outXmm0Bits,
    std::uint64_t* outLastFailRip,
    std::size_t maxInstructions,
    std::vector<std::uint64_t>* traceRips
) {
    outRax = 0;
    outXmm0Bits = 0;
    if (outLastFailRip) *outLastFailRip = 0;
    if (entry == 0 || !EnsureMachine()) {
        return false;
    }

    // Enable SSE + AVX (CR0.MP=1, CR0.EM=0, CR4.OSFXSR=1, CR4.OSXMMEXCPT=1, CR4.OSXSAVE=1)
    std::uint64_t cr0 = 0, cr4 = 0;
    uc_reg_read(uc_, UC_X86_REG_CR0, &cr0);
    uc_reg_read(uc_, UC_X86_REG_CR4, &cr4);
    cr0 = (cr0 & ~0x4ULL) | 0x2ULL;
    cr4 |= (1ULL << 9) | (1ULL << 10) | (1ULL << 18);
    uc_reg_write(uc_, UC_X86_REG_CR0, &cr0);
    uc_reg_write(uc_, UC_X86_REG_CR4, &cr4);

    static const std::vector<std::uint8_t> zeros(kArenaSize, 0);
    uc_mem_write(uc_, kArenaBase, zeros.data(), kArenaSize);
    const std::uint64_t retAddr = kReturnAddr;
    uc_mem_write(uc_, kStackTop, &retAddr, sizeof(retAddr));

    std::uint64_t zero = 0;
    for (int reg : kGprIds) {
        uc_reg_write(uc_, reg, &zero);
    }
    std::uint64_t rflags = 2;
    std::uint64_t rsp = kStackTop;
    std::uint64_t rdxVal = static_cast<std::uint64_t>(rdx);
    std::uint64_t r12Val = static_cast<std::uint64_t>(r12Base);
    if (tebs_.empty()) {
        tebs_ = proc_.EnumerateThreadTebs();
    }
    const std::uint64_t gsBase = workingTeb_ != 0
        ? static_cast<std::uint64_t>(workingTeb_)
        : (tebs_.empty() ? 0ULL : static_cast<std::uint64_t>(tebs_.front()));
    uc_reg_write(uc_, UC_X86_REG_RFLAGS, &rflags);
    uc_reg_write(uc_, UC_X86_REG_RSP, &rsp);
    uc_reg_write(uc_, UC_X86_REG_RDX, &rdxVal);
    uc_reg_write(uc_, UC_X86_REG_R8, &r8);
    uc_reg_write(uc_, UC_X86_REG_R9, &r9);
    uc_reg_write(uc_, UC_X86_REG_R12, &r12Val);
    if (gsBase != 0) {
        uc_reg_write(uc_, UC_X86_REG_GS_BASE, &gsBase);
    }

    std::uint8_t xmmBuf[16]{};
    std::memcpy(xmmBuf, &xmm0Bits, sizeof(xmm0Bits));
    uc_reg_write(uc_, UC_X86_REG_XMM0, xmmBuf);

    uc_hook hTrace = 0;
    if (traceRips != nullptr) {
        auto cb = +[](uc_engine*, std::uint64_t addr, std::uint32_t, void* ud) {
            auto* vec = static_cast<std::vector<std::uint64_t>*>(ud);
            if (vec->size() < 200) vec->push_back(addr);
        };
        uc_hook_add(uc_, &hTrace, UC_HOOK_CODE, reinterpret_cast<void*>(cb), traceRips, 1, 0);
    }
    const uc_err err = uc_emu_start(uc_, entry, kReturnAddr, 0, maxInstructions);
    if (hTrace != 0) uc_hook_del(uc_, hTrace);
    std::uint64_t rip = 0;
    uc_reg_read(uc_, UC_X86_REG_RIP, &rip);
    if (err != UC_ERR_OK || rip != kReturnAddr) {
        if (outLastFailRip) *outLastFailRip = rip;
        return false;
    }
    uc_reg_read(uc_, UC_X86_REG_RAX, &outRax);
    uc_reg_read(uc_, UC_X86_REG_XMM0, xmmBuf);
    std::memcpy(&outXmm0Bits, xmmBuf, sizeof(outXmm0Bits));
    return true;
}

} // namespace szd
