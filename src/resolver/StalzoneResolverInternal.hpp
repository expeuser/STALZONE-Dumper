#pragma once

#include "resolver/StalzoneResolver.hpp"

#include <bit>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace szd::resolver_detail {

[[nodiscard]] inline std::uint64_t ApplyAluOps(std::uint64_t v, const std::vector<AluOp>& ops) noexcept {
    for (const auto& op : ops) {
        switch (op.kind) {
            case AluOp::Kind::AddImm: v += op.imm; break;
            case AluOp::Kind::SubImm: v -= op.imm; break;
            case AluOp::Kind::XorImm: v ^= op.imm; break;
            case AluOp::Kind::RolImm: v = std::rotl(v, static_cast<int>(op.imm & 63ULL)); break;
            case AluOp::Kind::RorImm: v = std::rotr(v, static_cast<int>(op.imm & 63ULL)); break;
        }
    }
    return v;
}

[[nodiscard]] inline std::vector<AluOp> InvertAluOps(const std::vector<AluOp>& ops) {
    std::vector<AluOp> inv;
    inv.reserve(ops.size());
    for (auto it = ops.rbegin(); it != ops.rend(); ++it) {
        AluOp op = *it;
        if (op.kind == AluOp::Kind::AddImm) op.kind = AluOp::Kind::SubImm;
        else if (op.kind == AluOp::Kind::SubImm) op.kind = AluOp::Kind::AddImm;
        else if (op.kind == AluOp::Kind::RolImm) op.kind = AluOp::Kind::RorImm;
        else if (op.kind == AluOp::Kind::RorImm) op.kind = AluOp::Kind::RolImm;
        inv.push_back(op);
    }
    return inv;
}

[[nodiscard]] inline std::string FormatAluOps(const std::vector<AluOp>& ops) {
    std::string s;
    for (std::size_t i = 0; i < ops.size(); ++i) {
        if (i > 0) s += ' ';
        char buf[40]{};
        switch (ops[i].kind) {
            case AluOp::Kind::AddImm: std::snprintf(buf, sizeof(buf), "+0x%llX", static_cast<unsigned long long>(ops[i].imm)); break;
            case AluOp::Kind::SubImm: std::snprintf(buf, sizeof(buf), "-0x%llX", static_cast<unsigned long long>(ops[i].imm)); break;
            case AluOp::Kind::XorImm: std::snprintf(buf, sizeof(buf), "^0x%llX", static_cast<unsigned long long>(ops[i].imm)); break;
            case AluOp::Kind::RolImm: std::snprintf(buf, sizeof(buf), "rol(%llu)", static_cast<unsigned long long>(ops[i].imm & 63ULL)); break;
            case AluOp::Kind::RorImm: std::snprintf(buf, sizeof(buf), "ror(%llu)", static_cast<unsigned long long>(ops[i].imm & 63ULL)); break;
        }
        s += buf;
    }
    return s;
}

[[nodiscard]] inline bool SameAluOps(const std::vector<AluOp>& a, const std::vector<AluOp>& b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].kind != b[i].kind || a[i].imm != b[i].imm) return false;
    }
    return true;
}

[[nodiscard]] inline bool DecodeBitsToWorldDouble(
    std::uint64_t rawUnkeyed, const std::vector<AluOp>& ops, double& outVal
) noexcept {
    const std::uint64_t dec = ApplyAluOps(rawUnkeyed, ops);
    double d = 0.0;
    std::memcpy(&d, &dec, 8);
    if (!std::isfinite(d)) return false;
    const double a = std::fabs(d);
    if (a > 500000.0 || (a > 0.0 && a < 1e-4)) return false;
    outVal = d;
    return true;
}

[[nodiscard]] inline bool DecodeFloatBitsWithOps(
    std::uint32_t rawBits, const std::vector<AluOp>& ops, float& outVal
) noexcept {
    std::uint32_t v = rawBits;
    for (const auto& op : ops) {
        const std::uint32_t imm = static_cast<std::uint32_t>(op.imm & 0xFFFFFFFFULL);
        switch (op.kind) {
            case AluOp::Kind::AddImm: v += imm; break;
            case AluOp::Kind::SubImm: v -= imm; break;
            case AluOp::Kind::XorImm: v ^= imm; break;
            case AluOp::Kind::RolImm: v = std::rotl(v, static_cast<int>(imm & 31U)); break;
            case AluOp::Kind::RorImm: v = std::rotr(v, static_cast<int>(imm & 31U)); break;
        }
    }
    float f = 0.0f;
    std::memcpy(&f, &v, sizeof(float));
    if (!std::isfinite(f)) return false;
    outVal = f;
    return true;
}

[[nodiscard]] inline bool DecodeFloatWithChannel(
    std::uint32_t rawBits, const RotChannelInfo& ch, float& outVal
) noexcept {
    if (ch.floatProgram.valid) {
        std::uint64_t outBits = 0;
        if (EvalCodecProgram(ch.floatProgram, rawBits, ch.cipherKeyArg, outBits)) {
            const std::uint32_t u = static_cast<std::uint32_t>(outBits & 0xFFFFFFFFULL);
            float f = 0.0f;
            std::memcpy(&f, &u, sizeof(float));
            if (std::isfinite(f)) {
                outVal = f;
                return true;
            }
        }
    }
    if (!ch.floatDecodeOps.empty()) {
        return DecodeFloatBitsWithOps(rawBits, ch.floatDecodeOps, outVal);
    }
    return false;
}

} // namespace szd::resolver_detail
