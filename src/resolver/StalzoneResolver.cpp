#include "resolver/StalzoneResolver.hpp"

#include "core/ProcessReader.hpp"
#include "emu/RemoteEmulator.hpp"
#include "resolver/SdkResolvers.hpp"
#include "resolver/StaticAnalyzer.hpp"

#include <Windows.h>
#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <unordered_map>
#include <unordered_set>

namespace szd {

namespace {

[[nodiscard]] bool IsJdkLibraryClass(std::string_view name) noexcept {
    constexpr std::string_view kPrefixes[] = {
        "java/", "javax/", "sun/", "jdk/", "com/sun/", "com/oracle/",
        "org/ietf/", "org/omg/", "org/w3c/", "org/xml/", "org/lwjgl/",
        "io/netty/", "com/google/", "org/apache/", "it/unimi/", "kotlin/",
        "org/tinylog/", "org/bytedeco/", "com/fasterxml/", "org/jgrapht/",
        "org/jctools/", "org/whispersystems/", "net/objecthunter/", "com/vladsch/",
        "com/squarespace/", "khttp/", "imgui/"
    };
    if (name.empty() || name.front() == '[') return true;
    for (auto p : kPrefixes) {
        if (name.size() >= p.size() && name.substr(0, p.size()) == p) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool ContainsStr(const std::vector<std::string>& pool, std::string_view needle) noexcept {
    for (const auto& s : pool) {
        if (s.find(needle) != std::string::npos) return true;
    }
    return false;
}

[[nodiscard]] bool ContainsExactStr(const std::vector<std::string>& pool, std::string_view exact) noexcept {
    for (const auto& s : pool) {
        if (s == exact) return true;
    }
    return false;
}

struct DecryptorRefClass {
    const LoadedClass* cls = nullptr;
    std::uint16_t operandIndex = 0;
    bool isLinkedCache = false;
    std::uint8_t getOpcode = 0;
    std::vector<std::vector<std::uint8_t>> bytecodes;
};

[[nodiscard]] std::uint16_t PackPair(std::uint8_t a, std::uint8_t b) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(a) << 8) | b);
}

void AppendBytecodeIndices(
    const DecryptorRefClass& dc,
    std::uint8_t learnedGetOp,
    std::uint8_t sipushOp,
    std::uint8_t aaloadOp,
    std::size_t strCount,
    std::unordered_set<std::int32_t>& outIndices
) {
    const std::uint8_t k0 = dc.isLinkedCache
        ? static_cast<std::uint8_t>(dc.operandIndex & 0xFFU)
        : static_cast<std::uint8_t>((dc.operandIndex >> 8) & 0xFFU);
    const std::uint8_t k1 = dc.isLinkedCache
        ? static_cast<std::uint8_t>((dc.operandIndex >> 8) & 0xFFU)
        : static_cast<std::uint8_t>(dc.operandIndex & 0xFFU);
    const std::uint8_t wantGetOp = (dc.getOpcode != 0) ? dc.getOpcode : (dc.isLinkedCache ? learnedGetOp : 0);

    for (const auto& code : dc.bytecodes) {
        if (code.size() < 7) continue;
        for (std::size_t i = 0; i + 6 < code.size(); ++i) {
            if (wantGetOp != 0 && code[i] != wantGetOp) continue;
            if (code[i + 1] != k0 || code[i + 2] != k1) continue;
            std::size_t p = i + 3;
            while (p < code.size() && code[p] == 0x00 && p < i + 6) ++p;
            if (p + 3 < code.size() && code[p] == sipushOp) {
                std::size_t after = p + 3;
                while (after < code.size() && code[after] == 0x00 && after < p + 5) ++after;
                if (after < code.size() && code[after] == aaloadOp) {
                    const std::int16_t s = static_cast<std::int16_t>(
                        (static_cast<std::uint16_t>(code[p + 1]) << 8) | code[p + 2]);
                    if (s >= 0 && static_cast<std::size_t>(s) < strCount) {
                        outIndices.insert(static_cast<std::int32_t>(s));
                    }
                }
            }
        }
    }
}

[[nodiscard]] std::uint64_t ApplyAluOps(std::uint64_t v, const std::vector<AluOp>& ops) noexcept {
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

[[nodiscard]] std::vector<AluOp> InvertAluOps(const std::vector<AluOp>& ops) {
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

[[nodiscard]] std::string FormatAluOps(const std::vector<AluOp>& ops) {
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

[[nodiscard]] bool SameAluOps(const std::vector<AluOp>& a, const std::vector<AluOp>& b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].kind != b[i].kind || a[i].imm != b[i].imm) return false;
    }
    return true;
}

struct SymReg {
    bool isConst = false;
    std::uint64_t constVal = 0;
    std::vector<AluOp> ops;
};

struct AluPipelineCandidate {
    std::vector<AluOp> decodeOps;
    std::vector<AluOp> encodeRawOps;
    bool pairedWithDiffConstant = false;
};

// Scans a linear JIT region backwards/forwards around 64-bit imm loads feeding vmovq xmm, r64.
// Emits both direct decode pipelines and inverted encode pipelines so either direction resolves automatically.
[[nodiscard]] std::vector<std::vector<AluOp>> ExtractAluPipelinesFromJit(const std::uint8_t* code, std::size_t len) {
    std::vector<std::vector<AluOp>> out;
    auto pushUnique = [&](std::vector<AluOp> ops) {
        if (ops.empty() || ops.size() > 8) return;
        bool hasLargeImm = false;
        for (const auto& o : ops) {
            if (o.kind != AluOp::Kind::RolImm && o.kind != AluOp::Kind::RorImm && o.imm > (1ULL << 40)) {
                hasLargeImm = true;
                break;
            }
        }
        if (!hasLargeImm) return;
        for (const auto& existing : out) {
            if (SameAluOps(existing, ops)) return;
        }
        out.push_back(std::move(ops));
    };

    for (std::size_t start = 0; start + 14 < len; ++start) {
        // Trigger scan on REX.W mov r64, imm64 (0x48..0x4F, 0xB8..0xBF) with large literal
        if ((code[start] & 0xF8U) != 0x48U || (code[start] & 0x08U) == 0U) continue;
        if (code[start + 1] < 0xB8U || code[start + 1] > 0xBFU) continue;
        std::uint64_t firstImm = 0;
        std::memcpy(&firstImm, code + start + 2, 8);
        if (firstImm <= (1ULL << 40) || firstImm == 0xFFFFFFFFFFFFFFFFULL) continue;

        SymReg regs[16]{};
        std::size_t p = start;
        std::size_t steps = 0;
        bool hitVmovq = false;
        while (p < len && steps < 32) {
            ++steps;
            // vmovq r64, xmm? (C4 C1/E1 F9 7E modrm) -> resets target to fresh input
            if (p + 5 <= len && code[p] == 0xC4 && (code[p + 1] == 0xC1 || code[p + 1] == 0xE1) &&
                code[p + 2] == 0xF9 && code[p + 3] == 0x7E && code[p + 4] >= 0xC0) {
                const int bbit = (code[p + 1] & 0x20U) ? 0 : 8;
                const int rm = (code[p + 4] & 7) + bbit;
                regs[rm] = SymReg{};
                p += 5;
                continue;
            }
            // vmovq xmm?, r64 (C4 C1/E1 F9 6E modrm) -> emits decode & inverse
            if (p + 5 <= len && code[p] == 0xC4 && (code[p + 1] == 0xC1 || code[p + 1] == 0xE1) &&
                code[p + 2] == 0xF9 && code[p + 3] == 0x6E && code[p + 4] >= 0xC0) {
                const int bbit = (code[p + 1] & 0x20U) ? 0 : 8;
                const int rm = (code[p + 4] & 7) + bbit;
                if (!regs[rm].isConst && !regs[rm].ops.empty()) {
                    pushUnique(regs[rm].ops);
                    pushUnique(InvertAluOps(regs[rm].ops));
                }
                hitVmovq = true;
                p += 5;
                break;
            }
            // Non-REX 2-byte mov rsp-spill or simple nop (0x90)
            if (code[p] == 0x90) { ++p; continue; }
            if ((code[p] & 0xF0U) != 0x40U) break;
            const std::uint8_t rex = code[p];
            const bool rexW = (rex & 0x08U) != 0U;
            const int rexR = (rex & 0x04U) ? 8 : 0;
            const int rexB = (rex & 0x01U) ? 8 : 0;
            if (!rexW || p + 2 > len) break;
            const std::uint8_t op = code[p + 1];

            // mov r64, imm64
            if (op >= 0xB8U && op <= 0xBFU) {
                if (p + 10 > len) break;
                const int dst = (op - 0xB8U) + rexB;
                std::uint64_t imm = 0;
                std::memcpy(&imm, code + p + 2, 8);
                regs[dst].isConst = true;
                regs[dst].constVal = imm;
                regs[dst].ops.clear();
                p += 10;
                continue;
            }
            if (p + 3 > len) break;
            const std::uint8_t modrm = code[p + 2];
            const int reg = ((modrm >> 3) & 7) + rexR;
            const int rm = (modrm & 7) + rexB;

            // Skip stack store [rsp + disp8] (mov [rsp+disp8], r64) so mid-pipeline spills continue cleanly
            if (op == 0x89 && modrm < 0xC0 && (modrm & 0xC7U) == 0x44U && p + 5 <= len && code[p + 3] == 0x24) {
                p += 5;
                continue;
            }
            if (modrm < 0xC0U) break;

            if (op == 0x89) { regs[rm] = regs[reg]; p += 3; continue; }
            if (op == 0x8B) { regs[reg] = regs[rm]; p += 3; continue; }

            if (op == 0x01 || op == 0x03 || op == 0x29 || op == 0x2B || op == 0x31 || op == 0x33) {
                const bool rmDst = (op == 0x01 || op == 0x29 || op == 0x31);
                const int dst = rmDst ? rm : reg;
                const int src = rmDst ? reg : rm;
                const bool isSub = (op == 0x29 || op == 0x2B);
                const bool isXor = (op == 0x31 || op == 0x33);
                const AluOp::Kind k = isXor ? AluOp::Kind::XorImm : (isSub ? AluOp::Kind::SubImm : AluOp::Kind::AddImm);
                if (regs[src].isConst) {
                    if (!regs[dst].isConst) regs[dst].ops.push_back(AluOp{ k, regs[src].constVal });
                } else if (regs[dst].isConst && !isSub) {
                    std::uint64_t c = regs[dst].constVal;
                    regs[dst] = regs[src];
                    regs[dst].ops.push_back(AluOp{ k, c });
                } else {
                    break;
                }
                p += 3;
                continue;
            }
            if (op == 0x81 && p + 7 <= len) {
                const int subop = (modrm >> 3) & 7;
                std::int32_t s32 = 0;
                std::memcpy(&s32, code + p + 3, 4);
                const std::uint64_t u64 = static_cast<std::uint64_t>(static_cast<std::int64_t>(s32));
                if (subop == 0) regs[rm].ops.push_back(AluOp{ AluOp::Kind::AddImm, u64 });
                else if (subop == 5) regs[rm].ops.push_back(AluOp{ AluOp::Kind::SubImm, u64 });
                else if (subop == 6) regs[rm].ops.push_back(AluOp{ AluOp::Kind::XorImm, u64 });
                else break;
                p += 7;
                continue;
            }
            if (op == 0xC1 && p + 4 <= len) {
                const int subop = (modrm >> 3) & 7;
                const std::uint8_t sh = code[p + 3] & 63U;
                if (subop == 0) regs[rm].ops.push_back(AluOp{ AluOp::Kind::RolImm, sh });
                else if (subop == 1) regs[rm].ops.push_back(AluOp{ AluOp::Kind::RorImm, sh });
                else break;
                p += 4;
                continue;
            }
            break;
        }
        if (!hitVmovq && p < len) {
            // Also emit encoders terminated right before stack-spill/call when result sits in any register
            for (int r = 0; r < 16; ++r) {
                if (!regs[r].isConst && !regs[r].ops.empty()) {
                    pushUnique(InvertAluOps(regs[r].ops));
                }
            }
        }
    }
    return out;
}

[[nodiscard]] bool DecodeBitsToWorldDouble(std::uint64_t rawUnkeyed, const std::vector<AluOp>& ops, double& outVal) noexcept {
    const std::uint64_t dec = ApplyAluOps(rawUnkeyed, ops);
    double d = 0.0;
    std::memcpy(&d, &dec, 8);
    if (!std::isfinite(d)) return false;
    const double a = std::fabs(d);
    if (a > 500000.0 || (a > 0.0 && a < 1e-4)) return false;
    outVal = d;
    return true;
}

[[nodiscard]] bool DecodeFloatBitsWithOps(std::uint32_t rawBits, const std::vector<AluOp>& ops, float& outVal) noexcept {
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

[[nodiscard]] bool DecodeFloatWithChannel(std::uint32_t rawBits, const RotChannelInfo& ch, float& outVal) noexcept {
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

// Reorders raw field list offsets according to colMajorOrder [m00, m01, ..., m33]
[[nodiscard]] std::string ClassifyMatrixRole(const std::array<float, 16>& m) noexcept {
    const float diagSum = m[0] + m[5] + m[10] + m[15];
    const bool isId = std::fabs(m[0] - 1.0f) < 1e-3f && std::fabs(m[5] - 1.0f) < 1e-3f &&
                      std::fabs(m[10] - 1.0f) < 1e-3f && std::fabs(m[15] - 1.0f) < 1e-3f &&
                      std::fabs(m[1]) < 1e-3f && std::fabs(m[2]) < 1e-3f && std::fabs(m[4]) < 1e-3f &&
                      std::fabs(m[6]) < 1e-3f && std::fabs(m[8]) < 1e-3f && std::fabs(m[9]) < 1e-3f &&
                      std::fabs(m[12]) < 1e-3f && std::fabs(m[13]) < 1e-3f && std::fabs(m[14]) < 1e-3f;
    if (isId) return "Identity";
    if (std::fabs(m[11] + 1.0f) < 0.05f && std::fabs(m[15]) < 0.15f && m[0] > 0.05f && m[5] > 0.05f) {
        if (std::fabs(m[13]) > 0.05f || std::fabs(m[15]) > 0.01f) return "ObliqueProjection";
        return "PerspectiveProjection";
    }
    if (std::fabs(m[15] - 1.0f) < 0.01f && std::fabs(m[12] + 1.0f) < 0.05f &&
        std::fabs(m[13] - 1.0f) < 0.05f && std::fabs(m[14]) > 0.5f &&
        std::fabs(m[0]) < 0.02f && std::fabs(m[5]) < 0.02f) {
        return "GuiOrtho";
    }
    const float r0 = m[0] * m[0] + m[1] * m[1] + m[2] * m[2];
    const float r1 = m[4] * m[4] + m[5] * m[5] + m[6] * m[6];
    const float r2 = m[8] * m[8] + m[9] * m[9] + m[10] * m[10];
    if (std::fabs(m[15] - 1.0f) < 0.02f && std::fabs(r0 - 1.0f) < 0.05f &&
        std::fabs(r1 - 1.0f) < 0.05f && std::fabs(r2 - 1.0f) < 0.05f &&
        std::fabs(m[3]) < 0.01f && std::fabs(m[7]) < 0.01f && std::fabs(m[11]) < 0.01f) {
        if (diagSum < 3.5f && (std::fabs(m[12]) > 1e-4f || std::fabs(m[13]) > 1e-4f || std::fabs(m[14]) > 1e-4f || std::fabs(m[2]) > 0.02f)) {
            return "ViewMatrix";
        }
        return "Rotation";
    }
    if (std::fabs(m[14]) > 500.0f && std::fabs(diagSum - 4.0f) < 0.02f) return "GuiStackOrigin";
    return "Transform";
}

[[nodiscard]] bool LooksLikeInterestingMatrix(const std::array<float, 16>& m) noexcept {
    float absSum = 0.0f;
    for (float v : m) {
        if (!std::isfinite(v) || std::fabs(v) > 100000.0f) return false;
        absSum += std::fabs(v);
    }
    if (absSum < 0.5f) return false;
    return ClassifyMatrixRole(m) != "Identity";
}

} // namespace

bool StalzoneResolver::ResolveAll(StalzoneResolvedMap& outMap, bool verbose) {
    outMap = StalzoneResolvedMap{};
    const auto& classes = rt_.Classes();

    if (verbose) {
        std::printf("[RESOLVER] Scanning %zu loaded SystemClassLoader classes...\n", classes.size());
    }

    std::vector<const LoadedClass*> gameClasses;
    gameClasses.reserve(classes.size());
    for (const auto& cls : classes) {
        if (!cls.isArray && !IsJdkLibraryClass(cls.internalName)) {
            gameClasses.push_back(&cls);
        }
    }

    // 1. Locate STALZONE string decryptor class ("strings.dat" + "AES/ECB/PKCS5Padding")
    //    and collect classes referencing its String[] or plaintext anchors.
    const LoadedClass* decryptorCls = nullptr;
    struct PlainHits {
        std::vector<std::uintptr_t> entityStringCands;
        std::vector<std::uintptr_t> livingStringCands;
        std::vector<std::uintptr_t> matrixStackKlasses;
        std::vector<const LoadedClass*> doubleXorClasses;
        std::vector<const LoadedClass*> glMatrixClasses;
    } plain;

    std::unordered_map<std::uintptr_t, std::vector<std::string>> cpCacheStrings;
    for (const LoadedClass* cls : gameClasses) {
        const auto cpStrings = rt_.ReadConstantPoolStrings(cls->klassVa);
        if (cpStrings.empty()) continue;

        if (decryptorCls == nullptr &&
            ContainsStr(cpStrings, "strings.dat") &&
            ContainsExactStr(cpStrings, "AES/ECB/PKCS5Padding")) {
            decryptorCls = cls;
        }
        if (ContainsStr(cpStrings, "Timer hack thread")) {
            outMap.minecraftKlass = cls->klassVa;
            outMap.minecraftName = cls->internalName;
        }
        if (ContainsStr(cpStrings, "PlayerPersisted") && ContainsStr(cpStrings, "SelectedItemSlot")) {
            outMap.entityPlayerKlass = cls->klassVa;
            outMap.entityPlayerName = cls->internalName;
        }
        if (ContainsStr(cpStrings, "HealF")) plain.livingStringCands.push_back(cls->klassVa);
        if (ContainsStr(cpStrings, "x=%.2f, y=%.2f, z=%.2f")) plain.entityStringCands.push_back(cls->klassVa);
        if (ContainsStr(cpStrings, "Stack overflow") && ContainsStr(cpStrings, "Stack underflow")) {
            plain.matrixStackKlasses.push_back(cls->klassVa);
        }
        if (ContainsExactStr(cpStrings, "doubleToRawLongBits") && ContainsExactStr(cpStrings, "longBitsToDouble")) {
            plain.doubleXorClasses.push_back(cls);
        }
        if (ContainsExactStr(cpStrings, "glUniformMatrix4fv")) {
            plain.glMatrixClasses.push_back(cls);
        }

        cpCacheStrings.emplace(cls->klassVa, std::move(cpStrings));
    }

    if (verbose) {
        std::printf("[RESOLVER] Game classes scanned: %zu (double-xor=%zu, glUniformMat=%zu)\n",
                    cpCacheStrings.size(), plain.doubleXorClasses.size(), plain.glMatrixClasses.size());
    }

    outMap.matrixStackKlasses = plain.matrixStackKlasses;

    // 2. If encrypted string table is present, read live String[] heap table and resolve usages via bytecode + CP ints
    std::vector<std::string> stringTable;
    std::vector<std::int32_t> idxTimerHack, idxPlayerPersisted, idxSelectedItem, idxHealF, idxEntityFmt, idxStackOver, idxStackUnder;

    if (decryptorCls != nullptr) {
        outMap.anchors.decryptorClass = decryptorCls->internalName;
        outMap.anchors.decryptorKlassVa = decryptorCls->klassVa;
        const std::uintptr_t decMirror = rt_.ReadMirrorVa(decryptorCls->klassVa);

        for (const auto& f : rt_.ReadDeclaredFields(decryptorCls->klassVa)) {
            if (f.IsStatic() && f.descriptor == "[Ljava/lang/String;" && decMirror != 0) {
                const auto arrVaOpt = rt_.ReadOopField(decMirror, f.offset);
                if (arrVaOpt.has_value() && *arrVaOpt != 0) {
                    if (auto slots = rt_.ReadArraySlots(*arrVaOpt, 131072); slots.has_value() && slots->size() > 100) {
                        outMap.anchors.decryptorField = f.name;
                        outMap.anchors.decryptorFieldOff = f.offset;
                        stringTable.resize(slots->size());
                        for (std::size_t i = 0; i < slots->size(); ++i) {
                            if ((*slots)[i] == 0) continue;
                            if (auto s = rt_.ReadJavaString((*slots)[i]); s.has_value()) {
                                if (s->find("Timer hack thread") != std::string::npos) idxTimerHack.push_back(static_cast<std::int32_t>(i));
                                if (*s == "PlayerPersisted") idxPlayerPersisted.push_back(static_cast<std::int32_t>(i));
                                if (*s == "SelectedItemSlot") idxSelectedItem.push_back(static_cast<std::int32_t>(i));
                                if (*s == "HealF") idxHealF.push_back(static_cast<std::int32_t>(i));
                                if (s->find("x=%.2f, y=%.2f, z=%.2f") != std::string::npos) idxEntityFmt.push_back(static_cast<std::int32_t>(i));
                                if (*s == "Stack overflow") idxStackOver.push_back(static_cast<std::int32_t>(i));
                                if (*s == "Stack underflow") idxStackUnder.push_back(static_cast<std::int32_t>(i));
                                stringTable[i] = std::move(*s);
                            }
                        }
                        outMap.anchors.stringTableSize = stringTable.size();
                        break;
                    }
                }
            }
        }

        if (verbose) {
            std::printf("[RESOLVER] String decryptor: %s.%s (+0x%X) | strings=%zu (Timer=%zu, Persisted=%zu, Slot=%zu, HealF=%zu, EntFmt=%zu, Stack=%zu/%zu)\n",
                        outMap.anchors.decryptorClass.c_str(),
                        outMap.anchors.decryptorField.c_str(),
                        outMap.anchors.decryptorFieldOff,
                        outMap.anchors.stringTableSize,
                        idxTimerHack.size(), idxPlayerPersisted.size(), idxSelectedItem.size(),
                        idxHealF.size(), idxEntityFmt.size(), idxStackOver.size(), idxStackUnder.size());
        }

        if (!stringTable.empty() && outMap.anchors.decryptorFieldOff != 0) {
            // Collect active & unlinked classes referencing decryptor.field
            std::vector<DecryptorRefClass> refClasses;
            for (const auto& [kva, strs] : cpCacheStrings) {
                if (!ContainsExactStr(strs, outMap.anchors.decryptorClass) ||
                    !ContainsExactStr(strs, outMap.anchors.decryptorField)) {
                    continue;
                }
                std::uint16_t opIdx = 0;
                bool isLinked = false;
                std::uint8_t getOp = 0;
                if (!rt_.FindCpCacheStaticField(
                        kva, decryptorCls->klassVa,
                        outMap.anchors.decryptorClass, outMap.anchors.decryptorField, "[Ljava/lang/String;",
                        outMap.anchors.decryptorFieldOff, opIdx, isLinked, getOp)) {
                    continue;
                }
                auto code = rt_.ReadClassMethodBytecodes(kva);
                if (!code.empty()) {
                    refClasses.push_back(DecryptorRefClass{ rt_.FindClassByKlassVa(kva), opIdx, isLinked, getOp, std::move(code) });
                }
            }

            // Learn (getstatic_opcode, sipush_opcode, aaload_opcode) dynamically from resolved linked entries
            std::map<std::uint16_t, std::size_t> pairVotes;
            std::uint8_t learnedGetOp = 0;
            std::size_t linkedVoteCount = 0;
            for (const auto& dc : refClasses) {
                if (!dc.isLinkedCache || dc.getOpcode == 0) continue;
                if (learnedGetOp == 0) learnedGetOp = dc.getOpcode;
                const std::uint8_t k0 = static_cast<std::uint8_t>(dc.operandIndex & 0xFFU);
                const std::uint8_t k1 = static_cast<std::uint8_t>((dc.operandIndex >> 8) & 0xFFU);
                for (const auto& code : dc.bytecodes) {
                    if (code.size() < 7) continue;
                    for (std::size_t i = 0; i + 6 < code.size(); ++i) {
                        if (code[i] == dc.getOpcode && code[i + 1] == k0 && code[i + 2] == k1) {
                            const std::uint16_t s = static_cast<std::uint16_t>(
                                (static_cast<std::uint16_t>(code[i + 4]) << 8) | code[i + 5]);
                            if (s >= 128 && s < 32768 && static_cast<std::size_t>(s) < stringTable.size()) {
                                pairVotes[PackPair(code[i + 3], code[i + 6])] += 1;
                            }
                        }
                    }
                }
                if (++linkedVoteCount >= 150) break;
            }

            if (!pairVotes.empty()) {
                const auto bestPair = std::max_element(pairVotes.begin(), pairVotes.end(),
                    [](const auto& a, const auto& b) { return a.second < b.second; })->first;
                const std::uint8_t sipushOp = static_cast<std::uint8_t>(bestPair >> 8);
                const std::uint8_t aaloadOp = static_cast<std::uint8_t>(bestPair & 0xFFU);
                outMap.anchors.sipushOpcode = sipushOp;
                outMap.anchors.aaloadOpcode = aaloadOp;

                if (verbose) {
                    std::printf("[RESOLVER] Decryptor callers=%zu | learned opcodes: getstatic=0x%02X sipush=0x%02X aaload=0x%02X\n",
                                refClasses.size(), learnedGetOp, sipushOp, aaloadOp);
                }

                auto hasAnyInt = [](const std::unordered_set<std::int32_t>& set, const std::vector<std::int32_t>& wants) {
                    for (std::int32_t w : wants) {
                        if (set.find(w) != set.end()) return true;
                    }
                    return false;
                };
                auto hasAnyCpInt = [&](std::uintptr_t klassVa, const std::vector<std::int32_t>& wants) {
                    for (std::int32_t w : wants) {
                        if (rt_.HasConstantPoolInt(klassVa, w)) return true;
                    }
                    return false;
                };

                for (const auto& dc : refClasses) {
                    if (dc.cls == nullptr) continue;
                    std::unordered_set<std::int32_t> usedIdx;
                    AppendBytecodeIndices(dc, learnedGetOp, sipushOp, aaloadOp, stringTable.size(), usedIdx);

                    auto usesString = [&](const std::vector<std::int32_t>& candidates) -> bool {
                        if (candidates.empty()) return false;
                        if (hasAnyInt(usedIdx, candidates)) return true;
                        for (std::int32_t w : candidates) {
                            if (w >= 32768 && rt_.HasConstantPoolInt(dc.cls->klassVa, w)) return true;
                        }
                        return false;
                    };

                    if (outMap.minecraftKlass == 0 && usesString(idxTimerHack)) {
                        outMap.minecraftKlass = dc.cls->klassVa;
                        outMap.minecraftName = dc.cls->internalName;
                    }
                    if (outMap.entityPlayerKlass == 0 && usesString(idxPlayerPersisted) && usesString(idxSelectedItem)) {
                        outMap.entityPlayerKlass = dc.cls->klassVa;
                        outMap.entityPlayerName = dc.cls->internalName;
                    }
                    if (usesString(idxHealF)) {
                        plain.livingStringCands.push_back(dc.cls->klassVa);
                    }
                    if (usesString(idxEntityFmt) || hasAnyCpInt(dc.cls->klassVa, idxEntityFmt)) {
                        plain.entityStringCands.push_back(dc.cls->klassVa);
                    }
                    if (usesString(idxStackOver) && (idxStackUnder.empty() || usesString(idxStackUnder))) {
                        outMap.matrixStackKlasses.push_back(dc.cls->klassVa);
                    }
                }
            }
        }
    }

    // 3. Match Entity and LivingEntity directly (and cross-check inside EntityPlayer's superchain)
    if (outMap.entityPlayerKlass != 0) {
        const auto chain = rt_.SuperChain(outMap.entityPlayerKlass);
        for (std::uintptr_t kva : plain.entityStringCands) {
            if (kva != outMap.entityPlayerKlass &&
                std::find(chain.begin(), chain.end(), kva) != chain.end()) {
                outMap.entityKlass = kva;
                if (const auto* lc = rt_.FindClassByKlassVa(kva)) outMap.entityName = lc->internalName;
                break;
            }
        }
        for (std::uintptr_t kva : plain.livingStringCands) {
            if (kva != outMap.entityPlayerKlass &&
                std::find(chain.begin(), chain.end(), kva) != chain.end()) {
                outMap.livingEntityKlass = kva;
                if (const auto* lc = rt_.FindClassByKlassVa(kva)) outMap.livingEntityName = lc->internalName;
                break;
            }
        }
    }

    if (outMap.entityKlass == 0 && !plain.entityStringCands.empty()) {
        outMap.entityKlass = plain.entityStringCands.front();
        if (const auto* lc = rt_.FindClassByKlassVa(outMap.entityKlass)) outMap.entityName = lc->internalName;
    }
    if (outMap.livingEntityKlass == 0 && !plain.livingStringCands.empty()) {
        for (std::uintptr_t kva : plain.livingStringCands) {
            if (outMap.entityKlass == 0 || (kva != outMap.entityKlass && rt_.IsSubclassOf(kva, outMap.entityKlass))) {
                outMap.livingEntityKlass = kva;
                if (const auto* lc = rt_.FindClassByKlassVa(kva)) outMap.livingEntityName = lc->internalName;
                break;
            }
        }
    }
    if (outMap.entityKlass == 0 && outMap.livingEntityKlass != 0) {
        for (std::uintptr_t kva : rt_.SuperChain(outMap.livingEntityKlass)) {
            if (kva == outMap.livingEntityKlass) continue;
            const auto it = cpCacheStrings.find(kva);
            if (it == cpCacheStrings.end()) continue;
            if (ContainsExactStr(it->second, "doubleToRawLongBits") &&
                ContainsExactStr(it->second, "longBitsToDouble")) {
                outMap.entityKlass = kva;
                if (const auto* lc = rt_.FindClassByKlassVa(kva)) outMap.entityName = lc->internalName;
                break;
            }
        }
    }
    if (outMap.entityKlass != 0) {
        outMap.entityFields = rt_.ReadDeclaredFields(outMap.entityKlass);
    }

    // Enumerate loaded subclasses count concisely
    const std::uintptr_t entityRoot = (outMap.livingEntityKlass != 0) ? outMap.livingEntityKlass : outMap.entityKlass;
    if (verbose && entityRoot != 0) {
        std::size_t subCount = 0;
        for (const LoadedClass* cls : gameClasses) {
            if (cls->klassVa != entityRoot && rt_.IsSubclassOf(cls->klassVa, entityRoot)) {
                ++subCount;
            }
        }
        std::printf("[RESOLVER] Loaded subclasses of %s (%s): %zu\n",
                    (outMap.livingEntityKlass != 0) ? "LivingEntity" : "Entity",
                    (outMap.livingEntityKlass != 0) ? outMap.livingEntityName.c_str() : outMap.entityName.c_str(),
                    subCount);
    }

    // 4. Locate World base class from Entity's instance fields & CP (lists/constructors of Entity)
    std::uintptr_t worldBaseKlass = 0;
    std::string worldBaseName;
    std::uint32_t entityWorldFieldOff = 0;
    if (outMap.entityKlass != 0) {
        const std::string entityTypeMarker = "L" + outMap.entityName + ";";
        for (const auto& ef : outMap.entityFields) {
            if (ef.IsStatic() || ef.descriptor.size() < 3 || ef.descriptor.front() != 'L') continue;
            const std::string tName = ef.descriptor.substr(1, ef.descriptor.size() - 2);
            const auto* tCls = rt_.FindClass(tName);
            if (tCls == nullptr || IsJdkLibraryClass(tCls->internalName)) continue;
            bool hasEntityContainer = false;
            std::size_t listCount = 0;
            for (std::uintptr_t wk : rt_.SuperChain(tCls->klassVa)) {
                const auto cpIt = cpCacheStrings.find(wk);
                if (cpIt != cpCacheStrings.end() && ContainsStr(cpIt->second, "<" + entityTypeMarker + ">")) {
                    hasEntityContainer = true;
                }
                for (const auto& wf : rt_.ReadDeclaredFields(wk)) {
                    if (!wf.IsStatic() && wf.descriptor == "Ljava/util/List;") ++listCount;
                }
            }
            if (hasEntityContainer && listCount >= 2) {
                worldBaseKlass = tCls->klassVa;
                worldBaseName = tCls->internalName;
                outMap.worldKlass = worldBaseKlass;
                outMap.worldName = worldBaseName;
                entityWorldFieldOff = ef.offset;
                break;
            }
        }
    }
    if (outMap.livingEntityKlass != 0 && outMap.entityKlass != 0) {
        const auto sup = rt_.ReadSuperKlass(outMap.livingEntityKlass);
        if (sup != 0 && sup != outMap.entityKlass) {
            outMap.livingBaseKlass = sup;
            if (const auto* lc = rt_.FindClassByKlassVa(sup)) outMap.livingBaseName = lc->internalName;
        }
    }
    if (!stringTable.empty()) {
        outMap.stringTable = std::move(stringTable);
    }

    // 5. Resolve Minecraft.instance, Minecraft.player (LocalPlayer), EntityPlayer, and Minecraft.world (WorldClient)
    const std::uintptr_t playerAnchorRoot = (outMap.entityPlayerKlass != 0)
        ? outMap.entityPlayerKlass
        : ((outMap.livingEntityKlass != 0) ? outMap.livingEntityKlass : outMap.entityKlass);

    if (outMap.minecraftKlass != 0) {
        const std::uintptr_t mcMirror = rt_.ReadMirrorVa(outMap.minecraftKlass);
        const std::string mcDesc = "L" + outMap.minecraftName + ";";
        const auto mcFields = rt_.ReadDeclaredFields(outMap.minecraftKlass);

        for (const auto& f : mcFields) {
            if (f.IsStatic() && f.descriptor == mcDesc && mcMirror != 0) {
                const auto valOpt = rt_.ReadOopField(mcMirror, f.offset);
                if (valOpt.has_value() && *valOpt != 0 && rt_.ReadObjectKlass(*valOpt) == outMap.minecraftKlass) {
                    outMap.mcInstanceObj = *valOpt;
                    outMap.mcInstanceField = ResolvedFieldRef{ f.name, f.descriptor, f.offset, true, *valOpt };
                    break;
                }
            }
        }

        auto inspectWorldCandidate = [&](std::uintptr_t objVa, std::uintptr_t objKlass, const JavaField& refField, bool directOnMc) {
            const auto* wCls = rt_.FindClassByKlassVa(objKlass);
            if (wCls == nullptr || IsJdkLibraryClass(wCls->internalName)) return;
            const bool isWorldSub = (worldBaseKlass != 0) && rt_.IsSubclassOf(objKlass, worldBaseKlass);

            std::vector<ResolvedFieldRef> allLists;
            std::vector<ResolvedFieldRef> entityLists;
            std::vector<ResolvedFieldRef> playerLists;
            for (std::uintptr_t wk : rt_.SuperChain(objKlass)) {
                const auto* wkc = rt_.FindClassByKlassVa(wk);
                if (wkc == nullptr || IsJdkLibraryClass(wkc->internalName)) continue;
                for (const auto& wf : rt_.ReadDeclaredFields(wk)) {
                    if (wf.IsStatic() || wf.descriptor.empty() || wf.descriptor.front() != 'L') continue;
                    const bool isStdCol = (wf.descriptor == "Ljava/util/List;" ||
                                           wf.descriptor == "Ljava/util/Collection;" ||
                                           wf.descriptor == "Ljava/util/Set;");
                    bool isCustomCol = false;
                    if (!isStdCol && wf.descriptor.size() > 2) {
                        const std::string tName = wf.descriptor.substr(1, wf.descriptor.size() - 2);
                        if (const auto* fCls = rt_.FindClass(tName); fCls != nullptr && !IsJdkLibraryClass(fCls->internalName)) {
                            for (const auto& cf : rt_.ReadDeclaredFields(fCls->klassVa)) {
                                if (!cf.IsStatic() && cf.descriptor == "[Ljava/lang/Object;") {
                                    isCustomCol = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!isStdCol && !isCustomCol) continue;
                    allLists.push_back(ResolvedFieldRef{ wf.name, wf.descriptor, wf.offset, false, 0 });
                    const auto listObj = rt_.ReadOopField(objVa, wf.offset);
                    if (!listObj.has_value() || *listObj == 0) continue;
                    const auto elems = rt_.ReadListObjects(*listObj, 256);
                    bool hasEntity = false;
                    bool hasPlayer = false;
                    for (std::uintptr_t e : elems) {
                        const std::uintptr_t ek = rt_.ReadObjectKlass(e);
                        if (ek == 0) continue;
                        if (outMap.entityKlass != 0 && rt_.IsSubclassOf(ek, outMap.entityKlass)) hasEntity = true;
                        if (playerAnchorRoot != 0 && rt_.IsSubclassOf(ek, playerAnchorRoot)) hasPlayer = true;
                    }
                    if (hasPlayer) {
                        playerLists.push_back(ResolvedFieldRef{ wf.name, wf.descriptor, wf.offset, false, *listObj });
                    }
                    if (hasEntity) {
                        entityLists.push_back(ResolvedFieldRef{ wf.name, wf.descriptor, wf.offset, false, *listObj });
                    }
                }
            }
            if ((isWorldSub || !entityLists.empty()) && outMap.worldObj == 0) {
                outMap.worldClientKlass = objKlass;
                outMap.worldClientName = wCls->internalName;
                if (directOnMc) {
                    outMap.mcWorldField = ResolvedFieldRef{ refField.name, refField.descriptor, refField.offset, false, objVa };
                }
                outMap.worldObj = objVa;
                if (!playerLists.empty()) outMap.worldListFields = std::move(playerLists);
                else if (!entityLists.empty()) outMap.worldListFields = std::move(entityLists);
                else outMap.worldListFields = std::move(allLists);
            }
        };

        if (outMap.mcInstanceObj != 0) {
            for (const auto& f : mcFields) {
                if (f.IsStatic() || f.descriptor.empty() || f.descriptor.front() != 'L') continue;
                const auto objOpt = rt_.ReadOopField(outMap.mcInstanceObj, f.offset);
                if (!objOpt.has_value() || *objOpt == 0) continue;
                const std::uintptr_t objKlass = rt_.ReadObjectKlass(*objOpt);
                if (objKlass == 0) continue;

                if (playerAnchorRoot != 0 &&
                    objKlass != playerAnchorRoot &&
                    rt_.IsSubclassOf(objKlass, playerAnchorRoot)) {
                    outMap.localPlayerKlass = objKlass;
                    if (const auto* lc = rt_.FindClassByKlassVa(objKlass)) outMap.localPlayerName = lc->internalName;
                    outMap.mcPlayerField = ResolvedFieldRef{ f.name, f.descriptor, f.offset, false, *objOpt };
                    outMap.localPlayerObj = *objOpt;
                }

                inspectWorldCandidate(*objOpt, objKlass, f, true);
            }

            // If still missing WorldClient or LocalPlayer directly on mcInstanceObj, check 1-hop holder objects
            if (outMap.worldObj == 0 || outMap.localPlayerObj == 0) {
                for (const auto& f : mcFields) {
                    if (f.IsStatic() || f.descriptor.empty() || f.descriptor.front() != 'L') continue;
                    const auto subOpt = rt_.ReadOopField(outMap.mcInstanceObj, f.offset);
                    if (!subOpt.has_value() || *subOpt == 0) continue;
                    const std::uintptr_t subKlass = rt_.ReadObjectKlass(*subOpt);
                    const auto* subCls = (subKlass != 0) ? rt_.FindClassByKlassVa(subKlass) : nullptr;
                    if (subCls == nullptr || IsJdkLibraryClass(subCls->internalName)) continue;

                    for (const auto& hf : rt_.ReadDeclaredFields(subKlass)) {
                        if (hf.IsStatic() || hf.descriptor.empty() || hf.descriptor.front() != 'L') continue;
                        const auto innerOpt = rt_.ReadOopField(*subOpt, hf.offset);
                        if (!innerOpt.has_value() || *innerOpt == 0) continue;
                        const std::uintptr_t innerKlass = rt_.ReadObjectKlass(*innerOpt);
                        if (innerKlass == 0) continue;
                        if (outMap.localPlayerObj == 0 && playerAnchorRoot != 0 &&
                            innerKlass != playerAnchorRoot && rt_.IsSubclassOf(innerKlass, playerAnchorRoot)) {
                            outMap.localPlayerKlass = innerKlass;
                            if (const auto* lc = rt_.FindClassByKlassVa(innerKlass)) outMap.localPlayerName = lc->internalName;
                            outMap.mcPlayerField = ResolvedFieldRef{ f.name + "." + hf.name, hf.descriptor, hf.offset, false, *innerOpt };
                            outMap.localPlayerObj = *innerOpt;
                        }
                        if (outMap.worldObj == 0 && worldBaseKlass != 0 && rt_.IsSubclassOf(innerKlass, worldBaseKlass)) {
                            inspectWorldCandidate(*innerOpt, innerKlass, hf, false);
                        }
                    }
                }
            }
        }

        // Follow LocalPlayer -> Entity.worldObj if worldObj still null (e.g. menu preview world)
        if (outMap.worldObj == 0 && outMap.localPlayerObj != 0 && entityWorldFieldOff != 0) {
            if (const auto wOpt = rt_.ReadOopField(outMap.localPlayerObj, entityWorldFieldOff); wOpt.has_value() && *wOpt != 0) {
                const std::uintptr_t wk = rt_.ReadObjectKlass(*wOpt);
                if (wk != 0) {
                    JavaField dummy{};
                    dummy.name = "Entity.worldObj";
                    dummy.offset = entityWorldFieldOff;
                    inspectWorldCandidate(*wOpt, wk, dummy, false);
                }
            }
        }

        // Static type fallback when game is in main menu
        if (outMap.localPlayerKlass == 0 && playerAnchorRoot != 0) {
            for (const auto& f : mcFields) {
                if (f.IsStatic() || f.descriptor.size() < 3 || f.descriptor.front() != 'L') continue;
                const std::string tName = f.descriptor.substr(1, f.descriptor.size() - 2);
                const auto* tCls = rt_.FindClass(tName);
                if (tCls != nullptr && tCls->klassVa != playerAnchorRoot &&
                    rt_.IsSubclassOf(tCls->klassVa, playerAnchorRoot)) {
                    outMap.localPlayerKlass = tCls->klassVa;
                    outMap.localPlayerName = tCls->internalName;
                    outMap.mcPlayerField = ResolvedFieldRef{ f.name, f.descriptor, f.offset, false, 0 };
                    break;
                }
            }
        }
        if (outMap.worldClientKlass == 0 && worldBaseKlass != 0) {
            for (const auto& f : mcFields) {
                if (f.IsStatic() || f.descriptor.size() < 3 || f.descriptor.front() != 'L') continue;
                const std::string tName = f.descriptor.substr(1, f.descriptor.size() - 2);
                const auto* wCls = rt_.FindClass(tName);
                if (wCls != nullptr && rt_.IsSubclassOf(wCls->klassVa, worldBaseKlass)) {
                    outMap.worldClientKlass = wCls->klassVa;
                    outMap.worldClientName = wCls->internalName;
                    outMap.mcWorldField = ResolvedFieldRef{ f.name, f.descriptor, f.offset, false, 0 };
                    break;
                }
            }
            if (outMap.worldClientKlass == 0) {
                outMap.worldClientKlass = worldBaseKlass;
                outMap.worldClientName = worldBaseName;
            }
        }
    }

    // Derive EntityPlayer from LocalPlayer's superchain if not already identified by string anchors:
    // EntityPlayer is the highest player-specific base strictly below LivingEntity that declares Minecraft-independent player state (e.g. direct child or AbstractClientPlayer parent).
    if (outMap.entityPlayerKlass == 0 && outMap.localPlayerKlass != 0 && outMap.livingEntityKlass != 0) {
        const auto chain = rt_.SuperChain(outMap.localPlayerKlass);
        // Walk from LivingEntity downward toward LocalPlayer along `chain` (which is derived -> base)
        std::vector<std::uintptr_t> aboveLiving;
        for (std::uintptr_t kva : chain) {
            if (kva == outMap.livingEntityKlass) break;
            aboveLiving.push_back(kva);
        }
        // aboveLiving: [LocalPlayer, ..., AbstractClientPlayer?, EntityPlayer]
        if (!aboveLiving.empty()) {
            // Check if the direct child of LivingEntity is EntityPlayer (if there are >=2 classes between LivingEntity and LocalPlayer)
            std::uintptr_t pick = aboveLiving.back();
            // If direct child of LivingEntity has a trivial wrapper subclass (<=4 fields), check both
            outMap.entityPlayerKlass = pick;
            if (const auto* lc = rt_.FindClassByKlassVa(pick)) outMap.entityPlayerName = lc->internalName;
        }
    }

    // 5. Locate Matrix4f class (either referenced by MatrixStack static fields or any 16-float class)
    auto isMatrix4fClass = [&](std::uintptr_t kva) -> bool {
        const auto matFields = rt_.ReadDeclaredFields(kva);
        std::size_t floatCount = 0;
        std::size_t totalInst = 0;
        for (const auto& mf : matFields) {
            if (!mf.IsStatic()) {
                ++totalInst;
                if (mf.descriptor == "F") ++floatCount;
            }
        }
        return floatCount == 16 && totalInst <= 20;
    };

    for (std::uintptr_t msKlass : outMap.matrixStackKlasses) {
        for (const auto& f : rt_.ReadDeclaredFields(msKlass)) {
            if (!f.IsStatic() || f.descriptor.size() < 3 || f.descriptor.front() != 'L') continue;
            const std::string targetName = f.descriptor.substr(1, f.descriptor.size() - 2);
            if (const auto* matCls = rt_.FindClass(targetName); matCls != nullptr && !IsJdkLibraryClass(matCls->internalName)) {
                if (isMatrix4fClass(matCls->klassVa)) {
                    outMap.matrix4fKlass = matCls->klassVa;
                    outMap.matrix4fName = matCls->internalName;
                    break;
                }
            }
        }
        if (outMap.matrix4fKlass != 0) break;
    }

    std::vector<const LoadedClass*> matrixClasses;
    if (outMap.matrix4fKlass != 0) {
        if (const auto* mc = rt_.FindClassByKlassVa(outMap.matrix4fKlass)) matrixClasses.push_back(mc);
    } else {
        for (const LoadedClass* cls : gameClasses) {
            if (isMatrix4fClass(cls->klassVa)) {
                matrixClasses.push_back(cls);
                if (outMap.matrix4fKlass == 0) {
                    outMap.matrix4fKlass = cls->klassVa;
                    outMap.matrix4fName = cls->internalName;
                }
            }
        }
    }

    // Collect all non-null static Matrix4f instances across game classes
    struct RawStaticMat {
        const LoadedClass* ownerCls = nullptr;
        std::string fieldName;
        std::uintptr_t mirrorVa = 0;
        std::uint32_t staticOff = 0;
        std::uintptr_t objVa = 0;
        std::uintptr_t matKlassVa = 0;
        std::array<float, 16> rawVals{};
    };
    std::vector<RawStaticMat> rawMats;
    std::vector<JavaField> primaryMatFloatFields;
    if (outMap.matrix4fKlass != 0) {
        for (const auto& mf : rt_.ReadDeclaredFields(outMap.matrix4fKlass)) {
            if (!mf.IsStatic() && mf.descriptor == "F" && primaryMatFloatFields.size() < 16) {
                primaryMatFloatFields.push_back(mf);
            }
        }
    }

    for (const LoadedClass* matCls : matrixClasses) {
        const std::string matDesc = "L" + matCls->internalName + ";";
        std::vector<JavaField> mfList;
        for (const auto& mf : rt_.ReadDeclaredFields(matCls->klassVa)) {
            if (!mf.IsStatic() && mf.descriptor == "F" && mfList.size() < 16) mfList.push_back(mf);
        }
        if (mfList.size() != 16) continue;
        if (matCls->klassVa == outMap.matrix4fKlass && primaryMatFloatFields.size() != 16) {
            primaryMatFloatFields = mfList;
        }
        for (const LoadedClass* cls : gameClasses) {
            for (const auto& f : rt_.ReadDeclaredFields(cls->klassVa)) {
                if (!f.IsStatic() || f.descriptor != matDesc) continue;
                const std::uintptr_t mirror = rt_.ReadMirrorVa(cls->klassVa);
                if (mirror == 0) continue;
                const auto matObj = rt_.ReadOopField(mirror, f.offset);
                if (!matObj.has_value() || *matObj == 0) continue;
                std::array<float, 16> raw{};
                if (!ReadMatrix4fObj(*matObj, mfList, raw)) continue;
                rawMats.push_back(RawStaticMat{ cls, f.name, mirror, f.offset, *matObj, matCls->klassVa, raw });
            }
        }
    }

    // Solve canonical column-major [m00, m01, m02, m03, m10..m13, m20..m23, m30..m33] offsets for Matrix4f
    if (outMap.matrix4fKlass != 0 && primaryMatFloatFields.size() == 16) {
        auto idxOfOff = [&](std::uint32_t off) -> int {
            for (int i = 0; i < 16; ++i) {
                if (primaryMatFloatFields[i].offset == off) return i;
            }
            return -1;
        };
        auto offOfIdx = [&](int rawIdx) -> std::uint32_t {
            return (rawIdx >= 0 && rawIdx < 16) ? primaryMatFloatFields[rawIdx].offset : 0;
        };
        auto valAtOff = [&](const RawStaticMat& rm, std::uint32_t off) -> float {
            const int ri = idxOfOff(off);
            return (ri >= 0) ? rm.rawVals[ri] : 0.0f;
        };

        std::array<std::uint32_t, 16> solvedOffs{}; // 0..15 col-major
        std::vector<std::uint32_t> diags;

        // 5a. Find the 4 diagonal field offsets from any Identity static matrix or identity() JIT
        for (const auto& rm : rawMats) {
            if (rm.matKlassVa != outMap.matrix4fKlass) continue;
            std::vector<std::uint32_t> ones;
            int zeros = 0;
            for (int i = 0; i < 16; ++i) {
                if (std::fabs(rm.rawVals[i] - 1.0f) < 1e-4f) ones.push_back(primaryMatFloatFields[i].offset);
                else if (std::fabs(rm.rawVals[i]) < 1e-4f) ++zeros;
            }
            if (ones.size() == 4 && zeros == 12) {
                diags = std::move(ones);
                break;
            }
        }
        const auto matMethods = rt_.ReadClassMethodPtrs(outMap.matrix4fKlass);
        if (diags.size() != 4) {
            for (std::uintptr_t mp : matMethods) {
                std::uint64_t q[10]{};
                if (!rt_.Proc().ReadCached(mp, q, sizeof(q)) || q[4] == 0 || q[7] < (1ULL << 30)) continue;
                std::uint8_t jit[256]{};
                (void)rt_.Proc().ReadCached(static_cast<std::uintptr_t>(q[7]), jit, sizeof(jit));
                std::vector<std::uint32_t> dCands;
                for (std::size_t j = 0; j + 7 <= sizeof(jit); ++j) {
                    if (jit[j] == 0xC7 && (jit[j + 1] == 0x42 || jit[j + 1] == 0x43)) {
                        std::uint32_t imm = 0;
                        std::memcpy(&imm, jit + j + 3, 4);
                        if (imm == 0x3F800000U && idxOfOff(jit[j + 2]) >= 0) {
                            dCands.push_back(jit[j + 2]);
                        }
                    }
                }
                if (dCands.size() == 4) {
                    diags = std::move(dCands);
                    break;
                }
            }
        }

        // 5b. Identify m00, m11, m22, m33, m23, m32 from live Perspective static matrix
        std::uint32_t m00Off = 0, m11Off = 0, m22Off = 0, m33Off = 0, m23Off = 0, m32Off = 0;
        if (diags.size() == 4) {
            auto isDiag = [&](std::uint32_t off) {
                return std::find(diags.begin(), diags.end(), off) != diags.end();
            };
            for (const auto& rm : rawMats) {
                if (rm.matKlassVa != outMap.matrix4fKlass) continue;
                std::vector<std::pair<std::uint32_t, float>> nzDiag;
                std::uint32_t zeroDiag = 0;
                for (std::uint32_t d : diags) {
                    const float v = valAtOff(rm, d);
                    if (std::fabs(v) < 1e-4f) zeroDiag = d;
                    else nzDiag.push_back({ d, v });
                }
                if (zeroDiag == 0 || nzDiag.size() != 3) continue;
                std::uint32_t candNeg1 = 0, candSmallNeg = 0;
                int nzOffCount = 0;
                for (int i = 0; i < 16; ++i) {
                    const std::uint32_t off = offOfIdx(i);
                    if (isDiag(off)) continue;
                    const float v = rm.rawVals[i];
                    if (std::fabs(v) > 1e-4f) {
                        ++nzOffCount;
                        if (std::fabs(v + 1.0f) < 0.02f) candNeg1 = off;
                        else if (v < -0.002f && v > -2.0f) candSmallNeg = off;
                    }
                }
                if (candNeg1 != 0 && candSmallNeg != 0 && nzOffCount == 2) {
                    m33Off = zeroDiag;
                    m23Off = candNeg1;
                    m32Off = candSmallNeg;
                    std::vector<std::pair<std::uint32_t, float>> posDiag;
                    for (auto [d, v] : nzDiag) {
                        if (v < -0.5f && v > -1.2f) m22Off = d;
                        else if (v > 0.05f) posDiag.push_back({ d, v });
                    }
                    if (posDiag.size() == 2 && m22Off != 0) {
                        if (posDiag[0].second > posDiag[1].second) {
                            m11Off = posDiag[0].first;
                            m00Off = posDiag[1].first;
                        } else {
                            m11Off = posDiag[1].first;
                            m00Off = posDiag[0].first;
                        }
                        break;
                    }
                    m00Off = m11Off = m22Off = m33Off = m23Off = m32Off = 0;
                }
            }
        }

        // 5c. Partition all 16 float offsets into Columns 0..3 using scale(x, y, z, dest) JIT with XMM argument tracking
        std::array<std::vector<std::uint32_t>, 4> colGroups;
        if (m00Off != 0 && m11Off != 0 && m22Off != 0 && m33Off != 0) {
            for (std::uintptr_t mp : matMethods) {
                std::uint64_t q[10]{};
                if (!rt_.Proc().ReadCached(mp, q, sizeof(q)) || q[4] == 0 || q[7] < (1ULL << 30)) continue;
                std::uint8_t jit[512]{};
                (void)rt_.Proc().ReadCached(static_cast<std::uintptr_t>(q[7]), jit, sizeof(jit));

                int xmmTag[16]{};
                int stackTag[256]{};
                xmmTag[0] = 1; // arg float x
                xmmTag[1] = 2; // arg float y
                xmmTag[2] = 3; // arg float z
                std::array<std::vector<std::uint32_t>, 4> buckets;
                std::unordered_set<std::uint32_t> seen;

                for (std::size_t j = 0; j + 6 <= sizeof(jit); ++j) {
                    // vmovss [rsp+disp8], xmmS (C5 FA 11 modrm 24 disp8)
                    if (jit[j] == 0xC5 && jit[j + 1] == 0xFA && jit[j + 2] == 0x11 &&
                        (jit[j + 3] & 0xC7U) == 0x44U && jit[j + 4] == 0x24U) {
                        const int srcX = (jit[j + 3] >> 3) & 7;
                        stackTag[jit[j + 5]] = xmmTag[srcX];
                    }
                    // vmovss xmmD, [rsp+disp8] (C5 FA 10 modrm 24 disp8)
                    if (jit[j] == 0xC5 && jit[j + 1] == 0xFA && jit[j + 2] == 0x10 &&
                        (jit[j + 3] & 0xC7U) == 0x44U && jit[j + 4] == 0x24U) {
                        const int dstX = (jit[j + 3] >> 3) & 7;
                        xmmTag[dstX] = stackTag[jit[j + 5]];
                    }
                    // vmovaps xmmD, xmmS (C5 F8 28 modrm >= C0)
                    if (jit[j] == 0xC5 && jit[j + 1] == 0xF8 && jit[j + 2] == 0x28 && jit[j + 3] >= 0xC0U) {
                        const int dstX = (jit[j + 3] >> 3) & 7;
                        const int srcX = jit[j + 3] & 7;
                        xmmTag[dstX] = xmmTag[srcX];
                    }
                    // vmulss xmmD, xmmV, [base + disp8] (C5 byte1 59 modrm disp8)
                    if (jit[j] == 0xC5 && jit[j + 2] == 0x59 && (jit[j + 3] & 0xC0U) == 0x40U && (jit[j + 3] & 0x07U) != 4U) {
                        const std::uint32_t off = jit[j + 4];
                        const int dstX = (jit[j + 3] >> 3) & 7;
                        const int vvvv = ((~jit[j + 1]) >> 3) & 15;
                        const int tag = (vvvv >= 0 && vvvv < 16 && xmmTag[vvvv] != 0) ? xmmTag[vvvv] : xmmTag[dstX];
                        if (idxOfOff(off) >= 0 && tag >= 1 && tag <= 3) {
                            seen.insert(off);
                            auto& b = buckets[tag - 1];
                            if (std::find(b.begin(), b.end(), off) == b.end()) b.push_back(off);
                        }
                    }
                }
                if (buckets[0].size() == 4 && buckets[1].size() == 4 && buckets[2].size() == 4 && seen.size() == 12) {
                    for (const auto& mf : primaryMatFloatFields) {
                        if (!seen.count(mf.offset)) buckets[3].push_back(mf.offset);
                    }
                    if (buckets[3].size() != 4) continue;
                    auto hasOff = [](const std::vector<std::uint32_t>& v, std::uint32_t o) {
                        return std::find(v.begin(), v.end(), o) != v.end();
                    };
                    for (const auto& grp : buckets) {
                        if (hasOff(grp, m00Off)) colGroups[0] = grp;
                        else if (hasOff(grp, m11Off)) colGroups[1] = grp;
                        else if (hasOff(grp, m22Off)) colGroups[2] = grp;
                        else if (hasOff(grp, m33Off)) colGroups[3] = grp;
                    }
                    if (colGroups[0].size() == 4 && colGroups[1].size() == 4 &&
                        colGroups[2].size() == 4 && colGroups[3].size() == 4) {
                        break;
                    }
                    colGroups = {};
                }
            }
        }

        // 5d. Resolve within each column: m01/m10 (rotationZ JIT), m02/m03, m12/m13, m20/m21 (ViewMatrix), m30/m31 (GuiOrtho)
        if (colGroups[0].size() == 4 && colGroups[1].size() == 4 &&
            colGroups[2].size() == 4 && colGroups[3].size() == 4) {
            auto inGroup = [](const std::vector<std::uint32_t>& grp, std::uint32_t off) {
                return std::find(grp.begin(), grp.end(), off) != grp.end();
            };
            std::uint32_t m01Off = 0, m10Off = 0, m02Off = 0, m03Off = 0, m12Off = 0, m13Off = 0;
            std::uint32_t m20Off = 0, m21Off = 0, m30Off = 0, m31Off = 0;

            // Find rotationZ JIT: sets 1.0f at m22Off and m33Off, does not set m00/m11 to 1.0f, stores non-diag to Col0 & Col1
            for (std::uintptr_t mp : matMethods) {
                std::uint64_t q[10]{};
                if (!rt_.Proc().ReadCached(mp, q, sizeof(q)) || q[4] == 0 || q[7] < (1ULL << 30)) continue;
                std::uint8_t jit[384]{};
                (void)rt_.Proc().ReadCached(static_cast<std::uintptr_t>(q[7]), jit, sizeof(jit));
                bool setM22 = false, setM33 = false, setM00 = false, setM11 = false;
                for (std::size_t j = 0; j + 7 <= sizeof(jit); ++j) {
                    if (jit[j] == 0xC7 && (jit[j + 1] == 0x42 || jit[j + 1] == 0x43)) {
                        std::uint32_t imm = 0;
                        std::memcpy(&imm, jit + j + 3, 4);
                        if (imm == 0x3F800000U) {
                            if (jit[j + 2] == m22Off) setM22 = true;
                            if (jit[j + 2] == m33Off) setM33 = true;
                            if (jit[j + 2] == m00Off) setM00 = true;
                            if (jit[j + 2] == m11Off) setM11 = true;
                        }
                    }
                }
                if (!setM22 || !setM33 || setM00 || setM11) continue;
                std::vector<std::uint32_t> storeCol0, storeCol1;
                for (std::size_t j = 0; j + 5 <= sizeof(jit); ++j) {
                    if (jit[j] == 0xC5 && (jit[j + 2] == 0x11) && (jit[j + 3] & 0xC0U) == 0x40U && (jit[j + 3] & 0x07U) != 4U) {
                        const std::uint32_t o = jit[j + 4];
                        if (o != m00Off && inGroup(colGroups[0], o)) storeCol0.push_back(o);
                        if (o != m11Off && inGroup(colGroups[1], o)) storeCol1.push_back(o);
                    }
                }
                if (storeCol0.size() == 1 && storeCol1.size() == 1) {
                    m01Off = storeCol0[0];
                    m10Off = storeCol1[0];
                    break;
                }
            }

            // Use orthonormal ViewMatrix static instance to resolve m02/m03, m12/m13, m20/m21
            for (const auto& rm : rawMats) {
                if (rm.matKlassVa != outMap.matrix4fKlass) continue;
                if (std::fabs(valAtOff(rm, m33Off) - 1.0f) > 0.02f) continue;
                if (std::fabs(valAtOff(rm, m23Off)) > 0.02f) continue;
                const float dSum = valAtOff(rm, m00Off) + valAtOff(rm, m11Off) + valAtOff(rm, m22Off);
                if (std::fabs(dSum - 3.0f) < 0.05f) continue; // skip identity/pure translation
                float norm0sq = 0.0f, norm1sq = 0.0f;
                for (std::uint32_t o : colGroups[0]) { const float v = valAtOff(rm, o); norm0sq += v * v; }
                for (std::uint32_t o : colGroups[1]) { const float v = valAtOff(rm, o); norm1sq += v * v; }
                if (std::fabs(norm0sq - 1.0f) > 0.08f || std::fabs(norm1sq - 1.0f) > 0.08f) continue;

                // Col0 remaining: 2 candidates -> m02 makes x^2+y^2+z^2==1, m03 is ~0
                std::vector<std::uint32_t> rem0, rem1, rem2;
                for (std::uint32_t o : colGroups[0]) if (o != m00Off && o != m01Off) rem0.push_back(o);
                for (std::uint32_t o : colGroups[1]) if (o != m11Off && o != m10Off) rem1.push_back(o);
                for (std::uint32_t o : colGroups[2]) if (o != m22Off && o != m23Off) rem2.push_back(o);
                if (rem0.size() == 2 && rem1.size() == 2 && rem2.size() == 2 && m01Off != 0 && m10Off != 0) {
                    const float c0a = valAtOff(rm, rem0[0]), c0b = valAtOff(rm, rem0[1]);
                    const float base0 = valAtOff(rm, m00Off) * valAtOff(rm, m00Off) + valAtOff(rm, m01Off) * valAtOff(rm, m01Off);
                    const float err0A = std::fabs(base0 + c0a * c0a - 1.0f) + std::fabs(c0b);
                    const float err0B = std::fabs(base0 + c0b * c0b - 1.0f) + std::fabs(c0a);
                    m02Off = (err0A <= err0B) ? rem0[0] : rem0[1];
                    m03Off = (err0A <= err0B) ? rem0[1] : rem0[0];

                    const float c1a = valAtOff(rm, rem1[0]), c1b = valAtOff(rm, rem1[1]);
                    const float base1 = valAtOff(rm, m10Off) * valAtOff(rm, m10Off) + valAtOff(rm, m11Off) * valAtOff(rm, m11Off);
                    const float err1A = std::fabs(base1 + c1a * c1a - 1.0f) + std::fabs(c1b);
                    const float err1B = std::fabs(base1 + c1b * c1b - 1.0f) + std::fabs(c1a);
                    m12Off = (err1A <= err1B) ? rem1[0] : rem1[1];
                    m13Off = (err1A <= err1B) ? rem1[1] : rem1[0];

                    // Col2 remaining: 2 permutations checked by dot orthogonality against Col0 & Col1
                    const float x0 = valAtOff(rm, m00Off), y0 = valAtOff(rm, m01Off), z0 = valAtOff(rm, m02Off);
                    const float x1 = valAtOff(rm, m10Off), y1 = valAtOff(rm, m11Off), z1 = valAtOff(rm, m12Off);
                    const float z2 = valAtOff(rm, m22Off);
                    const float a = valAtOff(rm, rem2[0]), b = valAtOff(rm, rem2[1]);
                    const float dotAB = std::fabs(x0 * a + y0 * b + z0 * z2) + std::fabs(x1 * a + y1 * b + z1 * z2);
                    const float dotBA = std::fabs(x0 * b + y0 * a + z0 * z2) + std::fabs(x1 * b + y1 * a + z1 * z2);
                    m20Off = (dotAB <= dotBA) ? rem2[0] : rem2[1];
                    m21Off = (dotAB <= dotBA) ? rem2[1] : rem2[0];
                    if (std::fabs(x0) > 1e-3f && std::fabs(m20Off - m21Off) > 0) break;
                }
            }

            // Resolve m30 vs m31 from GuiOrtho (m00 > 0 small, m11 < 0 small, m30 = -1.0, m31 = +1.0)
            std::vector<std::uint32_t> rem3;
            for (std::uint32_t o : colGroups[3]) if (o != m32Off && o != m33Off) rem3.push_back(o);
            if (rem3.size() == 2) {
                for (const auto& rm : rawMats) {
                    if (rm.matKlassVa != outMap.matrix4fKlass) continue;
                    const float v00 = valAtOff(rm, m00Off), v11 = valAtOff(rm, m11Off), v33 = valAtOff(rm, m33Off);
                    if (v00 > 0.0f && v00 < 0.05f && v11 < 0.0f && v11 > -0.05f && std::fabs(v33 - 1.0f) < 0.02f) {
                        const float a = valAtOff(rm, rem3[0]), b = valAtOff(rm, rem3[1]);
                        if (std::fabs(a + 1.0f) < 0.1f && std::fabs(b - 1.0f) < 0.1f) {
                            m30Off = rem3[0];
                            m31Off = rem3[1];
                            break;
                        } else if (std::fabs(b + 1.0f) < 0.1f && std::fabs(a - 1.0f) < 0.1f) {
                            m30Off = rem3[1];
                            m31Off = rem3[0];
                            break;
                        }
                    }
                }
                if (m30Off == 0 && m31Off == 0) {
                    m30Off = rem3[0];
                    m31Off = rem3[1];
                }
            }

            solvedOffs = {
                m00Off, m01Off, m02Off, m03Off,
                m10Off, m11Off, m12Off, m13Off,
                m20Off, m21Off, m22Off, m23Off,
                m30Off, m31Off, m32Off, m33Off
            };
            bool allNonZero = true;
            for (auto o : solvedOffs) {
                if (o == 0) { allNonZero = false; break; }
            }
            if (allNonZero) {
                outMap.matrix4fColMajorOk = true;
                outMap.matrix4fColMajorOffsets = solvedOffs;
                for (int i = 0; i < 16; ++i) {
                    const int ri = idxOfOff(solvedOffs[i]);
                    outMap.matrix4fColMajorNames[i] = (ri >= 0) ? primaryMatFloatFields[ri].name : "?";
                }
            }
        }
    }

    auto populateStaticMatricesFromClass = [&](std::uintptr_t matKlassVa) {
        if (matKlassVa == 0 || !outMap.matrix4fColMajorOk) return;
        const auto* matCls = rt_.FindClassByKlassVa(matKlassVa);
        if (matCls == nullptr) return;
        const std::string matDesc = "L" + matCls->internalName + ";";
        outMap.staticMatrices.clear();
        for (const LoadedClass* cls : gameClasses) {
            const std::uintptr_t mirror = rt_.ReadMirrorVa(cls->klassVa);
            if (mirror == 0) continue;
            for (const auto& f : rt_.ReadDeclaredFields(cls->klassVa)) {
                if (!f.IsStatic() || f.descriptor != matDesc) continue;
                const auto matObj = rt_.ReadOopField(mirror, f.offset);
                if (!matObj.has_value() || *matObj == 0) continue;
                MatrixCandidate mc{};
                mc.ownerClass = cls->internalName;
                mc.fieldName = f.name;
                mc.fieldOwnerMirrorVa = mirror;
                mc.staticFieldOff = f.offset;
                mc.matrixKlassVa = matKlassVa;
                mc.columnMajorResolved = true;
                mc.floatFieldOffsets = outMap.matrix4fColMajorOffsets;
                if (!ReadMatrix4fByOffsets(*matObj, mc.floatFieldOffsets, mc.liveValues)) continue;
                mc.role = ClassifyMatrixRole(mc.liveValues);
                if (!LooksLikeInterestingMatrix(mc.liveValues)) continue;
                outMap.staticMatrices.push_back(std::move(mc));
            }
        }
    };

    // Populate staticMatrices using canonical column-major order when solved, else raw field order fallback
    for (const auto& rm : rawMats) {
        MatrixCandidate mc{};
        mc.ownerClass = rm.ownerCls->internalName;
        mc.fieldName = rm.fieldName;
        mc.fieldOwnerMirrorVa = rm.mirrorVa;
        mc.staticFieldOff = rm.staticOff;
        mc.matrixKlassVa = rm.matKlassVa;
        if (outMap.matrix4fColMajorOk && rm.matKlassVa == outMap.matrix4fKlass) {
            mc.columnMajorResolved = true;
            mc.floatFieldOffsets = outMap.matrix4fColMajorOffsets;
            if (!ReadMatrix4fByOffsets(rm.objVa, mc.floatFieldOffsets, mc.liveValues)) continue;
            mc.role = ClassifyMatrixRole(mc.liveValues);
            if (!LooksLikeInterestingMatrix(mc.liveValues)) continue;
        } else {
            const auto mf = rt_.ReadDeclaredFields(rm.matKlassVa);
            std::size_t idx = 0;
            for (const auto& f : mf) {
                if (!f.IsStatic() && f.descriptor == "F" && idx < 16) mc.floatFieldOffsets[idx++] = f.offset;
            }
            mc.liveValues = rm.rawVals;
            mc.role = "Unordered";
            float sum = 0.0f;
            for (float v : mc.liveValues) sum += std::fabs(v);
            if (sum < 0.5f || (std::fabs(mc.liveValues[0] - 1.0f) < 1e-3f && sum < 4.05f)) continue;
        }
        outMap.staticMatrices.push_back(std::move(mc));
    }

    // 6. Populate detailed World container breakdown (shared with post-static World fallback)
    auto populateWorldContainers = [&](std::uintptr_t wObj, std::uintptr_t wKlass) {
        if (wObj == 0 || wKlass == 0) return;
        const std::uintptr_t playerRoot = (outMap.entityPlayerKlass != 0)
            ? outMap.entityPlayerKlass
            : ((outMap.livingEntityKlass != 0) ? outMap.livingEntityKlass : outMap.entityKlass);
        if (outMap.worldListFields.empty()) {
            std::vector<ResolvedFieldRef> allLists;
            std::vector<ResolvedFieldRef> entityLists;
            std::vector<ResolvedFieldRef> playerLists;
            for (std::uintptr_t wk : rt_.SuperChain(wKlass)) {
                const auto* wkc = rt_.FindClassByKlassVa(wk);
                if (wkc == nullptr || IsJdkLibraryClass(wkc->internalName)) continue;
                for (const auto& wf : rt_.ReadDeclaredFields(wk)) {
                    if (wf.IsStatic() || wf.descriptor.empty() || wf.descriptor.front() != 'L') continue;
                    const bool isStdCol = (wf.descriptor == "Ljava/util/List;" ||
                                           wf.descriptor == "Ljava/util/Collection;" ||
                                           wf.descriptor == "Ljava/util/Set;");
                    bool isCustomCol = false;
                    if (!isStdCol && wf.descriptor.size() > 2) {
                        const std::string tName = wf.descriptor.substr(1, wf.descriptor.size() - 2);
                        if (const auto* fCls = rt_.FindClass(tName); fCls != nullptr && !IsJdkLibraryClass(fCls->internalName)) {
                            for (const auto& cf : rt_.ReadDeclaredFields(fCls->klassVa)) {
                                if (!cf.IsStatic() && cf.descriptor == "[Ljava/lang/Object;") {
                                    isCustomCol = true;
                                    break;
                                }
                            }
                        }
                    }
                    if (!isStdCol && !isCustomCol) continue;
                    allLists.push_back(ResolvedFieldRef{ wf.name, wf.descriptor, wf.offset, false, 0 });
                    const auto listObj = rt_.ReadOopField(wObj, wf.offset);
                    if (!listObj.has_value() || *listObj == 0) continue;
                    const auto elems = rt_.ReadListObjects(*listObj, 256);
                    bool hasEntity = false;
                    bool hasPlayer = false;
                    for (std::uintptr_t e : elems) {
                        const std::uintptr_t ek = rt_.ReadObjectKlass(e);
                        if (ek == 0) continue;
                        if (outMap.entityKlass != 0 && rt_.IsSubclassOf(ek, outMap.entityKlass)) hasEntity = true;
                        if (playerRoot != 0 && rt_.IsSubclassOf(ek, playerRoot)) hasPlayer = true;
                    }
                    if (hasPlayer) {
                        playerLists.push_back(ResolvedFieldRef{ wf.name, wf.descriptor, wf.offset, false, *listObj });
                    }
                    if (hasEntity) {
                        entityLists.push_back(ResolvedFieldRef{ wf.name, wf.descriptor, wf.offset, false, *listObj });
                    }
                }
            }
            if (!playerLists.empty()) outMap.worldListFields = std::move(playerLists);
            else if (!entityLists.empty()) outMap.worldListFields = std::move(entityLists);
            else outMap.worldListFields = std::move(allLists);
        }

        outMap.worldContainerDetails.clear();
        std::uint32_t knownPlayersOff = 0;
        if (const auto pit = outMap.sdkFields.find("World.players"); pit != outMap.sdkFields.end() && !pit->second.viaHolder) {
            knownPlayersOff = pit->second.offset;
            bool present = false;
            for (const auto& wf : outMap.worldListFields) {
                if (wf.offset == knownPlayersOff) { present = true; break; }
            }
            if (!present && knownPlayersOff != 0) {
                outMap.worldListFields.push_back(ResolvedFieldRef{ pit->second.name, pit->second.descriptor, knownPlayersOff, false, 0 });
            }
        }
        for (const auto& wf : outMap.worldListFields) {
            const auto colVaOpt = rt_.ReadOopField(wObj, wf.offset);
            if (!colVaOpt.has_value() || *colVaOpt == 0) continue;
            const std::uintptr_t ck = rt_.ReadObjectKlass(*colVaOpt);
            const auto* cc = (ck != 0) ? rt_.FindClassByKlassVa(ck) : nullptr;
            WorldContainerDetail wcd{};
            wcd.worldFieldName = wf.name;
            wcd.worldFieldOff = wf.offset;
            wcd.containerKlassVa = ck;
            wcd.containerClass = cc ? cc->internalName : "?";
            for (std::uintptr_t sk : rt_.SuperChain(ck)) {
                for (const auto& f : rt_.ReadDeclaredFields(sk)) {
                    if (f.IsStatic()) continue;
                    if (wcd.arrayFieldOff == 0 && f.descriptor == "[Ljava/lang/Object;") {
                        wcd.arrayFieldOff = f.offset;
                        wcd.arrayFieldName = f.name;
                        if (auto ao = rt_.ReadOopField(*colVaOpt, f.offset); ao.has_value() && *ao != 0) {
                            wcd.arrayLength = rt_.Proc().Read<std::uint32_t>(*ao + 12, false).value_or(0);
                        }
                    } else if (wcd.keyArrayFieldOff == 0 && f.descriptor == "[J") {
                        wcd.keyArrayFieldOff = f.offset;
                        wcd.keyArrayFieldName = f.name;
                    } else if (wcd.sizeFieldOff == 0 && f.descriptor == "I" && (f.name == "size" || f.name == "enum")) {
                        wcd.sizeFieldOff = f.offset;
                        wcd.sizeFieldName = f.name;
                    }
                }
            }
            const auto liveElems = rt_.ReadListObjects(*colVaOpt, 4096);
            wcd.liveCount = liveElems.size();
            bool hasEnt = false, hasPlr = false;
            for (std::size_t ei = 0; ei < liveElems.size() && ei < 64; ++ei) {
                const std::uintptr_t ek = rt_.ReadObjectKlass(liveElems[ei]);
                if (ek == 0) continue;
                if (outMap.entityKlass != 0 && rt_.IsSubclassOf(ek, outMap.entityKlass)) hasEnt = true;
                if (playerRoot != 0 && rt_.IsSubclassOf(ek, playerRoot)) hasPlr = true;
            }
            if ((knownPlayersOff != 0 && wcd.worldFieldOff == knownPlayersOff) || hasPlr) {
                wcd.role = "players";
            } else if (hasEnt || wcd.liveCount > 0) {
                wcd.role = "entities";
            } else {
                wcd.role = "other";
            }
            outMap.worldContainerDetails.push_back(std::move(wcd));
        }
        auto roleRank = [](const WorldContainerDetail& d) -> int {
            if (d.role == "entities" && d.liveCount > 0) return 0;
            if (d.role == "players" && d.liveCount > 0) return 1;
            if (d.liveCount > 0) return 2;
            if (d.role == "players") return 3;
            return 4;
        };
        std::stable_sort(outMap.worldContainerDetails.begin(), outMap.worldContainerDetails.end(),
                         [&](const WorldContainerDetail& a, const WorldContainerDetail& b) {
            return roleRank(a) < roleRank(b);
        });
        if (!outMap.worldContainerDetails.empty()) {
            std::vector<ResolvedFieldRef> ordered;
            ordered.reserve(outMap.worldContainerDetails.size());
            for (const auto& d : outMap.worldContainerDetails) {
                for (const auto& wf : outMap.worldListFields) {
                    if (wf.offset == d.worldFieldOff) {
                        ordered.push_back(wf);
                        break;
                    }
                }
            }
            if (!ordered.empty()) outMap.worldListFields = std::move(ordered);
        }
    };
    if (outMap.worldObj != 0) {
        populateWorldContainers(outMap.worldObj, rt_.ReadObjectKlass(outMap.worldObj));
    }

    // Gather live entities for coordinate & telemetry validation (LocalPlayer first)
    std::vector<std::uintptr_t> sampleEntities;
    if (outMap.localPlayerObj != 0) sampleEntities.push_back(outMap.localPlayerObj);
    if (outMap.worldObj != 0 && !outMap.worldListFields.empty()) {
        if (auto lo = rt_.ReadOopField(outMap.worldObj, outMap.worldListFields.front().offset); lo.has_value() && *lo != 0) {
            for (std::uintptr_t e : rt_.ReadListObjects(*lo, 32)) {
                if (e != 0 && e != outMap.localPlayerObj) {
                    sampleEntities.push_back(e);
                    if (sampleEntities.size() >= 8) break;
                }
            }
        }
    }

    // 7. Dynamic Encrypted Entity (X, Y, Z) Codec Discovery & Live Verification
    if (outMap.entityKlass != 0 && outMap.localPlayerObj != 0) {
        // 7a. Collect all non-JDK holder fields on Entity containing >= 2 declared 'D' fields (e.g. Entity +0x90 -> Holder +0x10/+0x20)
        struct HolderInfo {
            std::uint32_t entityOff = 0;
            std::string entityName;
            std::uintptr_t klassVa = 0;
            std::string className;
            std::vector<JavaField> dFields;
        };
        std::vector<HolderInfo> holders;
        for (const auto& ef : outMap.entityFields) {
            if (ef.IsStatic() || ef.descriptor.size() < 3 || ef.descriptor.front() != 'L') continue;
            const auto hOpt = rt_.ReadOopField(outMap.localPlayerObj, ef.offset);
            if (!hOpt.has_value() || *hOpt == 0) continue;
            const std::uintptr_t hk = rt_.ReadObjectKlass(*hOpt);
            const auto* hc = (hk != 0) ? rt_.FindClassByKlassVa(hk) : nullptr;
            if (hc == nullptr || IsJdkLibraryClass(hc->internalName)) continue;
            std::vector<JavaField> ds;
            for (const auto& hf : rt_.ReadDeclaredFields(hk)) {
                if (!hf.IsStatic() && hf.descriptor == "D") ds.push_back(hf);
            }
            if (!ds.empty()) {
                holders.push_back(HolderInfo{ ef.offset, ef.name, hk, hc->internalName, std::move(ds) });
            }
        }

        // 7b. Find all compiled ()D un-keying getters in Entity and match them to Entity D / Holder D offsets
        struct GetterCandidate {
            bool viaHolder = false;
            std::uint32_t entityOff = 0;
            std::string entityName;
            std::uint32_t innerOff = 0;
            std::string innerName;
            std::uintptr_t holderKlassVa = 0;
            std::string holderClassName;
            std::uintptr_t entry = 0;
            std::size_t methodIdx = 0;
            std::uint32_t salt = 0;
            std::vector<std::uint64_t> entityRawBits;
        };
        std::vector<GetterCandidate> getters;
        const auto entityMethods = rt_.ReadClassMethodPtrs(outMap.entityKlass);
        for (std::size_t mi = 0; mi < entityMethods.size(); ++mi) {
            std::uint64_t q[10]{};
            if (!rt_.Proc().ReadCached(entityMethods[mi], q, sizeof(q)) || q[4] == 0 || q[7] < (1ULL << 30)) continue;
            std::uint8_t jit[160]{};
            if (!rt_.Proc().ReadCached(static_cast<std::uintptr_t>(q[7]), jit, sizeof(jit))) continue;

            std::uint64_t rax0 = 0, xmm0 = 0;
            if (!rt_.Emu().EmulateJitMethod(static_cast<std::uintptr_t>(q[7]), outMap.localPlayerObj, 0, 0, 0, 0, rax0, xmm0, nullptr, 3000)) {
                continue;
            }
            if (xmm0 == 0 || xmm0 == 0x3FF0000000000000ULL) continue;

            bool viaHolder = false;
            std::uint32_t matchedEntOff = 0;
            std::string matchedEntName;
            std::uint32_t matchedInnerOff = 0;
            std::string matchedInnerName;
            std::uintptr_t matchedHolderKlass = 0;
            std::string matchedHolderClass;
            std::uint32_t salt = 0;

            for (const auto& hd : holders) {
                bool readsThisHolder = false;
                for (std::size_t j = 0; j + 6 < sizeof(jit); ++j) {
                    if (jit[j] == 0x8B) {
                        const std::uint8_t mod = jit[j + 1];
                        if ((mod & 0xC7U) == 0x42U && jit[j + 2] == hd.entityOff) readsThisHolder = true;
                        if ((mod & 0xC7U) == 0x82U && j + 6 <= sizeof(jit)) {
                            std::uint32_t d32 = 0;
                            std::memcpy(&d32, jit + j + 2, 4);
                            if (d32 == hd.entityOff) readsThisHolder = true;
                        }
                    }
                }
                if (!readsThisHolder) continue;
                auto jitMatchesDoubleLoad = [&](std::uint32_t off) -> bool {
                    auto modrmDispMatches = [&](std::size_t mIdx) -> bool {
                        if (mIdx >= sizeof(jit)) return false;
                        const std::uint8_t mod = jit[mIdx] & 0xC0U;
                        if ((jit[mIdx] & 0x07U) == 0x04U) return false; // skip SIB for direct [reg+disp] check
                        if (mod == 0x40U && mIdx + 1 < sizeof(jit)) {
                            return jit[mIdx + 1] == off;
                        }
                        if (mod == 0x80U && mIdx + 4 < sizeof(jit)) {
                            std::uint32_t d32 = 0;
                            std::memcpy(&d32, jit + mIdx + 1, 4);
                            return d32 == off;
                        }
                        return false;
                    };
                    for (std::size_t j = 0; j + 5 <= sizeof(jit); ++j) {
                        // VEX 3-byte vmovsd: C4 <rxB> <pp=FB/..> 10 ModRM disp
                        if (jit[j] == 0xC4 && j + 4 < sizeof(jit) && jit[j + 3] == 0x10 && modrmDispMatches(j + 4)) return true;
                        // VEX 2-byte vmovsd: C5 <F3/FB/..> 10 ModRM disp
                        if (jit[j] == 0xC5 && j + 3 < sizeof(jit) && jit[j + 2] == 0x10 && modrmDispMatches(j + 3)) return true;
                        // SSE2 movsd: F2 [4x] 0F 10 ModRM disp
                        if (jit[j] == 0xF2) {
                            if (j + 3 < sizeof(jit) && jit[j + 1] == 0x0F && jit[j + 2] == 0x10 && modrmDispMatches(j + 3)) return true;
                            if (j + 4 < sizeof(jit) && (jit[j + 1] & 0xF0U) == 0x40U && jit[j + 2] == 0x0F && jit[j + 3] == 0x10 && modrmDispMatches(j + 4)) return true;
                        }
                    }
                    return false;
                };
                for (const auto& hf : hd.dFields) {
                    if (jitMatchesDoubleLoad(hf.offset)) {
                        viaHolder = true;
                        matchedEntOff = hd.entityOff;
                        matchedEntName = hd.entityName;
                        matchedInnerOff = hf.offset;
                        matchedInnerName = hf.name;
                        matchedHolderKlass = hd.klassVa;
                        matchedHolderClass = hd.className;
                        break;
                    }
                }
                if (viaHolder) break;
            }
            if (!viaHolder) {
                for (const auto& ef : outMap.entityFields) {
                    if (ef.IsStatic() || ef.descriptor != "D") continue;
                    for (std::size_t j = 0; j + 5 <= sizeof(jit); ++j) {
                        if ((jit[j] == 0xC5 && jit[j + 2] == 0x10 && jit[j + 3] == 0x42 && jit[j + 4] == ef.offset) ||
                            (jit[j] == 0xC4 && j + 6 <= sizeof(jit) && jit[j + 3] == 0x10 && (jit[j + 4] & 0xC7U) == 0x42U && jit[j + 5] == ef.offset)) {
                            matchedEntOff = ef.offset;
                            matchedEntName = ef.name;
                            break;
                        }
                    }
                    if (matchedEntOff != 0) break;
                }
            }
            if (matchedEntOff == 0) continue;

            for (std::size_t j = 0; j + 6 <= sizeof(jit); ++j) {
                if (jit[j] == 0x41 && (jit[j + 1] == 0xB8 || jit[j + 1] == 0xB9)) {
                    std::memcpy(&salt, jit + j + 2, 4);
                }
            }

            GetterCandidate gc{};
            gc.viaHolder = viaHolder;
            gc.entityOff = matchedEntOff;
            gc.entityName = matchedEntName;
            gc.innerOff = matchedInnerOff;
            gc.innerName = matchedInnerName;
            gc.holderKlassVa = matchedHolderKlass;
            gc.holderClassName = matchedHolderClass;
            gc.entry = static_cast<std::uintptr_t>(q[7]);
            gc.methodIdx = mi;
            gc.salt = salt;
            gc.entityRawBits.reserve(sampleEntities.size());
            gc.entityRawBits.push_back(xmm0);
            for (std::size_t si = 1; si < sampleEntities.size(); ++si) {
                std::uint64_t rax = 0, xm = 0;
                if (rt_.Emu().EmulateJitMethod(gc.entry, sampleEntities[si], 0, 0, 0, 0, rax, xm, nullptr, 3000)) {
                    gc.entityRawBits.push_back(xm);
                }
            }
            getters.push_back(std::move(gc));
        }

        // 7c. Scan compiled methods across LivingBase (+ Entity/LocalPlayer) for Stage-2 ALU decode/encode pipelines
        std::vector<std::vector<AluOp>> aluPipelines;
        auto addClassPipelines = [&](std::uintptr_t kva) {
            if (kva == 0) return;
            for (std::uintptr_t mp : rt_.ReadClassMethodPtrs(kva)) {
                std::uint64_t q[10]{};
                if (!rt_.Proc().ReadCached(mp, q, sizeof(q)) || q[4] == 0 || q[7] < (1ULL << 30)) continue;
                std::vector<std::uint8_t> jit(1536, 0);
                if (!rt_.Proc().ReadCached(static_cast<std::uintptr_t>(q[7]), jit.data(), jit.size())) continue;
                for (auto& p : ExtractAluPipelinesFromJit(jit.data(), jit.size())) {
                    bool dup = false;
                    for (const auto& ex : aluPipelines) {
                        if (SameAluOps(ex, p)) { dup = true; break; }
                    }
                    if (!dup) aluPipelines.push_back(std::move(p));
                }
            }
        };
        addClassPipelines(outMap.livingBaseKlass);
        addClassPipelines(outMap.entityKlass);

        // 7d. Match each getter against ALU pipelines using multi-entity coherence validation
        struct ValidatedSlot {
            CoordAxisCodec codec;
            double spread = 0.0;
            bool inHolder = false;
        };
        std::vector<ValidatedSlot> validated;
        for (const auto& gc : getters) {
            if (gc.entityRawBits.empty()) continue;
            for (const auto& ops : aluPipelines) {
                double lpVal = 0.0;
                if (!DecodeBitsToWorldDouble(gc.entityRawBits[0], ops, lpVal)) continue;
                std::size_t okCount = 0;
                double minV = lpVal, maxV = lpVal;
                for (std::uint64_t bits : gc.entityRawBits) {
                    double dv = 0.0;
                    if (DecodeBitsToWorldDouble(bits, ops, dv) && std::fabs(dv - lpVal) <= 30000.0) {
                        minV = (std::min)(minV, dv);
                        maxV = (std::max)(maxV, dv);
                        ++okCount;
                    }
                }
                if (okCount == 0 || (gc.entityRawBits.size() >= 2 && okCount * 2 < gc.entityRawBits.size())) {
                    continue;
                }

                CoordAxisCodec cc{};
                cc.valid = true;
                cc.viaHolder = gc.viaHolder;
                cc.entityFieldOff = gc.entityOff;
                cc.entityFieldName = gc.entityName;
                cc.holderInnerOff = gc.innerOff;
                cc.holderInnerName = gc.innerName;
                cc.holderKlassVa = gc.holderKlassVa;
                cc.holderClassName = gc.holderClassName;
                cc.getterMethodEntry = gc.entry;
                cc.getterMethodIdx = gc.methodIdx;
                cc.keySalt = gc.salt;
                cc.decodeOps = ops;
                cc.sampleValue = lpVal;
                validated.push_back(ValidatedSlot{ std::move(cc), maxV - minV, gc.viaHolder });
                break;
            }
        }

        // Assign semantic roles: Y (from holder + vertical range), X and Z (from Entity horizontal fields)
        std::vector<ValidatedSlot> holderSlots, directSlots;
        for (auto& vs : validated) {
            if (vs.inHolder) holderSlots.push_back(vs);
            else directSlots.push_back(vs);
        }
        if (!holderSlots.empty()) {
            std::sort(holderSlots.begin(), holderSlots.end(), [](const ValidatedSlot& a, const ValidatedSlot& b) {
                return a.codec.holderInnerOff < b.codec.holderInnerOff;
            });
            outMap.coordY = holderSlots.front().codec;
            outMap.coordY.axisName = "posY";
        }
        if (!directSlots.empty()) {
            std::sort(directSlots.begin(), directSlots.end(), [](const ValidatedSlot& a, const ValidatedSlot& b) {
                return a.codec.entityFieldOff < b.codec.entityFieldOff;
            });
            // Deduplicate prevPos vs curPos sharing identical decode values (higher offset = current pos, earlier with same ops = prevPos)
            std::vector<ValidatedSlot> uniqueAxes;
            for (const auto& ds : directSlots) {
                bool replaced = false;
                for (auto& u : uniqueAxes) {
                    if (std::fabs(u.codec.sampleValue - ds.codec.sampleValue) < 2.0) {
                        // Prefer unique cipher (posZ over prevPosZ) or larger offset
                        if (SameAluOps(u.codec.decodeOps, ds.codec.decodeOps)) {
                            outMap.coordPrevZ = u.codec;
                            outMap.coordPrevZ.axisName = "prevPos";
                            u = ds;
                        } else {
                            outMap.coordPrevZ = u.codec;
                            outMap.coordPrevZ.axisName = "prevPosZ";
                            u = ds;
                        }
                        replaced = true;
                        break;
                    }
                }
                if (!replaced) uniqueAxes.push_back(ds);
            }
            if (uniqueAxes.size() >= 2) {
                outMap.coordX = uniqueAxes[0].codec;
                outMap.coordX.axisName = "posX";
                outMap.coordZ = uniqueAxes[1].codec;
                outMap.coordZ.axisName = "posZ";
            } else if (uniqueAxes.size() == 1) {
                outMap.coordX = uniqueAxes[0].codec;
                outMap.coordX.axisName = "posX";
            }
        }
    }

    // 8. Dynamic LivingTelemetry Resolution (EntityPlayer.name, LivingEntity Health DataEntry, LivingBase Yaw/Pitch)
    if (outMap.localPlayerObj != 0) {
        // 8a. Real EntityPlayer name vs Entity constant dummy string
        for (const auto& ef : outMap.entityFields) {
            if (!ef.IsStatic() && ef.descriptor == "Ljava/lang/String;") {
                if (auto sv = rt_.ReadOopField(outMap.localPlayerObj, ef.offset); sv.has_value() && *sv != 0) {
                    if (auto s = rt_.ReadJavaString(*sv); s.has_value() && !s->empty()) {
                        outMap.telemetry.entityConstTagField = ResolvedFieldRef{ ef.name, ef.descriptor, ef.offset, false, *sv };
                        break;
                    }
                }
            }
        }
        auto isSaneIgn = [&](const std::string& s) {
            if (s.size() < 2 || s.size() > 64) return false;
            if (s.find('/') != std::string::npos || s.find('\\') != std::string::npos) return false;
            const std::string tagStr = rt_.ReadJavaString(outMap.telemetry.entityConstTagField.sampleValue).value_or("");
            if (!tagStr.empty() && s == tagStr) return false;
            for (unsigned char c : s) {
                if (c < 0x20 || c == 0x7F) return false;
            }
            return true;
        };
        for (std::uintptr_t kva : rt_.SuperChain(outMap.localPlayerKlass)) {
            if (kva == outMap.livingEntityKlass || kva == outMap.livingBaseKlass || kva == outMap.entityKlass) break;
            const auto* lc = rt_.FindClassByKlassVa(kva);
            if (lc == nullptr || IsJdkLibraryClass(lc->internalName)) continue;
            const auto pFields = rt_.ReadDeclaredFields(kva);
            for (const auto& pf : pFields) {
                if (pf.IsStatic() || pf.descriptor != "Ljava/lang/String;") continue;
                const auto sv = rt_.ReadOopField(outMap.localPlayerObj, pf.offset);
                if (!sv.has_value() || *sv == 0) continue;
                if (const auto sOpt = rt_.ReadJavaString(*sv); sOpt.has_value() && isSaneIgn(*sOpt)) {
                    outMap.telemetry.playerNameField = ResolvedFieldRef{ pf.name, pf.descriptor, pf.offset, false, *sv };
                    outMap.telemetry.localPlayerNameStr = *sOpt;
                    break;
                }
            }
            if (!outMap.telemetry.localPlayerNameStr.empty()) break;
            // 1-hop holder fallback on EntityPlayer hierarchy (matches holder-moved profile/name fields)
            for (const auto& hf : pFields) {
                if (hf.IsStatic() || hf.descriptor.size() < 3 || hf.descriptor.front() != 'L') continue;
                const auto hObj = rt_.ReadOopField(outMap.localPlayerObj, hf.offset);
                if (!hObj.has_value() || *hObj == 0) continue;
                const std::uintptr_t hk = rt_.ReadObjectKlass(*hObj);
                const auto* hCls = (hk != 0) ? rt_.FindClassByKlassVa(hk) : nullptr;
                if (hCls == nullptr || IsJdkLibraryClass(hCls->internalName)) continue;
                for (const auto& inf : rt_.ReadDeclaredFields(hk)) {
                    if (inf.IsStatic() || inf.descriptor != "Ljava/lang/String;") continue;
                    const auto sv = rt_.ReadOopField(*hObj, inf.offset);
                    if (!sv.has_value() || *sv == 0) continue;
                    if (const auto sOpt = rt_.ReadJavaString(*sv); sOpt.has_value() && isSaneIgn(*sOpt)) {
                        outMap.telemetry.playerNameField = ResolvedFieldRef{ inf.name, inf.descriptor, inf.offset, false, *sv };
                        outMap.telemetry.playerNameViaHolder = true;
                        outMap.telemetry.playerNameHolderOff = hf.offset;
                        outMap.telemetry.localPlayerNameStr = *sOpt;
                        break;
                    }
                }
                if (!outMap.telemetry.localPlayerNameStr.empty()) break;
            }
            if (!outMap.telemetry.localPlayerNameStr.empty()) break;
        }

        // 8b. LivingEntity DataEntry health (DataEntry -> java/lang/Float value) + float fallback
        if (outMap.livingEntityKlass != 0) {
            std::uintptr_t floatKlass = 0;
            std::uint32_t floatValOff = 0;
            for (const auto& lf : rt_.ReadDeclaredFields(outMap.livingEntityKlass)) {
                if (lf.IsStatic() || lf.descriptor.size() < 3 || lf.descriptor.front() != 'L') continue;
                const auto objOpt = rt_.ReadOopField(outMap.localPlayerObj, lf.offset);
                if (!objOpt.has_value() || *objOpt == 0) continue;
                const std::uintptr_t dk = rt_.ReadObjectKlass(*objOpt);
                const auto* dc = (dk != 0) ? rt_.FindClassByKlassVa(dk) : nullptr;
                if (dc == nullptr || IsJdkLibraryClass(dc->internalName)) continue;
                const auto dFields = rt_.ReadDeclaredFields(dk);
                std::uint32_t classFieldOff = 0;
                std::vector<std::uint32_t> objFieldOffs;
                for (const auto& df : dFields) {
                    if (df.IsStatic()) continue;
                    if (df.descriptor == "Ljava/lang/Class;") classFieldOff = df.offset;
                    else if (df.descriptor == "Ljava/lang/Object;") objFieldOffs.push_back(df.offset);
                }
                if (classFieldOff == 0 || objFieldOffs.size() < 2) continue;
                const auto clsObj = rt_.ReadOopField(*objOpt, classFieldOff);
                if (!clsObj.has_value() || *clsObj == 0) continue;
                // Check if those Objects are java/lang/Float in [1.0 .. 100000.0]
                std::vector<std::pair<std::uint32_t, float>> fPairs;
                for (std::uint32_t oo : objFieldOffs) {
                    const auto fObj = rt_.ReadOopField(*objOpt, oo);
                    if (!fObj.has_value() || *fObj == 0) continue;
                    const std::uintptr_t fk = rt_.ReadObjectKlass(*fObj);
                    if (floatKlass == 0) {
                        for (const auto& ff : rt_.ReadDeclaredFields(fk)) {
                            if (!ff.IsStatic() && ff.descriptor == "F") { floatValOff = ff.offset; floatKlass = fk; break; }
                        }
                    }
                    if (fk == floatKlass && floatValOff != 0) {
                        if (auto fv = rt_.ReadFloatField(*fObj, floatValOff); fv.has_value() && std::isfinite(*fv)) {
                            fPairs.push_back({ oo, *fv });
                        }
                    }
                }
                if (fPairs.size() >= 2 && fPairs[0].second >= 1.0f && fPairs[0].second <= 200000.0f) {
                    outMap.telemetry.healthDataField = ResolvedFieldRef{ lf.name, lf.descriptor, lf.offset, false, *objOpt };
                    outMap.telemetry.dataEntryKlass = dk;
                    outMap.telemetry.dataEntryClassName = dc->internalName;
                    outMap.telemetry.dataEntryTypeClassOff = classFieldOff;
                    outMap.telemetry.boxedFloatValueOff = floatValOff;
                    outMap.telemetry.dataEntryBaseValOff = fPairs[0].first;
                    outMap.telemetry.dataEntryCurValOff = fPairs[1].first;
                    // Verify across non-local LivingEntity objects which slot varies (current HP vs base 100)
                    for (std::size_t si = 1; si < sampleEntities.size(); ++si) {
                        const std::uintptr_t ek = rt_.ReadObjectKlass(sampleEntities[si]);
                        if (!rt_.IsSubclassOf(ek, outMap.livingEntityKlass)) continue;
                        if (auto eo = rt_.ReadOopField(sampleEntities[si], lf.offset); eo.has_value() && *eo != 0) {
                            auto b0 = rt_.ReadOopField(*eo, fPairs[0].first);
                            auto b1 = rt_.ReadOopField(*eo, fPairs[1].first);
                            float v0 = (b0 && *b0) ? rt_.ReadFloatField(*b0, floatValOff).value_or(-1.0f) : -1.0f;
                            float v1 = (b1 && *b1) ? rt_.ReadFloatField(*b1, floatValOff).value_or(-1.0f) : -1.0f;
                            if (v0 >= 0.0f && v1 >= 0.0f && std::fabs(v0 - v1) > 1.0f) {
                                if (std::fabs(v1 - 100.0f) > std::fabs(v0 - 100.0f)) {
                                    outMap.telemetry.dataEntryBaseValOff = fPairs[0].first;
                                    outMap.telemetry.dataEntryCurValOff = fPairs[1].first;
                                } else {
                                    outMap.telemetry.dataEntryBaseValOff = fPairs[1].first;
                                    outMap.telemetry.dataEntryCurValOff = fPairs[0].first;
                                }
                                break;
                            }
                        }
                    }
                    const float lpHp = ReadEntityHealth(outMap.localPlayerObj, outMap).value_or(-1.0f);
                    for (const auto& lff : rt_.ReadDeclaredFields(outMap.livingEntityKlass)) {
                        if (lff.IsStatic() || lff.descriptor != "F") continue;
                        if (auto fv = rt_.ReadFloatField(outMap.localPlayerObj, lff.offset);
                            fv.has_value() && lpHp > 0.0f && std::fabs(*fv - lpHp) < 0.1f) {
                            outMap.telemetry.healthFallbackFloatField = ResolvedFieldRef{ lff.name, lff.descriptor, lff.offset, false, 0 };
                            break;
                        }
                    }
                    break;
                }
            }
        }

        // 8c. LivingBase rotation fields (yaw / pitch pairs + optional cross-check with live ViewMatrix)
        if (outMap.livingBaseKlass != 0) {
            struct FVal { JavaField f; float val; };
            std::vector<FVal> lbFloats;
            for (const auto& lf : rt_.ReadDeclaredFields(outMap.livingBaseKlass)) {
                if (lf.IsStatic() || lf.descriptor != "F") continue;
                if (auto fv = rt_.ReadFloatField(outMap.localPlayerObj, lf.offset);
                    fv.has_value() && std::isfinite(*fv) && std::fabs(*fv) > 0.01f && std::fabs(*fv) <= 3600.0f) {
                    lbFloats.push_back(FVal{ lf, *fv });
                }
            }
            // Optional ViewMatrix camera pitch hint in [-90, 90]
            std::optional<float> vmPitchDeg;
            for (const auto& m : outMap.staticMatrices) {
                if (m.role == "ViewMatrix" && m.columnMajorResolved) {
                    const float clampY = std::clamp(m.liveValues[9], -1.0f, 1.0f);
                    vmPitchDeg = static_cast<float>(std::asin(clampY) * 57.2957795);
                    break;
                }
            }
            // Match adjacent float pairs with nearly identical live values
            std::vector<std::pair<FVal, FVal>> pairs;
            for (std::size_t i = 0; i < lbFloats.size(); ++i) {
                for (std::size_t j = i + 1; j < lbFloats.size(); ++j) {
                    if (std::fabs(lbFloats[i].val - lbFloats[j].val) < 1.5f) {
                        pairs.push_back({ lbFloats[i], lbFloats[j] });
                        break;
                    }
                }
            }
            // Partition matched pairs cleanly: |val| > 90 -> yaw; |val| <= 90 (or closest to ViewMatrix pitch) -> pitch
            if (pairs.size() >= 2) {
                std::size_t pitchIdx = 0;
                std::size_t yawIdx = 1;
                bool foundPitch = false;
                if (vmPitchDeg.has_value()) {
                    float bestDiff = 9999.0f;
                    for (std::size_t pi = 0; pi < pairs.size(); ++pi) {
                        if (std::fabs(pairs[pi].first.val) <= 90.0f) {
                            const float df = std::fabs(std::fabs(pairs[pi].first.val) - std::fabs(*vmPitchDeg));
                            if (df < bestDiff) { bestDiff = df; pitchIdx = pi; foundPitch = true; }
                        }
                    }
                }
                if (!foundPitch) {
                    for (std::size_t pi = 0; pi < pairs.size(); ++pi) {
                        if (std::fabs(pairs[pi].first.val) <= 90.0f) { pitchIdx = pi; foundPitch = true; break; }
                    }
                }
                for (std::size_t pi = 0; pi < pairs.size(); ++pi) {
                    if (pi != pitchIdx && std::fabs(pairs[pi].first.val) > 90.0f) { yawIdx = pi; break; }
                }
                if (yawIdx == pitchIdx) yawIdx = (pitchIdx == 0) ? 1 : 0;
                outMap.telemetry.pitchField     = ResolvedFieldRef{ pairs[pitchIdx].first.f.name,  "F", pairs[pitchIdx].first.f.offset,  false, 0 };
                outMap.telemetry.prevPitchField = ResolvedFieldRef{ pairs[pitchIdx].second.f.name, "F", pairs[pitchIdx].second.f.offset, false, 0 };
                outMap.telemetry.yawField       = ResolvedFieldRef{ pairs[yawIdx].first.f.name,    "F", pairs[yawIdx].first.f.offset,    false, 0 };
                outMap.telemetry.prevYawField   = ResolvedFieldRef{ pairs[yawIdx].second.f.name,   "F", pairs[yawIdx].second.f.offset,   false, 0 };
            }
        }
    }

    // 9. Hybrid Static Bytecode Graph + Multi-Variant Resolvers (works even before world load / JIT!)
    {
        BytecodeDecoder decoder;
        const bool decOk = decoder.Calibrate(rt_);
        if (verbose) {
            std::printf("[static] Live bytecode decoder calibrated: %s\n", decOk ? "OK (Object.toString verified)" : "FALLBACK");
        }
        StaticIndex sidx(rt_, decoder);
        if (!outMap.anchors.decryptorClass.empty() && !outMap.stringTable.empty()) {
            sidx.SetStringDecryptorInfo(outMap.anchors.decryptorClass, outMap.anchors.decryptorField, &outMap.stringTable);
        }
        sidx.BuildMetadataIndex(false);
        if (verbose) {
            std::printf("[static] ConstantPool metadata graph indexed: %zu non-bootstrap classes\n",
                sidx.IndexedClassCount());
        }
        SdkResolvers::RunAll(rt_, sidx, outMap, verbose);
    }

    // 10. Post-static runtime bridge: World containers, Matrix4f ColMajor re-sync, Player.name holder, Coords & Float codecs
    if (outMap.worldObj == 0 && outMap.mcInstanceObj != 0) {
        if (const auto wit = outMap.sdkFields.find("Minecraft.world"); wit != outMap.sdkFields.end()) {
            const auto& wf = wit->second;
            std::optional<std::uintptr_t> wOpt;
            if (!wf.viaHolder && wf.offset != 0) {
                wOpt = rt_.ReadOopField(outMap.mcInstanceObj, wf.offset);
            } else if (wf.viaHolder && wf.holderFieldOffset != 0 && wf.innerFieldOffset != 0) {
                if (const auto hOpt = rt_.ReadOopField(outMap.mcInstanceObj, wf.holderFieldOffset); hOpt.has_value() && *hOpt != 0) {
                    wOpt = rt_.ReadOopField(*hOpt, wf.innerFieldOffset);
                }
            }
            if (wOpt.has_value() && *wOpt != 0) {
                const std::uintptr_t wk = rt_.ReadObjectKlass(*wOpt);
                const auto* wCls = (wk != 0) ? rt_.FindClassByKlassVa(wk) : nullptr;
                if (wCls != nullptr && !IsJdkLibraryClass(wCls->internalName)) {
                    outMap.worldObj = *wOpt;
                    outMap.worldClientKlass = wk;
                    outMap.worldClientName = wCls->internalName;
                    if (!wf.viaHolder && outMap.mcWorldField.offset == 0) {
                        outMap.mcWorldField = ResolvedFieldRef{ wf.name, wf.descriptor, wf.offset, false, *wOpt };
                    } else if (wf.viaHolder && outMap.mcWorldField.offset == 0) {
                        outMap.mcWorldField = ResolvedFieldRef{ wf.holderFieldName + "." + wf.innerFieldName, wf.descriptor, wf.innerFieldOffset, false, *wOpt };
                    }
                }
            }
        }
    }
    if (outMap.worldObj != 0) {
        // Always refresh role tags & ordering after static World.players is known
        populateWorldContainers(outMap.worldObj, rt_.ReadObjectKlass(outMap.worldObj));
    }

    // Re-sync staticMatrices when static ResolveMatricesStatic completed Matrix4f ColMajor after Step 5 fell back to Unordered
    if (outMap.matrix4fKlass != 0 && outMap.matrix4fColMajorOk) {
        bool hasUnordered = outMap.staticMatrices.empty();
        for (const auto& m : outMap.staticMatrices) {
            if (!m.columnMajorResolved || m.role == "Unordered") {
                hasUnordered = true;
                break;
            }
        }
        if (hasUnordered) {
            populateStaticMatricesFromClass(outMap.matrix4fKlass);
        }
    }

    // Re-sync EntityPlayer.name from static EntityPlayer.name field/holder if live heuristic missed or grabbed dummy tag
    if (outMap.localPlayerObj != 0) {
        if (const auto nit = outMap.sdkFields.find("EntityPlayer.name"); nit != outMap.sdkFields.end()) {
            const auto& nf = nit->second;
            std::optional<std::uintptr_t> strOop;
            if (!nf.viaHolder && nf.offset != 0) {
                strOop = rt_.ReadOopField(outMap.localPlayerObj, nf.offset);
            } else if (nf.viaHolder && nf.holderFieldOffset != 0 && nf.innerFieldOffset != 0) {
                if (const auto hOpt = rt_.ReadOopField(outMap.localPlayerObj, nf.holderFieldOffset); hOpt.has_value() && *hOpt != 0) {
                    strOop = rt_.ReadOopField(*hOpt, nf.innerFieldOffset);
                }
            }
            if (strOop.has_value() && *strOop != 0) {
                if (const auto sOpt = rt_.ReadJavaString(*strOop); sOpt.has_value() && !sOpt->empty()) {
                    const std::string tagStr = rt_.ReadJavaString(outMap.telemetry.entityConstTagField.sampleValue).value_or("");
                    if (tagStr.empty() || *sOpt != tagStr) {
                        outMap.telemetry.playerNameField = ResolvedFieldRef{
                            nf.viaHolder ? nf.innerFieldName : nf.name, "Ljava/lang/String;",
                            nf.viaHolder ? nf.innerFieldOffset : nf.offset, false, *strOop
                        };
                        outMap.telemetry.playerNameViaHolder = nf.viaHolder;
                        outMap.telemetry.playerNameHolderOff = nf.holderFieldOffset;
                        outMap.telemetry.localPlayerNameStr = *sOpt;
                    }
                }
            }
        }

        // Refresh live sampleValue for any statically recovered coord axis (e.g. non-JITted posZ)
        for (CoordAxisCodec* cc : { &outMap.coordX, &outMap.coordY, &outMap.coordZ }) {
            if (cc->valid && std::fabs(cc->sampleValue) < 1e-6) {
                double val = 0.0;
                if (DecodeAxisValue(outMap.localPlayerObj, *cc, val)) {
                    cc->sampleValue = val;
                }
            }
        }

        // Cross-check extracted 32-bit float rotation codecs (CodecProgram VM + linear ALU) against live concrete holder codec + JIT
        auto verifyRotCodec = [&](RotChannelInfo& ch) {
            if (!ch.viaHolder || ch.holderFieldOffset == 0 || ch.innerFieldOffset == 0) return;
            const auto hOpt = rt_.ReadOopField(outMap.localPlayerObj, ch.holderFieldOffset);
            if (!hOpt.has_value() || *hOpt == 0) return;
            const auto rawU32 = rt_.Proc().Read<std::uint32_t>(*hOpt + ch.innerFieldOffset, false);
            if (!rawU32.has_value()) return;

            // If holder stores an interface codec field (`this.codec`), resolve its exact concrete class from the live heap oop
            if (ch.hasCipher && !ch.floatProgram.valid && !ch.floatCandidatePrograms.empty() && ch.cipherFieldOffset != 0) {
                if (const auto cOpt = rt_.ReadOopField(*hOpt, ch.cipherFieldOffset); cOpt.has_value() && *cOpt != 0) {
                    const std::uintptr_t ck = rt_.ReadObjectKlass(*cOpt);
                    if (ck != 0) {
                        for (std::uintptr_t sk : rt_.SuperChain(ck)) {
                            const auto* cCls = rt_.FindClassByKlassVa(sk);
                            if (cCls == nullptr) continue;
                            for (const auto& [candCls, prog] : ch.floatCandidatePrograms) {
                                if (candCls == cCls->internalName) {
                                    ch.floatProgram = prog;
                                    break;
                                }
                            }
                            if (ch.floatProgram.valid) break;
                        }
                    }
                }
            }

            std::optional<float> jitVal;
            if (ch.getterCompiledEntry != 0) {
                std::uint64_t rax = 0, xmm0 = 0;
                if (rt_.Emu().EmulateJitMethod(ch.getterCompiledEntry, outMap.localPlayerObj, 0, 0, 0, 0, rax, xmm0, nullptr, 3000)) {
                    const std::uint32_t jBits = static_cast<std::uint32_t>(xmm0 & 0xFFFFFFFFULL);
                    float jitF = 0.0f;
                    std::memcpy(&jitF, &jBits, sizeof(float));
                    if (std::isfinite(jitF)) jitVal = jitF;
                }
            }

            // If concrete class lookup was unavailable, match candidate CodecPrograms against JITted getter output
            if (ch.hasCipher && !ch.floatProgram.valid && !ch.floatCandidatePrograms.empty() && jitVal.has_value()) {
                for (const auto& [_, prog] : ch.floatCandidatePrograms) {
                    std::uint64_t outBits = 0;
                    if (EvalCodecProgram(prog, *rawU32, ch.cipherKeyArg, outBits)) {
                        const std::uint32_t u = static_cast<std::uint32_t>(outBits & 0xFFFFFFFFULL);
                        float cf = 0.0f;
                        std::memcpy(&cf, &u, sizeof(float));
                        if (std::isfinite(cf) && std::fabs(cf - *jitVal) < 1e-2f) {
                            ch.floatProgram = prog;
                            break;
                        }
                    }
                }
            }

            float decF = 0.0f;
            if (!DecodeFloatWithChannel(*rawU32, ch, decF)) return;
            if (jitVal.has_value()) {
                if (std::fabs(decF - *jitVal) < 1e-2f) ch.floatCodecVerified = true;
            } else if (std::fabs(decF) <= 3600.0f) {
                ch.floatCodecVerified = true;
            }
        };
        verifyRotCodec(outMap.telemetry.yawChan);
        verifyRotCodec(outMap.telemetry.prevYawChan);
        verifyRotCodec(outMap.telemetry.pitchChan);
        verifyRotCodec(outMap.telemetry.prevPitchChan);
    }

    return outMap.minecraftKlass != 0 || outMap.entityKlass != 0 ||
           outMap.matrix4fKlass != 0 || !outMap.sdkClasses.empty();
}

bool StalzoneResolver::ReadMatrix4fObj(
    std::uintptr_t matObjVa,
    const std::vector<JavaField>& fields,
    std::array<float, 16>& outM
) const {
    if (matObjVa == 0) return false;
    std::size_t i = 0;
    for (const auto& f : fields) {
        if (!f.IsStatic() && f.descriptor == "F" && i < 16) {
            const auto v = rt_.ReadFloatField(matObjVa, f.offset);
            if (!v.has_value()) return false;
            outM[i++] = *v;
        }
    }
    return i == 16;
}

bool StalzoneResolver::ReadMatrix4fByOffsets(
    std::uintptr_t matObjVa,
    const std::array<std::uint32_t, 16>& offsets,
    std::array<float, 16>& outM
) const {
    if (matObjVa == 0) return false;
    for (std::size_t i = 0; i < 16; ++i) {
        if (offsets[i] == 0) return false;
        const auto v = rt_.ReadFloatField(matObjVa, offsets[i]);
        if (!v.has_value()) return false;
        outM[i] = *v;
    }
    return true;
}

bool StalzoneResolver::DecodeAxisValue(
    std::uintptr_t entityObjVa,
    const CoordAxisCodec& codec,
    double& outVal
) const {
    if (entityObjVa == 0 || !codec.valid) return false;
    if (codec.getterMethodEntry != 0) {
        std::uint64_t rax = 0, xmm0 = 0;
        if (rt_.Emu().EmulateJitMethod(codec.getterMethodEntry, entityObjVa, 0, 0, 0, 0, rax, xmm0, nullptr, 3000)) {
            if (DecodeBitsToWorldDouble(xmm0, codec.decodeOps, outVal)) return true;
        }
    }
    if (codec.entityFieldOff != 0 && (!codec.decodeOps.empty() || codec.program.valid)) {
        std::uintptr_t targetObj = entityObjVa;
        std::uint32_t targetOff = codec.entityFieldOff;
        if (codec.viaHolder) {
            const auto hOpt = rt_.ReadOopField(entityObjVa, codec.entityFieldOff);
            if (!hOpt.has_value() || *hOpt == 0 || codec.holderInnerOff == 0) return false;
            targetObj = *hOpt;
            targetOff = codec.holderInnerOff;
        }
        const auto rawBitsOpt = rt_.Proc().Read<std::uint64_t>(targetObj + targetOff, false);
        if (!rawBitsOpt.has_value()) return false;
        std::uint64_t rawBits = *rawBitsOpt;
        if (codec.usesPositionKey && codec.positionKeyOff != 0) {
            const auto keyOpt = rt_.Proc().Read<std::uint64_t>(entityObjVa + codec.positionKeyOff, false);
            if (keyOpt.has_value()) rawBits ^= *keyOpt;
        }
        if (codec.program.valid) {
            std::uint64_t outBits = 0;
            if (EvalCodecProgram(codec.program, rawBits, 0, outBits)) {
                double d = 0.0;
                std::memcpy(&d, &outBits, sizeof(double));
                if (std::isfinite(d) && std::fabs(d) < 1e9) {
                    outVal = d;
                    return true;
                }
            }
        }
        if (!codec.decodeOps.empty()) {
            return DecodeBitsToWorldDouble(rawBits, codec.decodeOps, outVal);
        }
    }
    return false;
}

bool StalzoneResolver::DecodeEntityPosition(
    std::uintptr_t entityObjVa,
    const StalzoneResolvedMap& map,
    double& outX,
    double& outY,
    double& outZ
) const {
    return DecodeAxisValue(entityObjVa, map.coordX, outX) &&
           DecodeAxisValue(entityObjVa, map.coordY, outY) &&
           DecodeAxisValue(entityObjVa, map.coordZ, outZ);
}

std::optional<float> StalzoneResolver::ReadEntityHealth(
    std::uintptr_t entityObjVa,
    const StalzoneResolvedMap& map
) const {
    if (entityObjVa == 0) return std::nullopt;
    const auto& t = map.telemetry;
    if (t.healthDataField.offset != 0 && t.dataEntryCurValOff != 0 && t.boxedFloatValueOff != 0) {
        if (const auto entryOpt = rt_.ReadOopField(entityObjVa, t.healthDataField.offset); entryOpt.has_value() && *entryOpt != 0) {
            if (const auto floatObj = rt_.ReadOopField(*entryOpt, t.dataEntryCurValOff); floatObj.has_value() && *floatObj != 0) {
                if (auto fv = rt_.ReadFloatField(*floatObj, t.boxedFloatValueOff); fv.has_value() && std::isfinite(*fv)) {
                    return fv;
                }
            }
        }
    }
    if (t.healthFallbackFloatField.offset != 0) {
        if (auto fv = rt_.ReadFloatField(entityObjVa, t.healthFallbackFloatField.offset); fv.has_value() && std::isfinite(*fv)) {
            return fv;
        }
    }
    return std::nullopt;
}

std::string StalzoneResolver::ReadEntityDisplayName(
    std::uintptr_t entityObjVa,
    const StalzoneResolvedMap& map
) const {
    if (entityObjVa == 0) return {};
    const std::uintptr_t ek = rt_.ReadObjectKlass(entityObjVa);
    if (ek == 0) return {};
    if (map.entityPlayerKlass != 0 && rt_.IsSubclassOf(ek, map.entityPlayerKlass) && map.telemetry.playerNameField.offset != 0) {
        if (map.telemetry.playerNameViaHolder && map.telemetry.playerNameHolderOff != 0) {
            if (const auto hOpt = rt_.ReadOopField(entityObjVa, map.telemetry.playerNameHolderOff); hOpt.has_value() && *hOpt != 0) {
                if (const auto so = rt_.ReadOopField(*hOpt, map.telemetry.playerNameField.offset); so.has_value() && *so != 0) {
                    if (auto s = rt_.ReadJavaString(*so); s.has_value() && !s->empty()) return *s;
                }
            }
        } else {
            if (const auto so = rt_.ReadOopField(entityObjVa, map.telemetry.playerNameField.offset); so.has_value() && *so != 0) {
                if (auto s = rt_.ReadJavaString(*so); s.has_value() && !s->empty()) return *s;
            }
        }
    }
    // Check subclass-declared non-dummy String fields (skip constant Entity tag like "XisWUCBXjDrHhT")
    std::string constTag;
    if (map.telemetry.entityConstTagField.offset != 0) {
        if (const auto cso = rt_.ReadOopField(entityObjVa, map.telemetry.entityConstTagField.offset); cso.has_value() && *cso != 0) {
            constTag = rt_.ReadJavaString(*cso).value_or("");
        }
    }
    for (std::uintptr_t kva : rt_.SuperChain(ek)) {
        if (kva == map.entityKlass) break;
        const auto* lc = rt_.FindClassByKlassVa(kva);
        if (lc == nullptr || IsJdkLibraryClass(lc->internalName)) continue;
        for (const auto& f : rt_.ReadDeclaredFields(kva)) {
            if (f.IsStatic() || f.descriptor != "Ljava/lang/String;") continue;
            if (const auto so = rt_.ReadOopField(entityObjVa, f.offset); so.has_value() && *so != 0) {
                if (auto s = rt_.ReadJavaString(*so); s.has_value() && !s->empty() && *s != constTag) {
                    return *s;
                }
            }
        }
    }
    return {};
}

bool StalzoneResolver::ReadEntityRotation(
    std::uintptr_t entityObjVa,
    const StalzoneResolvedMap& map,
    float& outYaw,
    float& outPitch
) const {
    if (entityObjVa == 0) return false;
    auto readChannel = [&](const ResolvedFieldRef& ref, const RotChannelInfo& ch, float& outVal) -> bool {
        if (!ch.viaHolder && !ch.hasCipher && ref.offset != 0) {
            const auto v = rt_.ReadFloatField(entityObjVa, ref.offset);
            if (v.has_value() && std::isfinite(*v)) {
                outVal = *v;
                return true;
            }
        }
        if (ch.viaHolder && ch.holderFieldOffset != 0 && ch.innerFieldOffset != 0) {
            if (const auto hOpt = rt_.ReadOopField(entityObjVa, ch.holderFieldOffset); hOpt.has_value() && *hOpt != 0) {
                if (!ch.hasCipher) {
                    const auto v = rt_.ReadFloatField(*hOpt, ch.innerFieldOffset);
                    if (v.has_value() && std::isfinite(*v)) {
                        outVal = *v;
                        return true;
                    }
                } else if (ch.floatCodecVerified) {
                    const auto rawU32 = rt_.Proc().Read<std::uint32_t>(*hOpt + ch.innerFieldOffset, false);
                    float f = 0.0f;
                    if (rawU32.has_value() && DecodeFloatWithChannel(*rawU32, ch, f)) {
                        outVal = f;
                        return true;
                    }
                }
            }
        }
        if (ch.getterCompiledEntry != 0) {
            std::uint64_t rax = 0, xmm0 = 0;
            if (rt_.Emu().EmulateJitMethod(ch.getterCompiledEntry, entityObjVa, 0, 0, 0, 0, rax, xmm0, nullptr, 3000)) {
                const std::uint32_t bits = static_cast<std::uint32_t>(xmm0 & 0xFFFFFFFFULL);
                float f = 0.0f;
                std::memcpy(&f, &bits, sizeof(float));
                if (std::isfinite(f)) {
                    outVal = f;
                    return true;
                }
            }
        }
        return false;
    };
    return readChannel(map.telemetry.yawField, map.telemetry.yawChan, outYaw) &&
           readChannel(map.telemetry.pitchField, map.telemetry.pitchChan, outPitch);
}

void StalzoneResolver::PrintSummary(const StalzoneResolvedMap& map) const {
    std::printf("\n==================== STALZONE LIVE RESOLVED MAP ====================\n");
    if (!map.anchors.decryptorClass.empty()) {
        std::printf("  StringTable     : %s.%s (+0x%X, %zu strings, get=cpCache sipush=0x%02X aaload=0x%02X)\n",
            map.anchors.decryptorClass.c_str(), map.anchors.decryptorField.c_str(),
            map.anchors.decryptorFieldOff, map.anchors.stringTableSize,
            map.anchors.sipushOpcode, map.anchors.aaloadOpcode);
    }
    std::printf("  Minecraft       : %s (Klass=0x%llX)\n",
        map.minecraftName.empty() ? "<not found>" : map.minecraftName.c_str(),
        static_cast<unsigned long long>(map.minecraftKlass));
    if (map.mcInstanceField.offset != 0) {
        std::printf("    .instance     : %s (%s) static +0x%X -> obj=0x%llX\n",
            map.mcInstanceField.name.c_str(), map.mcInstanceField.descriptor.c_str(),
            map.mcInstanceField.offset, static_cast<unsigned long long>(map.mcInstanceObj));
    }
    std::printf("  LocalPlayer     : %s (Klass=0x%llX)\n",
        map.localPlayerName.empty() ? "<not found>" : map.localPlayerName.c_str(),
        static_cast<unsigned long long>(map.localPlayerKlass));
    if (map.localPlayerObj != 0) {
        std::printf("    Minecraft.%s  : +0x%X -> obj=0x%llX\n",
            map.mcPlayerField.name.c_str(), map.mcPlayerField.offset,
            static_cast<unsigned long long>(map.localPlayerObj));
        double lx = 0, ly = 0, lz = 0;
        float lyaw = 0, lpitch = 0;
        const auto lhp = ReadEntityHealth(map.localPlayerObj, map);
        const auto lname = map.telemetry.localPlayerNameStr.empty()
            ? ReadEntityDisplayName(map.localPlayerObj, map)
            : map.telemetry.localPlayerNameStr;
        if (!lname.empty()) {
            if (map.telemetry.playerNameViaHolder) {
                std::printf("    Player.name   : %s (+0x%X->+0x%X) = \"%s\"\n",
                    map.telemetry.playerNameField.name.c_str(),
                    map.telemetry.playerNameHolderOff, map.telemetry.playerNameField.offset,
                    lname.c_str());
            } else {
                std::printf("    Player.name   : %s (+0x%X) = \"%s\"\n",
                    map.telemetry.playerNameField.name.c_str(), map.telemetry.playerNameField.offset, lname.c_str());
            }
        }
        if (DecodeEntityPosition(map.localPlayerObj, map, lx, ly, lz)) {
            std::printf("    Live Pos      : X=%.3f  Y=%.3f  Z=%.3f\n", lx, ly, lz);
        }
        if (ReadEntityRotation(map.localPlayerObj, map, lyaw, lpitch)) {
            if (map.telemetry.yawChan.viaHolder || map.telemetry.pitchChan.viaHolder) {
                std::printf("    Live Rot/HP   : Yaw=%.3f (+0x%X->+0x%X)  Pitch=%.3f (+0x%X->+0x%X)  HP=%.1f\n",
                    lyaw, map.telemetry.yawChan.holderFieldOffset, map.telemetry.yawField.offset,
                    lpitch, map.telemetry.pitchChan.holderFieldOffset, map.telemetry.pitchField.offset,
                    lhp.value_or(0.0f));
            } else {
                std::printf("    Live Rot/HP   : Yaw=%.3f (+0x%X)  Pitch=%.3f (+0x%X)  HP=%.1f\n",
                    lyaw, map.telemetry.yawField.offset,
                    lpitch, map.telemetry.pitchField.offset,
                    lhp.value_or(0.0f));
            }
        } else if (lhp.has_value()) {
            std::printf("    Live HP       : %.1f (+0x%X)\n", *lhp, map.telemetry.healthDataField.offset);
        }
    }
    std::printf("  EntityPlayer    : %s (Klass=0x%llX)\n",
        map.entityPlayerName.empty() ? "<not found>" : map.entityPlayerName.c_str(),
        static_cast<unsigned long long>(map.entityPlayerKlass));
    std::printf("  LivingEntity    : %s (Klass=0x%llX)\n",
        map.livingEntityName.empty() ? "<not found>" : map.livingEntityName.c_str(),
        static_cast<unsigned long long>(map.livingEntityKlass));
    if (map.telemetry.healthDataField.offset != 0) {
        std::printf("    Health chain  : LivingEntity.%s (+0x%X) -> %s (+0x%X Float.value @ +0x%X)\n",
            map.telemetry.healthDataField.name.c_str(), map.telemetry.healthDataField.offset,
            map.telemetry.dataEntryClassName.c_str(), map.telemetry.dataEntryCurValOff,
            map.telemetry.boxedFloatValueOff);
    }
    std::printf("  LivingBase      : %s (Klass=0x%llX)\n",
        map.livingBaseName.empty() ? "<not found>" : map.livingBaseName.c_str(),
        static_cast<unsigned long long>(map.livingBaseKlass));
    if (map.telemetry.yawField.offset != 0 && map.telemetry.pitchField.offset != 0) {
        auto fmtChan = [](const ResolvedFieldRef& f, const RotChannelInfo& ch) {
            char buf[96]{};
            if (ch.viaHolder) {
                std::snprintf(buf, sizeof(buf), "+0x%X->+0x%X (%s%s)",
                    ch.holderFieldOffset, ch.innerFieldOffset, f.name.c_str(),
                    ch.hasCipher ? (ch.floatCodecVerified ? ", cipher/VM-OK" : ", cipher") : "");
            } else {
                std::snprintf(buf, sizeof(buf), "+0x%X (%s)", f.offset, f.name.c_str());
            }
            return std::string(buf);
        };
        std::printf("    Rotation      : yaw=%s (prev=+0x%X)  pitch=%s (prev=+0x%X)\n",
            fmtChan(map.telemetry.yawField, map.telemetry.yawChan).c_str(), map.telemetry.prevYawField.offset,
            fmtChan(map.telemetry.pitchField, map.telemetry.pitchChan).c_str(), map.telemetry.prevPitchField.offset);
    }
    std::printf("  Entity          : %s (Klass=0x%llX, fields=%zu)\n",
        map.entityName.empty() ? "<not found>" : map.entityName.c_str(),
        static_cast<unsigned long long>(map.entityKlass), map.entityFields.size());
    for (const auto* cc : { &map.coordX, &map.coordY, &map.coordZ, &map.coordPrevX, &map.coordPrevY, &map.coordPrevZ }) {
        if (!cc->valid) continue;
        if (cc->viaHolder) {
            std::printf("    %-10s    : Entity+0x%X (%s) -> %s+0x%X (%s) | m#%zu salt=0x%08X ops=[%s] = %.3f\n",
                cc->axisName.c_str(), cc->entityFieldOff, cc->entityFieldName.c_str(),
                cc->holderClassName.c_str(), cc->holderInnerOff, cc->holderInnerName.c_str(),
                cc->getterMethodIdx, cc->keySalt, FormatAluOps(cc->decodeOps).c_str(), cc->sampleValue);
        } else {
            std::printf("    %-10s    : Entity+0x%X (%s) | m#%zu salt=0x%08X ops=[%s] = %.3f\n",
                cc->axisName.c_str(), cc->entityFieldOff, cc->entityFieldName.c_str(),
                cc->getterMethodIdx, cc->keySalt, FormatAluOps(cc->decodeOps).c_str(), cc->sampleValue);
        }
    }
    std::printf("  WorldClient     : %s (Klass=0x%llX, obj=0x%llX)\n",
        map.worldClientName.empty() ? "<not found>" : map.worldClientName.c_str(),
        static_cast<unsigned long long>(map.worldClientKlass),
        static_cast<unsigned long long>(map.worldObj));
    for (const auto& wc : map.worldContainerDetails) {
        std::printf("    World.%-7s +0x%X [%s] -> %s [arr=+0x%X(len=%u), size=+0x%X(live=%zu), keys=+0x%X]\n",
            wc.worldFieldName.c_str(), wc.worldFieldOff, wc.role.c_str(), wc.containerClass.c_str(),
            wc.arrayFieldOff, wc.arrayLength, wc.sizeFieldOff, wc.liveCount, wc.keyArrayFieldOff);
    }
    std::printf("  Matrix4f        : %s (Klass=0x%llX | colMajor=%s | active matrices=%zu)\n",
        map.matrix4fName.empty() ? "<not found>" : map.matrix4fName.c_str(),
        static_cast<unsigned long long>(map.matrix4fKlass),
        map.matrix4fColMajorOk ? "YES" : "NO",
        map.staticMatrices.size());
    if (map.matrix4fColMajorOk) {
        std::printf("    ColMajor [0..15]:");
        for (int i = 0; i < 16; ++i) {
            std::printf(" +0x%X", map.matrix4fColMajorOffsets[i]);
        }
        std::printf("\n");
    }
    for (std::size_t i = 0; i < map.staticMatrices.size() && i < 12; ++i) {
        const auto& m = map.staticMatrices[i];
        std::printf("    [MAT #%zu %-21s] %s.%s (+0x%X): [%.2f %.2f %.2f %.2f | ... | %.2f %.2f %.2f %.2f]\n",
            i + 1, m.role.c_str(), m.ownerClass.c_str(), m.fieldName.c_str(), m.staticFieldOff,
            m.liveValues[0], m.liveValues[1], m.liveValues[2], m.liveValues[3],
            m.liveValues[12], m.liveValues[13], m.liveValues[14], m.liveValues[15]);
    }
    std::printf("====================================================================\n");
}

void StalzoneResolver::WatchLiveLoop(const StalzoneResolvedMap& map) const {
    std::printf("[WATCH] Live telemetry loop started (Ctrl+C to stop)...\n");
    const MatrixCandidate* viewMat = nullptr;
    for (const auto& m : map.staticMatrices) {
        if (m.role == "ViewMatrix") { viewMat = &m; break; }
    }
    if (viewMat == nullptr && !map.staticMatrices.empty()) viewMat = &map.staticMatrices.front();

    while (true) {
        std::uintptr_t mcObj = 0;
        if (map.minecraftKlass != 0 && map.mcInstanceField.offset != 0) {
            const std::uintptr_t mirror = rt_.ReadMirrorVa(map.minecraftKlass);
            mcObj = rt_.ReadOopField(mirror, map.mcInstanceField.offset).value_or(0);
        }
        std::uintptr_t lpObj = 0, wObj = 0;
        if (mcObj != 0) {
            if (map.mcPlayerField.offset != 0) lpObj = rt_.ReadOopField(mcObj, map.mcPlayerField.offset).value_or(0);
            if (map.mcWorldField.offset != 0) wObj = rt_.ReadOopField(mcObj, map.mcWorldField.offset).value_or(0);
        }
        std::size_t entsCount = 0;
        if (wObj != 0 && !map.worldListFields.empty()) {
            for (const auto& wf : map.worldListFields) {
                if (const auto lo = rt_.ReadOopField(wObj, wf.offset).value_or(0); lo != 0) {
                    const std::size_t sz = rt_.ReadListObjects(lo, 2048).size();
                    if (sz > entsCount) entsCount = sz;
                }
            }
        }
        double x = 0, y = 0, z = 0;
        float yaw = 0, pitch = 0;
        const bool hasPos = DecodeEntityPosition(lpObj, map, x, y, z);
        const bool hasRot = ReadEntityRotation(lpObj, map, yaw, pitch);
        const auto hp = ReadEntityHealth(lpObj, map);

        char vmTag[48]{};
        if (viewMat != nullptr) {
            std::array<float, 16> vals{};
            if (const auto mo = rt_.ReadOopField(viewMat->fieldOwnerMirrorVa, viewMat->staticFieldOff);
                mo.has_value() && *mo != 0 && ReadMatrix4fByOffsets(*mo, viewMat->floatFieldOffsets, vals)) {
                std::snprintf(vmTag, sizeof(vmTag), "f=(%.2f,%.2f,%.2f)", vals[8], vals[9], vals[10]);
            }
        }

        char line[160]{};
        if (hasPos) {
            std::snprintf(line, sizeof(line),
                "[LIVE] XYZ=(%.2f,%.2f,%.2f) YP=(%.1f,%.1f) HP=%.0f ents=%zu %s",
                x, y, z, hasRot ? yaw : 0.0f, hasRot ? pitch : 0.0f, hp.value_or(0.0f), entsCount, vmTag);
        } else {
            std::snprintf(line, sizeof(line),
                "[LIVE] mc=0x%llX lp=0x%llX w=0x%llX ents=%zu %s",
                static_cast<unsigned long long>(mcObj),
                static_cast<unsigned long long>(lpObj),
                static_cast<unsigned long long>(wObj),
                entsCount, vmTag);
        }
        std::printf("\r%-108.108s", line);
        std::fflush(stdout);
        Sleep(250);
    }
}

bool StalzoneResolver::WriteJsonReport(
    const std::string& path,
    const JvmLayout& L,
    const StalzoneResolvedMap& map
) const {
    if (path.empty()) return false;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;

    auto esc = [](std::string_view s) {
        std::string r;
        r.reserve(s.size() + 4);
        for (char c : s) {
            if (c == '"' || c == '\\') r.push_back('\\');
            r.push_back(c);
        }
        return r;
    };

    char hex[32]{};
    auto toHex = [&](std::uint64_t v) -> const char* {
        std::snprintf(hex, sizeof(hex), "0x%llX", static_cast<unsigned long long>(v));
        return hex;
    };

    out << "{\n";
    out << "  \"jvm_layout\": {\n";
    out << "    \"jvm_sha256\": \"" << esc(L.jvmSha256) << "\",\n";
    out << "    \"narrow_shift\": " << L.narrowShift << ",\n";
    out << "    \"klass_mirror\": \"" << toHex(L.klassMirror) << "\",\n";
    out << "    \"klass_super\": \"" << toHex(L.klassSuper) << "\",\n";
    out << "    \"klass_field_count\": \"" << toHex(L.klassFieldCount) << "\",\n";
    out << "    \"cp_cache\": \"" << toHex(L.cpCache) << "\",\n";
    out << "    \"slot_constant_pool\": " << L.slotConstantPool << ",\n";
    out << "    \"slot_field_array\": " << L.slotFieldArray << ",\n";
    out << "    \"slot_method_array\": " << L.slotMethodArray << ",\n";
    out << "    \"cp_utf8_tag\": " << L.cpUtf8Tag << "\n";
    out << "  },\n";
    out << "  \"string_decryptor\": {\n";
    out << "    \"class\": \"" << esc(map.anchors.decryptorClass) << "\",\n";
    out << "    \"field\": \"" << esc(map.anchors.decryptorField) << "\",\n";
    out << "    \"offset\": \"" << toHex(map.anchors.decryptorFieldOff) << "\",\n";
    out << "    \"count\": " << map.anchors.stringTableSize << "\n";
    out << "  },\n";
    out << "  \"classes\": {\n";
    out << "    \"Minecraft\": \"" << esc(map.minecraftName) << "\",\n";
    out << "    \"EntityPlayer\": \"" << esc(map.entityPlayerName) << "\",\n";
    out << "    \"LivingEntity\": \"" << esc(map.livingEntityName) << "\",\n";
    out << "    \"LivingBase\": \"" << esc(map.livingBaseName) << "\",\n";
    out << "    \"Entity\": \"" << esc(map.entityName) << "\",\n";
    out << "    \"LocalPlayer\": \"" << esc(map.localPlayerName) << "\",\n";
    out << "    \"WorldClient\": \"" << esc(map.worldClientName) << "\",\n";
    out << "    \"World\": \"" << esc(map.worldName) << "\",\n";
    out << "    \"Matrix4f\": \"" << esc(map.matrix4fName) << "\"\n";
    out << "  },\n";
    out << "  \"fields\": {\n";
    out << "    \"Minecraft.instance\": \"" << esc(map.mcInstanceField.name) << " +0x" << std::hex << map.mcInstanceField.offset << std::dec << "\",\n";
    out << "    \"Minecraft.player\": \"" << esc(map.mcPlayerField.name) << " +0x" << std::hex << map.mcPlayerField.offset << std::dec << "\",\n";
    out << "    \"Minecraft.world\": \"" << esc(map.mcWorldField.name) << " +0x" << std::hex << map.mcWorldField.offset << std::dec << "\"\n";
    out << "  },\n";

    out << "  \"entity_codecs\": [\n";
    std::vector<const CoordAxisCodec*> codecs;
    for (const auto* cc : { &map.coordX, &map.coordY, &map.coordZ, &map.coordPrevX, &map.coordPrevY, &map.coordPrevZ }) {
        if (cc->valid) codecs.push_back(cc);
    }
    for (std::size_t i = 0; i < codecs.size(); ++i) {
        const auto* cc = codecs[i];
        out << "    { \"axis\": \"" << esc(cc->axisName) << "\", \"via_holder\": " << (cc->viaHolder ? "true" : "false")
            << ", \"entity_offset\": \"" << toHex(cc->entityFieldOff) << "\", \"holder_inner_offset\": \"" << toHex(cc->holderInnerOff)
            << "\", \"getter_method_idx\": " << cc->getterMethodIdx << ", \"key_salt\": \"" << toHex(cc->keySalt)
            << "\", \"decode_ops\": \"" << esc(FormatAluOps(cc->decodeOps)) << "\", \"sample\": " << cc->sampleValue << " }"
            << (i + 1 < codecs.size() ? "," : "") << "\n";
    }
    out << "  ],\n";

    out << "  \"living_telemetry\": {\n";
    out << "    \"player_name_field\": \"" << esc(map.telemetry.playerNameField.name) << "\", \"player_name_offset\": \"" << toHex(map.telemetry.playerNameField.offset) << "\",\n";
    out << "    \"local_player_name\": \"" << esc(map.telemetry.localPlayerNameStr) << "\",\n";
    out << "    \"health_data_offset\": \"" << toHex(map.telemetry.healthDataField.offset) << "\",\n";
    out << "    \"health_data_cur_offset\": \"" << toHex(map.telemetry.dataEntryCurValOff) << "\",\n";
    out << "    \"boxed_float_value_offset\": \"" << toHex(map.telemetry.boxedFloatValueOff) << "\",\n";
    out << "    \"health_fallback_offset\": \"" << toHex(map.telemetry.healthFallbackFloatField.offset) << "\",\n";
    out << "    \"yaw_offset\": \"" << toHex(map.telemetry.yawField.offset) << "\", \"prev_yaw_offset\": \"" << toHex(map.telemetry.prevYawField.offset) << "\",\n";
    out << "    \"pitch_offset\": \"" << toHex(map.telemetry.pitchField.offset) << "\", \"prev_pitch_offset\": \"" << toHex(map.telemetry.prevPitchField.offset) << "\"\n";
    out << "  },\n";

    out << "  \"world_lists\": [\n";
    for (std::size_t i = 0; i < map.worldContainerDetails.size(); ++i) {
        const auto& wc = map.worldContainerDetails[i];
        out << "    { \"world_field\": \"" << esc(wc.worldFieldName) << "\", \"world_offset\": \"" << toHex(wc.worldFieldOff)
            << "\", \"container_class\": \"" << esc(wc.containerClass) << "\", \"array_offset\": \"" << toHex(wc.arrayFieldOff)
            << "\", \"size_offset\": \"" << toHex(wc.sizeFieldOff) << "\", \"key_array_offset\": \"" << toHex(wc.keyArrayFieldOff)
            << "\", \"array_len\": " << wc.arrayLength << ", \"live_count\": " << wc.liveCount << " }"
            << (i + 1 < map.worldContainerDetails.size() ? "," : "") << "\n";
    }
    out << "  ],\n";

    out << "  \"matrix4f_col_major_offsets\": [";
    if (map.matrix4fColMajorOk) {
        for (int i = 0; i < 16; ++i) {
            out << "\"" << toHex(map.matrix4fColMajorOffsets[i]) << "\"" << (i < 15 ? ", " : "");
        }
    }
    out << "],\n";

    out << "  \"static_matrices\": [\n";
    for (std::size_t i = 0; i < map.staticMatrices.size(); ++i) {
        const auto& m = map.staticMatrices[i];
        out << "    { \"role\": \"" << esc(m.role) << "\", \"owner\": \"" << esc(m.ownerClass) << "\", \"field\": \"" << esc(m.fieldName)
            << "\", \"mirror\": \"" << toHex(m.fieldOwnerMirrorVa) << "\", \"offset\": \"" << toHex(m.staticFieldOff)
            << "\", \"col_major\": " << (m.columnMajorResolved ? "true" : "false") << " }"
            << (i + 1 < map.staticMatrices.size() ? "," : "") << "\n";
    }
    out << "  ]\n";
    out << "}\n";
    return true;
}

bool StalzoneResolver::WriteStringTableFile(const std::string& path, const StalzoneResolvedMap& map) const {
    if (path.empty() || map.stringTable.empty()) return false;
    std::FILE* fp = nullptr;
    if (fopen_s(&fp, path.c_str(), "w") != 0 || fp == nullptr) return false;
    std::fprintf(fp, "# STALZONE live decrypted string table (%s.%s, count=%zu)\n",
                 map.anchors.decryptorClass.c_str(), map.anchors.decryptorField.c_str(), map.stringTable.size());
    for (std::size_t i = 0; i < map.stringTable.size(); ++i) {
        if (!map.stringTable[i].empty()) {
            std::fprintf(fp, "[%zu] %s\n", i, map.stringTable[i].c_str());
        }
    }
    std::fclose(fp);
    return true;
}

bool StalzoneResolver::WriteTextReport(
    const std::string& path,
    std::uint32_t pid,
    const std::string& processPath,
    const JvmLayout& L,
    const StalzoneResolvedMap& map
) {
    if (path.empty()) return false;
    std::FILE* fp = nullptr;
    if (fopen_s(&fp, path.c_str(), "w") != 0 || fp == nullptr) return false;

    std::fprintf(fp, "========================================================================\n");
    std::fprintf(fp, "  SZ_DUMPER - STALZONE RUNTIME SDK & LAYOUT REPORT\n");
    std::fprintf(fp, "========================================================================\n");
    std::fprintf(fp, "Target PID  : %u\n", pid);
    std::fprintf(fp, "Target Path : %s\n", processPath.c_str());
    std::fprintf(fp, "jvm.dll SHA : %s\n", L.jvmSha256.c_str());
    std::fprintf(fp, "Loaded SysClasses: %zu\n\n", rt_.Classes().size());

    std::fprintf(fp, "[1] HOTSPOT DYNAMIC LAYOUT\n");
    std::fprintf(fp, "  narrow_shift        = %u\n", L.narrowShift);
    std::fprintf(fp, "  klass_mirror        = 0x%X   klass_super = 0x%X   klass_loader = 0x%X\n",
                 L.klassMirror, L.klassSuper, L.klassLoaderData);
    std::fprintf(fp, "  klass_next          = 0x%X   klass_field_count = 0x%X   cld_classes = 0x%X\n",
                 L.klassNext, L.klassFieldCount, L.loaderDataClasses);
    std::fprintf(fp, "  mirror_klass        = 0x%X   mirror_name = 0x%X   mirror_loader = 0x%X\n",
                 L.mirrorKlass, L.mirrorName, L.mirrorClassLoader);
    std::fprintf(fp, "  string_value        = 0x%X   string_coder = 0x%X\n", L.stringValue, L.stringCoder);
    std::fprintf(fp, "  cp_tags             = 0x%X   cp_holder = 0x%X   cp_symbols = 0x%X   cp_cache = 0x%X\n",
                 L.cpTags, L.cpHolder, L.cpSymbols, L.cpCache);
    std::fprintf(fp, "  slots               = cp:%u  fields:%u  methods:%u   utf8_tag=%u  sym_hdr=%u\n",
                 L.slotConstantPool, L.slotFieldArray, L.slotMethodArray, L.cpUtf8Tag, L.symbolHeader);
    std::fprintf(fp, "  method_cm           = 0x%X   cm_const = 0x%X   cm_words = 0x%X   cm_code = 0x%X\n",
                 L.methodConstMethod, L.cmConstants, L.cmSizeWords, L.cmCodeOffset);
    std::fprintf(fp, "  field_info          = stride:%u flags:%u name:%u sig:%u offset:%u initval:%u\n\n",
                 L.fieldStride, L.fieldFlags, L.fieldName, L.fieldSignature, L.fieldOffset, L.fieldInitval);

    std::fprintf(fp, "[2] DECRYPTED STRING TABLE\n");
    std::fprintf(fp, "  Decryptor Class     : %s (Klass=0x%llX)\n",
                 map.anchors.decryptorClass.empty() ? "<none>" : map.anchors.decryptorClass.c_str(),
                 static_cast<unsigned long long>(map.anchors.decryptorKlassVa));
    std::fprintf(fp, "  Static String[]     : %s (+0x%X, count=%zu)\n",
                 map.anchors.decryptorField.empty() ? "<none>" : map.anchors.decryptorField.c_str(),
                 map.anchors.decryptorFieldOff, map.anchors.stringTableSize);
    std::fprintf(fp, "  Opcodes             : sipush=0x%02X  aaload=0x%02X\n\n",
                 map.anchors.sipushOpcode, map.anchors.aaloadOpcode);

    auto dumpClassBlock = [&](const char* label, std::uintptr_t klassVa, std::uintptr_t sampleObjVa) {
        const auto* lc = (klassVa != 0) ? rt_.FindClassByKlassVa(klassVa) : nullptr;
        const std::uintptr_t mirrorVa = (klassVa != 0) ? rt_.ReadMirrorVa(klassVa) : 0;
        std::fprintf(fp, "  %s : %s (Klass=0x%llX, Mirror=0x%llX, SampleObj=0x%llX)\n",
                     label,
                     lc ? lc->internalName.c_str() : "<not found>",
                     static_cast<unsigned long long>(klassVa),
                     static_cast<unsigned long long>(mirrorVa),
                     static_cast<unsigned long long>(sampleObjVa));
        if (klassVa == 0) return;
        const auto fields = rt_.ReadDeclaredFields(klassVa);
        for (const auto& f : fields) {
            std::fprintf(fp, "      %-6s +0x%04X  %-24s %s",
                         f.IsStatic() ? "static" : "inst",
                         f.offset, f.name.c_str(), f.descriptor.c_str());
            const std::uintptr_t base = f.IsStatic() ? mirrorVa : sampleObjVa;
            if (base != 0 && !f.descriptor.empty()) {
                if (f.descriptor.front() == 'L' || f.descriptor.front() == '[') {
                    if (auto v = rt_.ReadOopField(base, f.offset)) {
                        std::fprintf(fp, "  = 0x%llX", static_cast<unsigned long long>(*v));
                        if (*v != 0 && f.descriptor == "Ljava/lang/String;") {
                            if (auto s = rt_.ReadJavaString(*v); s.has_value()) {
                                std::fprintf(fp, " (\"%s\")", s->c_str());
                            }
                        }
                    }
                } else if (f.descriptor == "I") {
                    if (auto v = rt_.ReadIntField(base, f.offset)) std::fprintf(fp, "  = %d", *v);
                } else if (f.descriptor == "J") {
                    if (auto v = rt_.ReadLongField(base, f.offset)) {
                        std::fprintf(fp, "  = %lld (0x%llX)", static_cast<long long>(*v),
                                     static_cast<unsigned long long>(*v));
                    }
                } else if (f.descriptor == "F") {
                    if (auto v = rt_.ReadFloatField(base, f.offset)) std::fprintf(fp, "  = %.4f", *v);
                } else if (f.descriptor == "D") {
                    if (auto v = rt_.ReadDoubleField(base, f.offset)) std::fprintf(fp, "  = %.6f", *v);
                }
            }
            std::fprintf(fp, "\n");
        }
        std::fprintf(fp, "\n");
    };

    std::fprintf(fp, "[3] RESOLVED GAME CLASSES & LIVE OFFSETS\n");
    dumpClassBlock("Minecraft   ", map.minecraftKlass, map.mcInstanceObj);
    dumpClassBlock("LocalPlayer ", map.localPlayerKlass, map.localPlayerObj);
    dumpClassBlock("EntityPlayer", map.entityPlayerKlass, map.localPlayerObj);
    dumpClassBlock("LivingEntity", map.livingEntityKlass, map.localPlayerObj);
    dumpClassBlock("LivingBase  ", map.livingBaseKlass, map.localPlayerObj);
    dumpClassBlock("Entity      ", map.entityKlass, map.localPlayerObj);
    dumpClassBlock("WorldClient ", map.worldClientKlass, map.worldObj);
    dumpClassBlock("World       ", map.worldKlass, map.worldObj);
    dumpClassBlock("Matrix4f    ", map.matrix4fKlass, 0);

    std::fprintf(fp, "[4] DECODED ENTITY CODECS & LIVING TELEMETRY\n");
    for (const auto* cc : { &map.coordX, &map.coordY, &map.coordZ, &map.coordPrevX, &map.coordPrevY, &map.coordPrevZ }) {
        if (!cc->valid) continue;
        std::fprintf(fp, "  %-10s: viaHolder=%s entity+0x%X(%s) inner+0x%X(%s) | Entity.m#%zu salt=0x%08X | ops=[%s] | lp=%.4f\n",
                     cc->axisName.c_str(), cc->viaHolder ? "true" : "false",
                     cc->entityFieldOff, cc->entityFieldName.c_str(),
                     cc->holderInnerOff, cc->holderInnerName.c_str(),
                     cc->getterMethodIdx, cc->keySalt, FormatAluOps(cc->decodeOps).c_str(), cc->sampleValue);
    }
    if (!map.telemetry.localPlayerNameStr.empty()) {
        std::fprintf(fp, "  Player.name : %s (+0x%X) = \"%s\"\n",
                     map.telemetry.playerNameField.name.c_str(), map.telemetry.playerNameField.offset,
                     map.telemetry.localPlayerNameStr.c_str());
    }
    if (map.telemetry.healthDataField.offset != 0) {
        std::fprintf(fp, "  Health      : LivingEntity.%s (+0x%X) -> %s (base=+0x%X, cur=+0x%X, Float.val=+0x%X) | fallback=LivingEntity+0x%X\n",
                     map.telemetry.healthDataField.name.c_str(), map.telemetry.healthDataField.offset,
                     map.telemetry.dataEntryClassName.c_str(),
                     map.telemetry.dataEntryBaseValOff, map.telemetry.dataEntryCurValOff,
                     map.telemetry.boxedFloatValueOff, map.telemetry.healthFallbackFloatField.offset);
    }
    if (map.telemetry.yawField.offset != 0 || map.telemetry.pitchField.offset != 0) {
        std::fprintf(fp, "  Rotation    : yaw=+0x%X(%s) prevYaw=+0x%X(%s) | pitch=+0x%X(%s) prevPitch=+0x%X(%s)\n",
                     map.telemetry.yawField.offset, map.telemetry.yawField.name.c_str(),
                     map.telemetry.prevYawField.offset, map.telemetry.prevYawField.name.c_str(),
                     map.telemetry.pitchField.offset, map.telemetry.pitchField.name.c_str(),
                     map.telemetry.prevPitchField.offset, map.telemetry.prevPitchField.name.c_str());
    }
    if (map.matrix4fColMajorOk) {
        std::fprintf(fp, "  Matrix4f CM : ");
        for (int i = 0; i < 16; ++i) {
            std::fprintf(fp, "m%d%d=+0x%02X(%s)%s", i / 4, i % 4,
                         map.matrix4fColMajorOffsets[i], map.matrix4fColMajorNames[i].c_str(),
                         i < 15 ? " " : "");
        }
        std::fprintf(fp, "\n");
    }
    std::fprintf(fp, "\n");

    std::fprintf(fp, "[5] WORLD LISTS, LIVE ENTITIES & MATRICES\n");
    std::fprintf(fp, "  Minecraft.instance = %s (+0x%X) -> 0x%llX\n",
                 map.mcInstanceField.name.c_str(), map.mcInstanceField.offset,
                 static_cast<unsigned long long>(map.mcInstanceObj));
    std::fprintf(fp, "  Minecraft.player   = %s (+0x%X) -> 0x%llX\n",
                 map.mcPlayerField.name.c_str(), map.mcPlayerField.offset,
                 static_cast<unsigned long long>(map.localPlayerObj));
    std::fprintf(fp, "  Minecraft.world    = %s (+0x%X) -> 0x%llX\n",
                 map.mcWorldField.name.c_str(), map.mcWorldField.offset,
                 static_cast<unsigned long long>(map.worldObj));
    for (const auto& wc : map.worldContainerDetails) {
        std::fprintf(fp, "  World.%-14s +0x%X -> %s [arr=+0x%X(%s, len=%u), size=+0x%X(%s), keys=+0x%X(%s), count=%zu]\n",
                     wc.worldFieldName.c_str(), wc.worldFieldOff, wc.containerClass.c_str(),
                     wc.arrayFieldOff, wc.arrayFieldName.c_str(), wc.arrayLength,
                     wc.sizeFieldOff, wc.sizeFieldName.c_str(),
                     wc.keyArrayFieldOff, wc.keyArrayFieldName.c_str(), wc.liveCount);
        std::vector<std::uintptr_t> elems;
        if (const auto lo = rt_.ReadOopField(map.worldObj, wc.worldFieldOff); lo.has_value() && *lo != 0) {
            elems = rt_.ReadListObjects(*lo, 256);
        }
        const std::size_t preview = (std::min<std::size_t>)(elems.size(), 32);
        for (std::size_t ei = 0; ei < preview; ++ei) {
            const std::uintptr_t e = elems[ei];
            const std::uintptr_t ek = rt_.ReadObjectKlass(e);
            const auto* ec = (ek != 0) ? rt_.FindClassByKlassVa(ek) : nullptr;
            std::fprintf(fp, "    [ENT #%zu] 0x%llX  klass=%s",
                         ei, static_cast<unsigned long long>(e),
                         ec ? ec->internalName.c_str() : "<unknown>");
            double ex = 0, ey = 0, ez = 0;
            if (DecodeEntityPosition(e, map, ex, ey, ez)) {
                std::fprintf(fp, "  pos=(%.3f, %.3f, %.3f)", ex, ey, ez);
            }
            if (const auto hp = ReadEntityHealth(e, map); hp.has_value()) {
                std::fprintf(fp, "  hp=%.1f", *hp);
            }
            if (const std::string dn = ReadEntityDisplayName(e, map); !dn.empty()) {
                std::fprintf(fp, "  name=\"%s\"", dn.c_str());
            }
            std::fprintf(fp, "\n");
        }
    }
    for (std::size_t i = 0; i < map.staticMatrices.size(); ++i) {
        const auto& m = map.staticMatrices[i];
        std::fprintf(fp, "  [MAT #%zu %-21s] %s.%s (mirror=0x%llX, +0x%X)\n",
                     i + 1, m.role.c_str(), m.ownerClass.c_str(), m.fieldName.c_str(),
                     static_cast<unsigned long long>(m.fieldOwnerMirrorVa), m.staticFieldOff);
        std::fprintf(fp, "           [%.3f %.3f %.3f %.3f | %.3f %.3f %.3f %.3f | %.3f %.3f %.3f %.3f | %.3f %.3f %.3f %.3f]\n",
                     m.liveValues[0], m.liveValues[1], m.liveValues[2], m.liveValues[3],
                     m.liveValues[4], m.liveValues[5], m.liveValues[6], m.liveValues[7],
                     m.liveValues[8], m.liveValues[9], m.liveValues[10], m.liveValues[11],
                     m.liveValues[12], m.liveValues[13], m.liveValues[14], m.liveValues[15]);
    }

    std::fclose(fp);
    return true;
}

} // namespace szd
