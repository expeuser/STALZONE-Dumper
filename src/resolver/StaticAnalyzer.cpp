#include "resolver/StaticAnalyzer.hpp"
#include "resolver/StalzoneResolver.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <map>
#include <utility>

namespace szd {

namespace {

[[nodiscard]] std::uint16_t ReadBe16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

[[nodiscard]] std::int16_t ReadBeS16(const std::uint8_t* p) noexcept {
    return static_cast<std::int16_t>(ReadBe16(p));
}

[[nodiscard]] std::int32_t ReadBeS32(const std::uint8_t* p) noexcept {
    const std::uint32_t u = (static_cast<std::uint32_t>(p[0]) << 24) |
                            (static_cast<std::uint32_t>(p[1]) << 16) |
                            (static_cast<std::uint32_t>(p[2]) << 8) |
                            static_cast<std::uint32_t>(p[3]);
    return static_cast<std::int32_t>(u);
}

[[nodiscard]] std::uint16_t ReadLe16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(p[0] | (static_cast<std::uint16_t>(p[1]) << 8));
}

[[nodiscard]] bool IsTerminalStdOp(std::uint8_t stdOp) noexcept {
    return (stdOp >= 0xACU && stdOp <= 0xB1U) || stdOp == 0xBFU ||
           stdOp == 0xA7U || stdOp == 0xC8U || stdOp == 0xAAU || stdOp == 0xABU;
}

[[nodiscard]] bool IsBranchStdOp(std::uint8_t stdOp) noexcept {
    return (stdOp >= 0x99U && stdOp <= 0xA8U) || stdOp == 0xC6U || stdOp == 0xC7U ||
           stdOp == 0xC8U || stdOp == 0xC9U;
}

[[nodiscard]] bool IsRefStdOp(std::uint8_t stdOp) noexcept {
    return (stdOp >= 0xB2U && stdOp <= 0xB9U) ||
           stdOp == 0xBBU || stdOp == 0xBDU || stdOp == 0xC0U || stdOp == 0xC1U;
}

void PushAluConstOrBin(std::vector<DecodedInsn>& out, std::uint32_t pc, std::uint8_t rawOp,
                       std::uint8_t stdOp, std::int64_t lval, bool isConst = false) {
    DecodedInsn d{};
    d.pc = pc;
    d.rawOp = rawOp;
    d.stdOp = stdOp;
    d.length = 2;
    d.longVal = lval;
    d.intVal = static_cast<std::int32_t>(lval);
    d.isNumericConst = isConst;
    out.push_back(std::move(d));
}

} // namespace

double StaticCoordCodecProgram::Eval(double rawVal, std::uint64_t key) const noexcept {
    std::uint64_t bits = 0;
    std::memcpy(&bits, &rawVal, sizeof(bits));
    bits ^= key;
    for (const auto& s : steps) {
        switch (s.kind) {
        case CodecAluStep::Kind::Add: bits += s.imm; break;
        case CodecAluStep::Kind::Sub: bits -= s.imm; break;
        case CodecAluStep::Kind::Xor: bits ^= s.imm; break;
        case CodecAluStep::Kind::Rol: bits = std::rotl(bits, static_cast<int>(s.rot & 63U)); break;
        case CodecAluStep::Kind::Ror: bits = std::rotr(bits, static_cast<int>(s.rot & 63U)); break;
        }
    }
    double out = 0.0;
    std::memcpy(&out, &bits, sizeof(out));
    return out;
}

std::string ReturnDescriptorOf(std::string_view methodDesc) {
    const auto pos = methodDesc.find(')');
    if (pos == std::string_view::npos || pos + 1 >= methodDesc.size()) return {};
    return std::string(methodDesc.substr(pos + 1));
}

std::vector<std::string> ArgDescriptorsOf(std::string_view methodDesc) {
    std::vector<std::string> args;
    if (methodDesc.size() < 2 || methodDesc.front() != '(') return args;
    std::size_t i = 1;
    while (i < methodDesc.size() && methodDesc[i] != ')') {
        const std::size_t start = i;
        while (i < methodDesc.size() && methodDesc[i] == '[') ++i;
        if (i >= methodDesc.size()) break;
        if (methodDesc[i] == 'L') {
            const auto semi = methodDesc.find(';', i);
            if (semi == std::string_view::npos) break;
            i = semi + 1;
        } else {
            ++i;
        }
        args.emplace_back(methodDesc.substr(start, i - start));
    }
    return args;
}

std::string DescriptorInternalName(std::string_view objDesc) {
    if (objDesc.size() >= 3 && objDesc.front() == 'L' && objDesc.back() == ';') {
        return std::string(objDesc.substr(1, objDesc.size() - 2));
    }
    return {};
}

void BytecodeDecoder::LoadStaticDefaults() noexcept {
    table_.fill(OpEntry{ 0, 0, false });
    branchMap_.fill(0);
    switchMap_.fill(0);
    wideAllowed_.fill(false);

    auto setOp = [&](std::uint8_t raw, std::uint8_t w, std::uint8_t stdOp) {
        table_[raw] = OpEntry{ w, stdOp, true };
    };

    // Observed STALZONE HotSpot bytecode permutation (verified below against live JDK methods + cpCache!)
    struct Rule { std::uint8_t raw; std::uint8_t w; std::uint8_t stdOp; };
    static constexpr Rule kRules[] = {
        { 0x05, 1, 0x00 }, { 0x1A, 1, 0x00 }, { 0x20, 1, 0x00 }, { 0x44, 1, 0x00 }, { 0x6D, 1, 0x00 }, { 0x64, 4, 0x00 },
        { 0x46, 5, 0x01 }, { 0xC5, 3, 0x02 }, { 0x0E, 5, 0x03 }, { 0x68, 3, 0x04 }, { 0xA6, 5, 0x05 }, { 0x73, 4, 0x06 },
        { 0x5F, 3, 0x07 }, { 0x03, 3, 0x08 }, { 0x18, 4, 0x09 }, { 0x45, 5, 0x0A }, { 0x2E, 3, 0x0B }, { 0xCD, 4, 0x0C },
        { 0x6A, 3, 0x0D }, { 0x7F, 3, 0x0E }, { 0xB0, 4, 0x0F },
        { 0x34, 2, 0x10 }, { 0xBE, 3, 0x11 }, { 0x28, 2, 0x12 }, { 0x9C, 3, 0x13 }, { 0x2F, 3, 0x14 },
        { 0x8E, 2, 0x15 }, { 0xDB, 2, 0x15 }, { 0xEB, 2, 0x15 }, { 0xF8, 2, 0x15 },
        { 0x55, 2, 0x16 }, { 0x8C, 2, 0x17 }, { 0xC1, 2, 0x18 }, { 0xA7, 2, 0x19 },
        { 0x6B, 5, 0x1A }, { 0x62, 4, 0x1B }, { 0x33, 4, 0x1C }, { 0xA9, 4, 0x1D },
        { 0x53, 3, 0x1E }, { 0x7B, 3, 0x1F }, { 0xCC, 4, 0x20 }, { 0x0A, 5, 0x21 },
        { 0x97, 4, 0x22 }, { 0x17, 4, 0x23 }, { 0x88, 3, 0x24 }, { 0x89, 3, 0x25 },
        { 0x66, 5, 0x26 }, { 0x3E, 3, 0x27 }, { 0x9A, 5, 0x28 }, { 0x49, 4, 0x29 },
        { 0x38, 1, 0x2A }, { 0xDC, 1, 0x2A }, { 0xE8, 1, 0x2A }, { 0xA4, 3, 0x2B }, { 0x61, 3, 0x2C }, { 0x4E, 4, 0x2D },
        { 0x58, 5, 0x2E }, { 0x78, 3, 0x2F }, { 0x13, 5, 0x30 }, { 0x9F, 3, 0x31 }, { 0xC3, 4, 0x32 }, { 0x1E, 3, 0x33 },
        { 0x67, 1, 0x34 }, { 0x09, 3, 0x35 },
        { 0x3A, 2, 0x36 }, { 0x3D, 2, 0x37 }, { 0x5B, 2, 0x38 }, { 0xD1, 2, 0x39 }, { 0x90, 2, 0x3A },
        { 0x14, 4, 0x3B }, { 0x19, 3, 0x3C }, { 0x83, 3, 0x3D }, { 0x4B, 4, 0x3E },
        { 0xB4, 5, 0x3F }, { 0xA5, 3, 0x40 }, { 0x57, 3, 0x41 }, { 0x8F, 4, 0x42 },
        { 0x98, 3, 0x43 }, { 0x41, 4, 0x44 }, { 0xC6, 5, 0x45 }, { 0xBB, 4, 0x46 },
        { 0xB6, 4, 0x47 }, { 0x91, 4, 0x48 }, { 0x56, 5, 0x49 }, { 0xAA, 4, 0x4A },
        { 0x74, 3, 0x4B }, { 0x3B, 4, 0x4C }, { 0xAB, 4, 0x4D }, { 0x59, 4, 0x4E },
        { 0xB5, 4, 0x4F }, { 0xBF, 3, 0x50 }, { 0x8D, 5, 0x51 }, { 0x4A, 3, 0x52 }, { 0x29, 5, 0x53 },
        { 0x11, 5, 0x54 }, { 0x2A, 3, 0x55 }, { 0xBD, 3, 0x56 },
        { 0x9B, 3, 0x57 }, { 0x76, 5, 0x58 }, { 0xBA, 5, 0x59 }, { 0x99, 3, 0x5A },
        { 0x80, 4, 0x5B }, { 0xB7, 4, 0x5C }, { 0x77, 3, 0x5D }, { 0x37, 5, 0x5E }, { 0x7A, 4, 0x5F },
        { 0xC4, 5, 0x60 }, { 0x2C, 3, 0x61 }, { 0x95, 5, 0x62 }, { 0xB8, 3, 0x63 }, { 0xB2, 3, 0x64 },
        { 0xA0, 5, 0x65 }, { 0x6E, 3, 0x66 }, { 0x87, 4, 0x67 }, { 0x24, 5, 0x68 }, { 0xAD, 4, 0x69 },
        { 0x82, 5, 0x6A }, { 0x1B, 5, 0x6B }, { 0x32, 3, 0x6C }, { 0x8B, 5, 0x6D }, { 0xCB, 3, 0x6E },
        { 0x0C, 5, 0x6F }, { 0x3F, 4, 0x70 }, { 0xB3, 4, 0x71 }, { 0x5D, 3, 0x72 }, { 0xCF, 3, 0x73 },
        { 0x08, 5, 0x74 }, { 0x1F, 5, 0x75 }, { 0x85, 3, 0x76 }, { 0xD3, 4, 0x77 }, { 0x0B, 4, 0x78 },
        { 0x2D, 4, 0x79 }, { 0x6F, 3, 0x7A }, { 0x1C, 3, 0x7B }, { 0x69, 5, 0x7C }, { 0xB1, 3, 0x7D },
        { 0x93, 5, 0x7E }, { 0x30, 3, 0x7F }, { 0xAF, 3, 0x80 }, { 0xB9, 3, 0x81 }, { 0x43, 3, 0x82 },
        { 0xAC, 5, 0x83 }, { 0x8A, 3, 0x84 }, { 0x15, 3, 0x85 }, { 0x4D, 5, 0x86 }, { 0xA3, 5, 0x87 },
        { 0x9D, 4, 0x88 }, { 0x9E, 3, 0x89 }, { 0x22, 5, 0x8A }, { 0x84, 4, 0x8B }, { 0x35, 3, 0x8C },
        { 0xC7, 4, 0x8D }, { 0xA2, 4, 0x8E }, { 0x12, 5, 0x8F }, { 0x39, 3, 0x90 }, { 0x07, 4, 0x91 },
        { 0x06, 5, 0x92 }, { 0x0F, 4, 0x93 }, { 0x5C, 3, 0x94 }, { 0x47, 5, 0x95 }, { 0x04, 3, 0x96 },
        { 0xC0, 5, 0x97 }, { 0x16, 5, 0x98 },
        { 0x6C, 1, 0xAE }, { 0xC2, 1, 0xAF }, { 0x50, 1, 0xAC }, { 0x92, 1, 0xAD },
        { 0x7E, 1, 0xB0 }, { 0x7C, 1, 0xB1 }, { 0xED, 1, 0xB1 },
        { 0xAE, 3, 0xB2 }, { 0x31, 3, 0xB3 }, { 0x81, 3, 0xB4 }, { 0x4C, 3, 0xB5 },
        { 0x86, 3, 0xB6 }, { 0xF6, 3, 0xB6 }, { 0x79, 3, 0xB7 }, { 0x48, 3, 0xB8 }, { 0xCE, 5, 0xB9 },
        { 0x52, 3, 0xBB }, { 0x42, 2, 0xBC }, { 0x5E, 3, 0xBD }, { 0xA8, 1, 0xBE }, { 0xD2, 1, 0xBF },
        { 0x27, 3, 0xC0 }, { 0x63, 3, 0xC1 }, { 0xC9, 1, 0xC2 }, { 0x02, 1, 0xC3 }, { 0x10, 4, 0xC5 },
        // Runtime quickened field opcodes
        { 0xD7, 3, 0xB4 }, { 0xD8, 3, 0xB4 }, { 0xDD, 3, 0xB4 }, { 0xE2, 3, 0xB4 },
        { 0xE9, 3, 0xB4 }, { 0xEA, 3, 0xB4 }, { 0xF2, 3, 0xB4 }, { 0xF5, 3, 0xB4 },
        { 0xD9, 3, 0xB5 }, { 0xDE, 3, 0xB5 }, { 0xDF, 3, 0xB5 }, { 0xE1, 3, 0xB5 },
        { 0xE3, 3, 0xB5 }, { 0xE5, 3, 0xB5 }, { 0xEC, 3, 0xB5 }, { 0xF0, 3, 0xB5 }, { 0xF4, 3, 0xB5 }
    };
    for (const auto& r : kRules) setOp(r.raw, r.w, r.stdOp);

    branchMap_[0x00] = 0xA4; branchMap_[0x01] = 0xA3; branchMap_[0x5A] = 0xA1;
    branchMap_[0x70] = 0xA0; branchMap_[0x96] = 0x9F; branchMap_[0xBC] = 0xA2;
    branchMap_[0x0D] = 0x9D; branchMap_[0x1D] = 0x9B; branchMap_[0x21] = 0x9C;
    branchMap_[0x3C] = 0x99; branchMap_[0x60] = 0x9E; branchMap_[0xCA] = 0x9A;
    branchMap_[0x72] = 0xA5; branchMap_[0x75] = 0xA6; branchMap_[0x71] = 0xC7;
    branchMap_[0xD4] = 0xC6; branchMap_[0x26] = 0xA7; branchMap_[0x25] = 0xC8;

    switchMap_[0xA1] = 0xAA;
    switchMap_[0xC8] = 0xAB;
    switchMap_[0xF3] = 0xAB;
    switchMap_[0xEE] = 0xAB;

    for (std::uint8_t wop : { std::uint8_t{0x8E}, std::uint8_t{0x3A}, std::uint8_t{0xA7}, std::uint8_t{0x90},
                              std::uint8_t{0x55}, std::uint8_t{0x3D}, std::uint8_t{0x8C}, std::uint8_t{0x5B},
                              std::uint8_t{0xC1}, std::uint8_t{0xD1}, std::uint8_t{0x8A} }) {
        wideAllowed_[wop] = true;
    }
    calibrated_ = true;
}

bool BytecodeDecoder::Calibrate(JvmRuntime& jvm) {
    LoadStaticDefaults();

    // Live self-verification against java/lang/Object.toString()Ljava/lang/String;
    calibrated_ = false;
    const LoadedClass* objCls = jvm.FindClass("java/lang/Object");
    if (objCls != nullptr) {
        const auto* cp = jvm.ReadConstantPoolData(objCls->klassVa);
        const auto methods = jvm.ReadDeclaredMethods(objCls->klassVa, true);
        for (const auto& m : methods) {
            if (m.name == "toString" && m.descriptor == "()Ljava/lang/String;" && !m.bytecodes.empty()) {
                calibrated_ = true;
                const auto insns = Decode(m, cp);
                bool sawNewSb = false, sawHex = false, sawAt = false, sawAreturn = false;
                for (const auto& ins : insns) {
                    if (ins.stdOp == 0xBB && ins.typeName == "java/lang/StringBuilder") sawNewSb = true;
                    if (ins.stdOp == 0xB8 && ins.memberRef.owner == "java/lang/Integer" &&
                        ins.memberRef.name == "toHexString") sawHex = true;
                    if ((ins.stdOp == 0x12 || ins.stdOp == 0x13) && ins.stringVal == "@") sawAt = true;
                    if (ins.stdOp == 0xB0) sawAreturn = true;
                }
                calibrated_ = sawNewSb && sawHex && sawAt && sawAreturn;
                if (!calibrated_) {
                    std::printf("[static] Calibrate Object.toString failed: newSb=%d toHex=%d at=%d areturn=%d (insns=%zu)\n",
                                sawNewSb ? 1 : 0, sawHex ? 1 : 0, sawAt ? 1 : 0, sawAreturn ? 1 : 0, insns.size());
                }
                break;
            }
        }
    }
    return calibrated_;
}

void BytecodeDecoder::SetStringDecryptor(
    std::string ownerClass,
    std::string fieldName,
    const std::vector<std::string>* table
) {
    decryptOwner_ = std::move(ownerClass);
    decryptField_ = std::move(fieldName);
    decryptTable_ = table;
}

std::vector<DecodedInsn> BytecodeDecoder::Decode(
    const JavaMethod& method,
    const ConstantPoolData* cp
) const {
    std::vector<DecodedInsn> out;
    const auto& code = method.bytecodes;
    if (!calibrated_ || code.empty()) return out;

    std::uint32_t maxTarget = 0;
    for (const auto& h : method.handlers) {
        if (h.endPc > maxTarget && h.endPc <= code.size()) maxTarget = h.endPc;
        if (h.handlerPc > maxTarget && h.handlerPc < code.size()) maxTarget = h.handlerPc;
    }

    auto resolveRef = [&](std::uint8_t stdOp, const std::uint8_t* operandPtr, std::size_t width,
                          std::uint16_t& outCpIdx, CpMemberRef& outRef, std::string& outStr,
                          std::string& outType, std::int32_t& outInt, float& outFloat,
                          std::int64_t& outLong, double& outDouble) {
        outCpIdx = 0;
        if (cp == nullptr) return;
        const std::uint16_t rawLe = (width == 1) ? operandPtr[0] : ReadLe16(operandPtr);
        const std::uint16_t rawBe = (width == 1) ? operandPtr[0] : ReadBe16(operandPtr);

        if (stdOp == 0x12 || stdOp == 0x13 || stdOp == 0x14) {
            const std::uint16_t idx = rawBe;
            outCpIdx = idx;
            if (auto sit = cp->strings.find(idx); sit != cp->strings.end()) outStr = sit->second;
            if (auto cit = cp->classes.find(idx); cit != cp->classes.end()) outType = cit->second;
            if (auto iit = cp->ints.find(idx); iit != cp->ints.end()) outInt = iit->second;
            if (auto fit = cp->floats.find(idx); fit != cp->floats.end()) outFloat = fit->second;
            if (auto lit = cp->longs.find(idx); lit != cp->longs.end()) outLong = lit->second;
            if (auto dit = cp->doubles.find(idx); dit != cp->doubles.end()) outDouble = dit->second;
            return;
        }

        if (stdOp >= 0xB2 && stdOp <= 0xB9) {
            std::uint16_t idx = rawBe;
            if (cp->hasCache) {
                if (rawLe >= cp->cache.size() || cp->cache[rawLe].cpIndex == 0) return;
                idx = cp->cache[rawLe].cpIndex;
            }
            outCpIdx = idx;
            if (auto mit = cp->memberRefs.find(idx); mit != cp->memberRefs.end()) {
                outRef = mit->second;
            }
            return;
        }

        if (stdOp == 0xBB || stdOp == 0xBD || stdOp == 0xC0 || stdOp == 0xC1 || stdOp == 0xC5) {
            outCpIdx = rawBe;
            if (auto cit = cp->classes.find(rawBe); cit != cp->classes.end()) {
                outType = cit->second;
            } else if (auto sit = cp->strings.find(rawBe); sit != cp->strings.end()) {
                outType = sit->second;
            }
        }
    };

    std::size_t cursor = 0;
    std::uint8_t lastStdOp = 0;
    while (cursor < code.size()) {
        if (IsTerminalStdOp(lastStdOp) && cursor > maxTarget) {
            bool allZero = true;
            for (std::size_t k = cursor; k < code.size(); ++k) {
                if (code[k] != 0) { allZero = false; break; }
            }
            if (allZero) break;
        }

        const std::uint8_t op = code[cursor];
        const std::uint32_t pc = static_cast<std::uint32_t>(cursor);

        // 1. fast_aldc / fast_aldc_w (0xE6=2, 0xE7=3) and fused xload pair (0xEF=4)
        if (op == 0xE6 || op == 0xE7) {
            const std::size_t w = (op == 0xE6) ? 2 : 3;
            if (cursor + w > code.size()) break;
            DecodedInsn d{};
            d.pc = pc;
            d.rawOp = op;
            d.stdOp = 0x13;
            d.length = static_cast<std::uint8_t>(w);
            if (cp != nullptr && cp->hasCache) {
                const std::uint16_t ridx = (w == 2) ? code[cursor + 1] : ReadLe16(&code[cursor + 1]);
                if (ridx < cp->referenceMap.size()) {
                    d.cpIdx = cp->referenceMap[ridx];
                    if (auto sit = cp->strings.find(d.cpIdx); sit != cp->strings.end()) d.stringVal = sit->second;
                    if (auto cit = cp->classes.find(d.cpIdx); cit != cp->classes.end()) d.typeName = cit->second;
                    if (auto iit = cp->ints.find(d.cpIdx); iit != cp->ints.end()) {
                        d.intVal = iit->second;
                        d.isNumericConst = d.stringVal.empty() && d.typeName.empty();
                    }
                    if (auto fit = cp->floats.find(d.cpIdx); fit != cp->floats.end()) {
                        d.floatVal = fit->second;
                        d.isNumericConst = d.stringVal.empty() && d.typeName.empty();
                    }
                }
            }
            out.push_back(std::move(d));
            lastStdOp = 0x13;
            cursor += w;
            continue;
        }
        if (op == 0xEF) {
            if (cursor + 4 > code.size()) break;
            DecodedInsn d1{}; d1.pc = pc; d1.rawOp = op; d1.stdOp = 0x15; d1.length = 2; d1.intVal = code[cursor + 1]; d1.isLocalLoad = true;
            DecodedInsn d2{}; d2.pc = pc + 2; d2.rawOp = op; d2.stdOp = 0x15; d2.length = 2; d2.intVal = code[cursor + 3]; d2.isLocalLoad = true;
            out.push_back(d1);
            out.push_back(d2);
            lastStdOp = 0x15;
            cursor += 4;
            continue;
        }

        // 2. Fused aload_0 + getfield (0xE0, 0xE4, 0xF9) -> length 4
        if (op == 0xE0 || op == 0xE4 || op == 0xF9) {
            if (cursor + 4 > code.size()) break;
            DecodedInsn a0{};
            a0.pc = pc;
            a0.rawOp = op;
            a0.stdOp = 0x2A; // aload_0
            a0.length = 1;
            a0.intVal = 0;
            a0.isLocalLoad = true;
            a0.isFusedAload0Getfield = true;

            DecodedInsn gf{};
            gf.pc = pc + 1;
            gf.rawOp = op;
            gf.stdOp = 0xB4; // getfield
            gf.length = 3;
            gf.isFusedAload0Getfield = true;
            resolveRef(0xB4, &code[cursor + 2], 2, gf.cpIdx, gf.memberRef,
                       gf.stringVal, gf.typeName, gf.intVal, gf.floatVal, gf.longVal, gf.doubleVal);
            out.push_back(std::move(a0));
            out.push_back(std::move(gf));
            lastStdOp = 0xB4;
            cursor += 4;
            continue;
        }

        // 3. Inline obfuscated constant transforms (0x36, 0x4F, 0x51, 0x7D, 0x94, 0xD0)
        // Verified directly against live C2 Parse::do_one_bytecode switch table in jvm.dll.
        if (op == 0x36 || op == 0x4F || op == 0x51 || op == 0x7D || op == 0x94 || op == 0xD0) {
            if (cursor + 2 > code.size()) break;
            const std::uint8_t sel = code[cursor + 1];
            auto emitLong = [&](std::uint8_t aluStdOp, std::uint64_t val) {
                PushAluConstOrBin(out, pc, op, 0x14, static_cast<std::int64_t>(val), true);
                PushAluConstOrBin(out, pc, op, aluStdOp, 0, false);
            };
            auto emitInt = [&](std::uint8_t aluStdOp, std::uint32_t val) {
                PushAluConstOrBin(out, pc, op, 0x12, static_cast<std::int32_t>(val), true);
                PushAluConstOrBin(out, pc, op, aluStdOp, 0, false);
            };
            if (op == 0x36) {
                switch (sel) {
                case 0x3A: emitInt(0x82, 0x5CU); emitInt(0x60, 0x6FU); emitInt(0x78, 0x18U); emitInt(0x7C, 0x18U); break;
                case 0x45: emitInt(0x64, 0x6FU); emitInt(0x82, 0x5CU); emitInt(0x78, 0x18U); emitInt(0x7C, 0x18U); break;
                case 0x57: emitInt(0x60, 0xFFFFFFC2U); emitInt(0x64, 0xFFFFFFA5U); emitInt(0x60, 0xFFFFFFD5U); emitInt(0x60, 0xFFFFFF8CU); emitInt(0x82, 0xFFFFFFC3U); emitInt(0x64, 0xFFFFFFC8U); emitInt(0x78, 0x18U); emitInt(0x7C, 0x18U); break;
                case 0xC8: emitInt(0x60, 0xFFFFFFC8U); emitInt(0x82, 0xFFFFFFC3U); emitInt(0x64, 0xFFFFFF8CU); emitInt(0x64, 0xFFFFFFD5U); emitInt(0x60, 0xFFFFFFA5U); emitInt(0x64, 0xFFFFFFC2U); emitInt(0x78, 0x18U); emitInt(0x7C, 0x18U); break;
                default: break;
                }
            } else if (op == 0x4F) {
                switch (sel) {
                case 0x3A: emitInt(0x82, 0xC58U); emitInt(0x64, 0x551EU); emitInt(0x78, 0x10U); emitInt(0x7C, 0x10U); break;
                case 0xAF: emitInt(0x64, 0xFFFFC339U); emitInt(0x64, 0xFFFFD6AEU); emitInt(0x82, 0xFFFFBA92U); emitInt(0x60, 0x23E0U); emitInt(0x78, 0x10U); emitInt(0x7C, 0x10U); break;
                case 0xBB: emitInt(0x64, 0x23E0U); emitInt(0x82, 0xFFFFBA92U); emitInt(0x60, 0xFFFFD6AEU); emitInt(0x60, 0xFFFFC339U); emitInt(0x78, 0x10U); emitInt(0x7C, 0x10U); break;
                case 0xC3: emitInt(0x60, 0x551EU); emitInt(0x82, 0xC58U); emitInt(0x78, 0x10U); emitInt(0x7C, 0x10U); break;
                default: break;
                }
            } else if (op == 0x7D) {
                switch (sel) {
                case 0x12: emitInt(0x60, 0x4953912FU); emitInt(0x82, 0x197F81A4U); emitInt(0x82, 0x70BBAA87U); break;
                case 0x5A: emitInt(0x82, 0x5044DC48U); emitInt(0x64, 0xFC65F159U); emitInt(0x60, 0x480592A7U); break;
                case 0x63: emitInt(0x64, 0xBEA815BDU); emitInt(0x64, 0xACAB7A6CU); emitInt(0x60, 0x19074485U); emitInt(0x64, 0xC1402AD8U); emitInt(0x64, 0x82525C35U); emitInt(0x64, 0x2C8F159BU); break;
                case 0x98: emitInt(0x64, 0x609D1E22U); emitInt(0x64, 0xB3E6ED04U); emitInt(0x60, 0x352BF6AAU); emitInt(0x60, 0x99118FEDU); emitInt(0x60, 0x567C7AE4U); emitInt(0x64, 0x7CF74750U); break;
                case 0xC0: emitInt(0x60, 0x2C8F159BU); emitInt(0x60, 0x82525C35U); emitInt(0x60, 0xC1402AD8U); emitInt(0x64, 0x19074485U); emitInt(0x60, 0xACAB7A6CU); emitInt(0x60, 0xBEA815BDU); break;
                case 0xD6: emitInt(0x60, 0x7CF74750U); emitInt(0x64, 0x567C7AE4U); emitInt(0x64, 0x99118FEDU); emitInt(0x64, 0x352BF6AAU); emitInt(0x60, 0xB3E6ED04U); emitInt(0x60, 0x609D1E22U); break;
                case 0xF0: emitInt(0x64, 0x480592A7U); emitInt(0x60, 0xFC65F159U); emitInt(0x82, 0x5044DC48U); break;
                case 0xF4: emitInt(0x82, 0x70BBAA87U); emitInt(0x82, 0x197F81A4U); emitInt(0x64, 0x4953912FU); break;
                default: break;
                }
            } else if (op == 0x51) {
                switch (sel) {
                case 0x16: emitLong(0x61, 0xC487E9870BC4D360ULL); emitLong(0x65, 0xBE8E057C311BA002ULL); emitLong(0x61, 0x3D00006923D7AFCFULL); break;
                case 0x44: emitLong(0x65, 0xA7ABC1F01D1CCC6FULL); emitLong(0x65, 0xF32A7EE0AFC1C911ULL); emitLong(0x65, 0xB74EE7F8BBBEBC85ULL); emitLong(0x65, 0x6A420B6DD5BBABADULL); break;
                case 0x64: emitLong(0x61, 0x01A88254E22F4869ULL); emitLong(0x83, 0x6C7D43767227DC66ULL); emitLong(0x65, 0xFEF04C6D09D1F475ULL); emitLong(0x65, 0xD058ED2A87058DFEULL); emitLong(0x65, 0x054FB5A14E624DF2ULL); break;
                case 0x8E: emitLong(0x83, 0x8D84B54C63AD7AE7ULL); emitLong(0x65, 0xF5EE9D6266B31C2EULL); emitLong(0x83, 0x7E056772C11CB837ULL); break;
                case 0x97: emitLong(0x65, 0x4BEE273224037054ULL); emitLong(0x65, 0x550A8ECCE3646921ULL); emitLong(0x61, 0x2D4A20E585F0BF96ULL); emitLong(0x83, 0x5B870E300C4E662FULL); emitLong(0x65, 0x9D1C5C1982F88129ULL); break;
                case 0xB4: emitLong(0x65, 0x0A7E7078CF2F197AULL); emitLong(0x65, 0x5E1F89103C7F3489ULL); emitLong(0x65, 0x368B36BC0E42A447ULL); break;
                case 0xBD: emitLong(0x83, 0x5E3CFC7CD3E72EAAULL); emitLong(0x83, 0x7B8116D2F09787F8ULL); emitLong(0x83, 0xC01B7EA78E9F7F64ULL); emitLong(0x83, 0xEA8E68A41A4A2B83ULL); emitLong(0x61, 0xCAFBC5CB08193240ULL); emitLong(0x61, 0xACC852F1818AE8A9ULL); break;
                default: break;
                }
            } else if (op == 0x94) {
                switch (sel) {
                case 0x03: emitLong(0x61, 0x054FB5A14E624DF2ULL); emitLong(0x61, 0xD058ED2A87058DFEULL); emitLong(0x61, 0xFEF04C6D09D1F475ULL); emitLong(0x83, 0x6C7D43767227DC66ULL); emitLong(0x65, 0x01A88254E22F4869ULL); break;
                case 0x1A: emitLong(0x65, 0x3D00006923D7AFCFULL); emitLong(0x61, 0xBE8E057C311BA002ULL); emitLong(0x65, 0xC487E9870BC4D360ULL); break;
                case 0x4F: emitLong(0x65, 0xB0EC91963B97F6CBULL); emitLong(0x65, 0xE50247B30AF724FAULL); emitLong(0x83, 0x64B4A7DB85EC11CCULL); emitLong(0x65, 0x8A38316720F21F44ULL); break;
                case 0xA3: emitLong(0x65, 0xC47984BB63EBC2CEULL); emitLong(0x61, 0x05573E42B1A031B6ULL); emitLong(0x83, 0xE8AA71B51687FF67ULL); emitLong(0x83, 0x0FBF933B2CCB9EC4ULL); break;
                case 0xD0: emitLong(0x61, 0x6A420B6DD5BBABADULL); emitLong(0x61, 0xB74EE7F8BBBEBC85ULL); emitLong(0x61, 0xF32A7EE0AFC1C911ULL); emitLong(0x61, 0xA7ABC1F01D1CCC6FULL); break;
                case 0xEF: emitLong(0x61, 0x9D1C5C1982F88129ULL); emitLong(0x83, 0x5B870E300C4E662FULL); emitLong(0x65, 0x2D4A20E585F0BF96ULL); emitLong(0x61, 0x550A8ECCE3646921ULL); emitLong(0x61, 0x4BEE273224037054ULL); break;
                case 0xF4: emitLong(0x83, 0x7E056772C11CB837ULL); emitLong(0x61, 0xF5EE9D6266B31C2EULL); emitLong(0x83, 0x8D84B54C63AD7AE7ULL); break;
                default: break;
                }
            } else { // op == 0xD0
                switch (sel) {
                case 0x16: emitLong(0x65, 0xACC852F1818AE8A9ULL); emitLong(0x65, 0xCAFBC5CB08193240ULL); emitLong(0x83, 0xEA8E68A41A4A2B83ULL); emitLong(0x83, 0xC01B7EA78E9F7F64ULL); emitLong(0x83, 0x7B8116D2F09787F8ULL); emitLong(0x83, 0x5E3CFC7CD3E72EAAULL); break;
                case 0x1C: emitLong(0x61, 0x8A38316720F21F44ULL); emitLong(0x83, 0x64B4A7DB85EC11CCULL); emitLong(0x61, 0xE50247B30AF724FAULL); emitLong(0x61, 0xB0EC91963B97F6CBULL); break;
                case 0x37: emitLong(0x61, 0x105C435985315E57ULL); emitLong(0x61, 0xCDAEB191F00A39FDULL); emitLong(0x83, 0xCE9C1ED891FCFE9DULL); break;
                case 0x41: emitLong(0x83, 0x0FBF933B2CCB9EC4ULL); emitLong(0x83, 0xE8AA71B51687FF67ULL); emitLong(0x65, 0x05573E42B1A031B6ULL); emitLong(0x61, 0xC47984BB63EBC2CEULL); break;
                case 0x67: emitLong(0x61, 0x368B36BC0E42A447ULL); emitLong(0x61, 0x5E1F89103C7F3489ULL); emitLong(0x61, 0x0A7E7078CF2F197AULL); break;
                case 0xE3: emitLong(0x83, 0xCE9C1ED891FCFE9DULL); emitLong(0x65, 0xCDAEB191F00A39FDULL); emitLong(0x65, 0x105C435985315E57ULL); break;
                default: break;
                }
            }
            lastStdOp = 0x00;
            cursor += 2;
            continue;
        }

        // 4. Wide prefix (0x23)
        if (op == 0x23) {
            if (cursor + 2 > code.size()) break;
            const std::uint8_t sub = code[cursor + 1];
            const std::size_t w = (sub == 0x8A) ? 6 : 4;
            if (!wideAllowed_[sub] || cursor + w > code.size()) break;
            DecodedInsn d{};
            d.pc = pc;
            d.rawOp = sub;
            d.stdOp = table_[sub].known ? table_[sub].stdOp : 0x00;
            d.length = static_cast<std::uint8_t>(w);
            d.intVal = ReadBe16(&code[cursor + 2]);
            out.push_back(std::move(d));
            lastStdOp = d.stdOp;
            cursor += w;
            continue;
        }

        // 5. Switches (tableswitch / lookupswitch)
        if (switchMap_[op] != 0) {
            const std::uint8_t sOp = switchMap_[op];
            const std::size_t pad = (4 - ((cursor + 1) & 3)) & 3;
            std::size_t p = cursor + 1 + pad;
            if (p + 8 > code.size()) break;
            const std::int32_t def = ReadBeS32(&code[p]);
            if (def > 0 && cursor + def < code.size()) {
                maxTarget = (std::max)(maxTarget, static_cast<std::uint32_t>(cursor + def));
            }
            std::int32_t defPc = static_cast<std::int32_t>(pc) + def;
            std::vector<std::pair<std::int32_t, std::int32_t>> cases;
            if (sOp == 0xAA) {
                if (p + 12 > code.size()) break;
                const std::int32_t lo = ReadBeS32(&code[p + 4]);
                const std::int32_t hi = ReadBeS32(&code[p + 8]);
                p += 12;
                if (hi < lo || static_cast<std::int64_t>(hi) - lo > 100000) break;
                const std::size_t cnt = static_cast<std::size_t>(hi - lo) + 1;
                if (p + cnt * 4 > code.size()) break;
                cases.reserve(cnt);
                for (std::size_t k = 0; k < cnt; ++k) {
                    const std::int32_t off = ReadBeS32(&code[p + k * 4]);
                    if (off > 0 && cursor + off < code.size()) {
                        maxTarget = (std::max)(maxTarget, static_cast<std::uint32_t>(cursor + off));
                    }
                    cases.emplace_back(lo + static_cast<std::int32_t>(k), static_cast<std::int32_t>(pc) + off);
                }
                p += cnt * 4;
            } else {
                const std::int32_t nPairs = ReadBeS32(&code[p + 4]);
                p += 8;
                if (nPairs < 0 || nPairs > 100000 || p + static_cast<std::size_t>(nPairs) * 8 > code.size()) break;
                cases.reserve(static_cast<std::size_t>(nPairs));
                for (std::int32_t k = 0; k < nPairs; ++k) {
                    const std::int32_t key = ReadBeS32(&code[p + k * 8]);
                    const std::int32_t off = ReadBeS32(&code[p + k * 8 + 4]);
                    if (off > 0 && cursor + off < code.size()) {
                        maxTarget = (std::max)(maxTarget, static_cast<std::uint32_t>(cursor + off));
                    }
                    cases.emplace_back(key, static_cast<std::int32_t>(pc) + off);
                }
                p += static_cast<std::size_t>(nPairs) * 8;
            }
            DecodedInsn d{};
            d.pc = pc;
            d.rawOp = op;
            d.stdOp = sOp;
            d.length = static_cast<std::uint8_t>((std::min<std::size_t>)(255, p - cursor));
            d.switchDefaultPc = defPc;
            d.switchCases = std::move(cases);
            out.push_back(std::move(d));
            lastStdOp = sOp;
            cursor = p;
            continue;
        }

        // 6. Branches
        if (branchMap_[op] != 0) {
            const std::uint8_t bOp = branchMap_[op];
            const std::size_t dispW = (bOp == 0xC8 || bOp == 0xC9) ? 4 : 2;
            const std::size_t w = 1 + dispW;
            if (cursor + w > code.size()) break;
            const std::int32_t disp = (dispW == 4) ? ReadBeS32(&code[cursor + 1]) : ReadBeS16(&code[cursor + 1]);
            if (disp > 0 && cursor + disp < code.size()) {
                maxTarget = (std::max)(maxTarget, static_cast<std::uint32_t>(cursor + disp));
            }
            DecodedInsn d{};
            d.pc = pc;
            d.rawOp = op;
            d.stdOp = bOp;
            d.length = static_cast<std::uint8_t>(w);
            d.intVal = disp;
            out.push_back(std::move(d));
            lastStdOp = bOp;
            cursor += w;
            continue;
        }

        // 7. Fixed-width table instructions
        const OpEntry ent = table_[op];
        if (!ent.known || cursor + ent.width > code.size()) {
            break;
        }
        DecodedInsn d{};
        d.pc = pc;
        d.rawOp = op;
        d.stdOp = ent.stdOp;
        d.length = ent.width;

        if (ent.stdOp >= 0x02 && ent.stdOp <= 0x08) {
            d.isNumericConst = true;
            d.intVal = static_cast<std::int32_t>(ent.stdOp) - 3;
        } else if (ent.stdOp == 0x09 || ent.stdOp == 0x0A) {
            d.isNumericConst = true;
            d.longVal = static_cast<std::int64_t>(ent.stdOp - 0x09);
        } else if (ent.stdOp >= 0x0B && ent.stdOp <= 0x0D) {
            d.isNumericConst = true;
            d.floatVal = static_cast<float>(ent.stdOp - 0x0B);
        } else if (ent.stdOp == 0x0E || ent.stdOp == 0x0F) {
            d.isNumericConst = true;
            d.doubleVal = static_cast<double>(ent.stdOp - 0x0E);
        } else if (ent.stdOp == 0x10) {
            d.isNumericConst = true;
            d.intVal = static_cast<std::int8_t>(code[cursor + 1]);
        } else if (ent.stdOp == 0x11) {
            d.isNumericConst = true;
            d.intVal = ReadBeS16(&code[cursor + 1]);
        } else if (ent.stdOp == 0x12 || ent.stdOp == 0x13 || ent.stdOp == 0x14 || IsRefStdOp(ent.stdOp) || ent.stdOp == 0xC5) {
            resolveRef(ent.stdOp, &code[cursor + 1], (ent.stdOp == 0x12) ? 1 : 2,
                       d.cpIdx, d.memberRef, d.stringVal, d.typeName, d.intVal, d.floatVal, d.longVal, d.doubleVal);
            if (ent.stdOp == 0x12 || ent.stdOp == 0x13 || ent.stdOp == 0x14) {
                d.isNumericConst = (cp != nullptr) &&
                    (cp->ints.count(d.cpIdx) || cp->floats.count(d.cpIdx) ||
                     cp->longs.count(d.cpIdx) || cp->doubles.count(d.cpIdx));
            }
        } else if (ent.stdOp >= 0x15 && ent.stdOp <= 0x19) {
            d.isLocalLoad = true;
            d.intVal = code[cursor + 1];
        } else if (ent.stdOp >= 0x1A && ent.stdOp <= 0x2D) {
            d.isLocalLoad = true;
            d.intVal = (ent.stdOp - 0x1A) & 3;
        } else if (ent.stdOp >= 0x36 && ent.stdOp <= 0x3A) {
            d.isLocalStore = true;
            d.intVal = code[cursor + 1];
        } else if (ent.stdOp >= 0x3B && ent.stdOp <= 0x4E) {
            d.isLocalStore = true;
            d.intVal = (ent.stdOp - 0x3B) & 3;
        } else if (ent.stdOp == 0x84) {
            d.intVal = code[cursor + 1];
        }

        out.push_back(std::move(d));
        lastStdOp = ent.stdOp;
        cursor += ent.width;
    }

    // Filter out NOP instructions? Wait: remove stdOp == 0x00 (padding/junk NOP) so consecutive pattern matching is clean
    std::erase_if(out, [](const DecodedInsn& d) { return d.stdOp == 0x00; });

    // Fold encrypted string table loads [getstatic decryptor.field; intConst N; aaload] -> ldc stringVal
    if (decryptTable_ != nullptr && !decryptOwner_.empty() && out.size() >= 3) {
        std::vector<DecodedInsn> folded;
        folded.reserve(out.size());
        for (std::size_t i = 0; i < out.size(); ++i) {
            if (i + 2 < out.size() &&
                out[i].stdOp == 0xB2 &&
                out[i].memberRef.owner == decryptOwner_ &&
                out[i].memberRef.name == decryptField_ &&
                out[i + 1].isNumericConst &&
                out[i + 2].stdOp == 0x32) {
                const std::int32_t sidx = out[i + 1].intVal;
                if (sidx >= 0 && static_cast<std::size_t>(sidx) < decryptTable_->size()) {
                    DecodedInsn ldc{};
                    ldc.pc = out[i].pc;
                    ldc.rawOp = out[i + 2].rawOp;
                    ldc.stdOp = 0x13;
                    ldc.length = 3;
                    ldc.stringVal = (*decryptTable_)[static_cast<std::size_t>(sidx)];
                    folded.push_back(std::move(ldc));
                    i += 2;
                    continue;
                }
            }
            folded.push_back(std::move(out[i]));
        }
        out = std::move(folded);
    }
    return out;
}

void BytecodeDecoder::ExtractDecryptorStrings(
    const std::vector<std::uint8_t>& rawBytecodes,
    const ConstantPoolData* cp,
    std::vector<std::string>& outStrings
) const {
    if (!calibrated_ || rawBytecodes.empty() || decryptTable_ == nullptr || decryptOwner_.empty()) return;
    JavaMethod dummy{};
    dummy.bytecodes = rawBytecodes;
    const auto insns = Decode(dummy, cp);
    for (const auto& ins : insns) {
        if (ins.stdOp == 0x13 && !ins.stringVal.empty()) {
            outStrings.push_back(ins.stringVal);
        }
    }
}

bool BytecodeDecoder::ExtractCoordCodecSteps(
    const std::vector<DecodedInsn>& insns,
    std::size_t startIdx,
    std::size_t endIdx,
    std::vector<CodecAluStep>& outSteps
) {
    outSteps.clear();
    if (startIdx >= endIdx || endIdx >= insns.size()) return false;

    enum class ExprKind { Val, Const, Add, Sub, Xor, Shl, LShr, Ror, Rol };
    struct Expr {
        ExprKind kind = ExprKind::Val;
        std::uint64_t imm = 0;
        int lhs = -1;
        int rhs = -1;
    };
    std::vector<Expr> arena;
    auto mkVal = [&]() { arena.push_back(Expr{ ExprKind::Val, 0, -1, -1 }); return static_cast<int>(arena.size() - 1); };
    auto mkConst = [&](std::uint64_t v) { arena.push_back(Expr{ ExprKind::Const, v, -1, -1 }); return static_cast<int>(arena.size() - 1); };
    auto mkBin = [&](ExprKind k, int a, int b) { arena.push_back(Expr{ k, 0, a, b }); return static_cast<int>(arena.size() - 1); };

    std::vector<int> stack{ mkVal() };
    std::unordered_map<std::int32_t, int> locals;

    for (std::size_t i = startIdx + 1; i < endIdx; ++i) {
        const auto& ins = insns[i];
        const std::uint8_t op = ins.stdOp;
        if (op == 0x09 || op == 0x0A || (op == 0x14 && ins.isNumericConst)) {
            stack.push_back(mkConst(static_cast<std::uint64_t>(ins.longVal)));
        } else if (op == 0x10 || op == 0x11 || (op >= 0x02 && op <= 0x08)) {
            stack.push_back(mkConst(static_cast<std::uint64_t>(ins.intVal)));
        } else if (op == 0x12 || op == 0x13) {
            stack.push_back(mkConst(static_cast<std::uint64_t>(ins.intVal)));
        } else if (ins.isLocalLoad) {
            const auto lit = locals.find(ins.intVal);
            if (lit == locals.end()) return false;
            stack.push_back(lit->second);
        } else if (ins.isLocalStore) {
            if (stack.empty()) return false;
            locals[ins.intVal] = stack.back();
            stack.pop_back();
        } else if (op == 0x5C) { // dup2 (long takes 1 slot in our value stack)
            if (stack.empty()) return false;
            stack.push_back(stack.back());
        } else if (op == 0x59) { // dup
            if (stack.empty()) return false;
            stack.push_back(stack.back());
        } else if (op == 0x57 || op == 0x58) { // pop/pop2
            if (stack.empty()) return false;
            stack.pop_back();
        } else if (op == 0x61 || op == 0x65 || op == 0x83 || op == 0x79 || op == 0x7D || op == 0x81) {
            if (stack.size() < 2) return false;
            const int b = stack.back(); stack.pop_back();
            const int a = stack.back(); stack.pop_back();
            // Constant fold if both const
            if (arena[a].kind == ExprKind::Const && arena[b].kind == ExprKind::Const) {
                std::uint64_t r = 0;
                if (op == 0x61) r = arena[a].imm + arena[b].imm;
                else if (op == 0x65) r = arena[a].imm - arena[b].imm;
                else if (op == 0x83) r = arena[a].imm ^ arena[b].imm;
                else if (op == 0x79) r = arena[a].imm << (arena[b].imm & 63U);
                else if (op == 0x7D) r = arena[a].imm >> (arena[b].imm & 63U);
                else r = arena[a].imm | arena[b].imm;
                stack.push_back(mkConst(r));
            } else if (op == 0x81 &&
                       ((arena[a].kind == ExprKind::Shl && arena[b].kind == ExprKind::LShr) ||
                        (arena[a].kind == ExprKind::LShr && arena[b].kind == ExprKind::Shl))) {
                const auto& shl = (arena[a].kind == ExprKind::Shl) ? arena[a] : arena[b];
                const auto& shr = (arena[a].kind == ExprKind::LShr) ? arena[a] : arena[b];
                if (arena[shl.rhs].kind != ExprKind::Const || arena[shr.rhs].kind != ExprKind::Const) return false;
                const std::uint32_t lAmt = static_cast<std::uint32_t>(arena[shl.rhs].imm & 63U);
                const std::uint32_t rAmt = static_cast<std::uint32_t>(arena[shr.rhs].imm & 63U);
                if (lAmt + rAmt != 64U) return false;
                arena.push_back(Expr{ ExprKind::Rol, lAmt, shl.lhs, -1 });
                stack.push_back(static_cast<int>(arena.size() - 1));
            } else {
                const ExprKind ek = (op == 0x61) ? ExprKind::Add :
                                    (op == 0x65) ? ExprKind::Sub :
                                    (op == 0x83) ? ExprKind::Xor :
                                    (op == 0x79) ? ExprKind::Shl : ExprKind::LShr;
                stack.push_back(mkBin(ek, a, b));
            }
        } else {
            return false;
        }
    }

    if (stack.size() != 1) return false;
    std::function<bool(int)> flatten = [&](int idx) -> bool {
        const Expr e = arena[idx];
        if (e.kind == ExprKind::Val) return true;
        if (e.kind == ExprKind::Rol) {
            if (!flatten(e.lhs)) return false;
            outSteps.push_back(CodecAluStep{ CodecAluStep::Kind::Rol, 0, static_cast<std::uint32_t>(e.imm) });
            return true;
        }
        if (e.kind == ExprKind::Xor || e.kind == ExprKind::Add || e.kind == ExprKind::Sub) {
            if (arena[e.rhs].kind == ExprKind::Const) {
                if (!flatten(e.lhs)) return false;
                const auto k = (e.kind == ExprKind::Add) ? CodecAluStep::Kind::Add :
                               (e.kind == ExprKind::Sub) ? CodecAluStep::Kind::Sub : CodecAluStep::Kind::Xor;
                outSteps.push_back(CodecAluStep{ k, arena[e.rhs].imm, 0 });
                return true;
            }
            if ((e.kind == ExprKind::Xor || e.kind == ExprKind::Add) && arena[e.lhs].kind == ExprKind::Const) {
                if (!flatten(e.rhs)) return false;
                const auto k = (e.kind == ExprKind::Add) ? CodecAluStep::Kind::Add : CodecAluStep::Kind::Xor;
                outSteps.push_back(CodecAluStep{ k, arena[e.lhs].imm, 0 });
                return true;
            }
        }
        return false;
    };
    return flatten(stack.front());
}

bool BytecodeDecoder::ExtractFloatCipherSteps(
    const std::vector<DecodedInsn>& insns,
    std::int32_t keyArg2,
    std::vector<CodecAluStep>& outSteps
) {
    outSteps.clear();
    std::size_t startIdx = insns.size();
    std::size_t endIdx = insns.size();
    for (std::size_t i = 0; i < insns.size(); ++i) {
        if (insns[i].stdOp == 0xB8 && insns[i].memberRef.owner == "java/lang/Float" &&
            insns[i].memberRef.name == "floatToRawIntBits" && startIdx == insns.size()) {
            startIdx = i;
        } else if (insns[i].stdOp == 0xB8 && insns[i].memberRef.owner == "java/lang/Float" &&
                   insns[i].memberRef.name == "intBitsToFloat" && startIdx < insns.size()) {
            endIdx = i;
            break;
        }
    }
    if (startIdx >= endIdx || endIdx >= insns.size()) return false;

    enum class ExprKind { Val, Const, Add, Sub, Xor, Shl, LShr, Neg, Ror };
    struct Expr {
        ExprKind kind = ExprKind::Val;
        std::uint32_t imm = 0;
        int lhs = -1;
        int rhs = -1;
    };
    std::vector<Expr> arena;
    auto mkVal = [&]() { arena.push_back(Expr{ ExprKind::Val, 0, -1, -1 }); return static_cast<int>(arena.size() - 1); };
    auto mkConst = [&](std::uint32_t v) { arena.push_back(Expr{ ExprKind::Const, v, -1, -1 }); return static_cast<int>(arena.size() - 1); };
    auto mkBin = [&](ExprKind k, int a, int b) { arena.push_back(Expr{ k, 0, a, b }); return static_cast<int>(arena.size() - 1); };

    std::vector<int> stack{ mkVal() };
    std::unordered_map<std::int32_t, int> locals;
    locals[2] = mkConst(static_cast<std::uint32_t>(keyArg2));

    for (std::size_t i = startIdx + 1; i < endIdx; ++i) {
        const auto& ins = insns[i];
        const std::uint8_t op = ins.stdOp;
        if (op == 0x10 || op == 0x11 || (op >= 0x02 && op <= 0x08) ||
            ((op == 0x12 || op == 0x13) && ins.stringVal.empty() && ins.typeName.empty())) {
            stack.push_back(mkConst(static_cast<std::uint32_t>(ins.intVal)));
        } else if (ins.isLocalLoad) {
            const auto lit = locals.find(ins.intVal);
            if (lit == locals.end()) return false;
            stack.push_back(lit->second);
        } else if (ins.isLocalStore) {
            if (stack.empty()) return false;
            locals[ins.intVal] = stack.back();
            stack.pop_back();
        } else if (op == 0x59) {
            if (stack.empty()) return false;
            stack.push_back(stack.back());
        } else if (op == 0x57) {
            if (stack.empty()) return false;
            stack.pop_back();
        } else if (op == 0x74) { // ineg
            if (stack.empty()) return false;
            const int a = stack.back();
            stack.pop_back();
            if (arena[a].kind == ExprKind::Const) {
                stack.push_back(mkConst(0U - arena[a].imm));
            } else {
                stack.push_back(mkBin(ExprKind::Neg, a, -1));
            }
        } else if (op == 0x60 || op == 0x64 || op == 0x82 || op == 0x78 || op == 0x7C || op == 0x80 || op == 0x7E) {
            if (stack.size() < 2) return false;
            const int b = stack.back(); stack.pop_back();
            const int a = stack.back(); stack.pop_back();
            if (arena[a].kind == ExprKind::Const && arena[b].kind == ExprKind::Const) {
                std::uint32_t r = 0;
                if (op == 0x60) r = arena[a].imm + arena[b].imm;
                else if (op == 0x64) r = arena[a].imm - arena[b].imm;
                else if (op == 0x82) r = arena[a].imm ^ arena[b].imm;
                else if (op == 0x78) r = arena[a].imm << (arena[b].imm & 31U);
                else if (op == 0x7C) r = arena[a].imm >> (arena[b].imm & 31U);
                else if (op == 0x80) r = arena[a].imm | arena[b].imm;
                else r = arena[a].imm & arena[b].imm;
                stack.push_back(mkConst(r));
            } else if (op == 0x80 &&
                       ((arena[a].kind == ExprKind::Shl && arena[b].kind == ExprKind::LShr) ||
                        (arena[a].kind == ExprKind::LShr && arena[b].kind == ExprKind::Shl))) {
                const auto& shl = (arena[a].kind == ExprKind::Shl) ? arena[a] : arena[b];
                const auto& shr = (arena[a].kind == ExprKind::LShr) ? arena[a] : arena[b];
                if (arena[shl.rhs].kind != ExprKind::Const || arena[shr.rhs].kind != ExprKind::Const) return false;
                if (shl.lhs != shr.lhs) return false;
                const std::uint32_t lAmt = arena[shl.rhs].imm & 31U;
                const std::uint32_t rAmt = arena[shr.rhs].imm & 31U;
                if (((lAmt + rAmt) & 31U) != 0U) return false;
                arena.push_back(Expr{ ExprKind::Ror, rAmt, shr.lhs, -1 });
                stack.push_back(static_cast<int>(arena.size() - 1));
            } else {
                const ExprKind ek = (op == 0x60) ? ExprKind::Add :
                                    (op == 0x64) ? ExprKind::Sub :
                                    (op == 0x82) ? ExprKind::Xor :
                                    (op == 0x78) ? ExprKind::Shl : ExprKind::LShr;
                stack.push_back(mkBin(ek, a, b));
            }
        } else {
            return false;
        }
    }

    if (stack.size() != 1) return false;
    std::vector<CodecAluStep> flat;
    std::function<bool(int)> flatten = [&](int idx) -> bool {
        const Expr e = arena[idx];
        if (e.kind == ExprKind::Val) return true;
        if (e.kind == ExprKind::Ror) {
            if (!flatten(e.lhs)) return false;
            if ((e.imm & 31U) != 0U) flat.push_back(CodecAluStep{ CodecAluStep::Kind::Ror, 0, e.imm & 31U });
            return true;
        }
        if (e.kind == ExprKind::Xor || e.kind == ExprKind::Add) {
            int varChild = -1;
            std::uint32_t c = 0;
            if (arena[e.rhs].kind == ExprKind::Const) { varChild = e.lhs; c = arena[e.rhs].imm; }
            else if (arena[e.lhs].kind == ExprKind::Const) { varChild = e.rhs; c = arena[e.lhs].imm; }
            else return false;
            if (!flatten(varChild)) return false;
            flat.push_back(CodecAluStep{ e.kind == ExprKind::Add ? CodecAluStep::Kind::Add : CodecAluStep::Kind::Xor, c, 0 });
            return true;
        }
        if (e.kind == ExprKind::Sub) {
            if (arena[e.rhs].kind != ExprKind::Const) return false;
            if (!flatten(e.lhs)) return false;
            flat.push_back(CodecAluStep{ CodecAluStep::Kind::Sub, arena[e.rhs].imm, 0 });
            return true;
        }
        return false;
    };
    if (!flatten(stack[0])) return false;
    outSteps = std::move(flat);
    return !outSteps.empty();
}

bool EvalCodecProgram(
    const CodecProgram& prog,
    std::uint64_t rawBits,
    std::int32_t keyVal,
    std::uint64_t& outBits
) noexcept {
    if (!prog.valid || prog.insns.empty()) return false;
    const bool narrow = (prog.type == 'I' || prog.type == 'F');
    auto widen = [](std::uint32_t u) noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(u)));
    };
    auto low32 = [](std::uint64_t s) noexcept -> std::uint32_t {
        return static_cast<std::uint32_t>(s);
    };
    std::array<std::uint64_t, 64> st{};
    int sp = 0;
    for (const auto& ins : prog.insns) {
        if (sp >= 64 && (ins.op == CodecOp::Value || ins.op == CodecOp::Key ||
                         ins.op == CodecOp::IConst || ins.op == CodecOp::LConst)) {
            return false;
        }
        switch (ins.op) {
        case CodecOp::Value:  st[sp++] = narrow ? widen(low32(rawBits)) : rawBits; break;
        case CodecOp::Key:    st[sp++] = widen(static_cast<std::uint32_t>(keyVal)); break;
        case CodecOp::IConst:
        case CodecOp::LConst: st[sp++] = static_cast<std::uint64_t>(ins.operand); break;
        case CodecOp::INeg:   if (sp < 1) return false; st[sp - 1] = widen(0U - low32(st[sp - 1])); break;
        case CodecOp::LNeg:   if (sp < 1) return false; st[sp - 1] = 0ULL - st[sp - 1]; break;
        case CodecOp::I2L:    if (sp < 1) return false; break;
        case CodecOp::L2I:    if (sp < 1) return false; st[sp - 1] = widen(low32(st[sp - 1])); break;
        case CodecOp::I2B:    if (sp < 1) return false; st[sp - 1] = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int8_t>(st[sp - 1] & 0xFFU))); break;
        case CodecOp::I2C:    if (sp < 1) return false; st[sp - 1] = st[sp - 1] & 0xFFFFULL; break;
        case CodecOp::I2S:    if (sp < 1) return false; st[sp - 1] = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int16_t>(st[sp - 1] & 0xFFFFU))); break;
        default: {
            if (sp < 2) return false;
            const std::uint64_t b = st[--sp];
            const std::uint64_t a = st[sp - 1];
            const std::uint32_t ia = low32(a);
            const std::uint32_t ib = low32(b);
            switch (ins.op) {
            case CodecOp::IAdd:  st[sp - 1] = widen(ia + ib); break;
            case CodecOp::ISub:  st[sp - 1] = widen(ia - ib); break;
            case CodecOp::IMul:  st[sp - 1] = widen(ia * ib); break;
            case CodecOp::IAnd:  st[sp - 1] = widen(ia & ib); break;
            case CodecOp::IOr:   st[sp - 1] = widen(ia | ib); break;
            case CodecOp::IXor:  st[sp - 1] = widen(ia ^ ib); break;
            case CodecOp::IShl:  st[sp - 1] = widen(ia << (ib & 31U)); break;
            case CodecOp::IShr:  st[sp - 1] = widen(static_cast<std::uint32_t>(static_cast<std::int32_t>(ia) >> (ib & 31U))); break;
            case CodecOp::IUShr: st[sp - 1] = widen(ia >> (ib & 31U)); break;
            case CodecOp::LAdd:  st[sp - 1] = a + b; break;
            case CodecOp::LSub:  st[sp - 1] = a - b; break;
            case CodecOp::LMul:  st[sp - 1] = a * b; break;
            case CodecOp::LAnd:  st[sp - 1] = a & b; break;
            case CodecOp::LOr:   st[sp - 1] = a | b; break;
            case CodecOp::LXor:  st[sp - 1] = a ^ b; break;
            case CodecOp::LShl:  st[sp - 1] = a << (ib & 63U); break;
            case CodecOp::LShr:  st[sp - 1] = static_cast<std::uint64_t>(static_cast<std::int64_t>(a) >> (ib & 63U)); break;
            case CodecOp::LUShr: st[sp - 1] = a >> (ib & 63U); break;
            default: return false;
            }
            break;
        }
        }
    }
    if (sp != 1) return false;
    outBits = narrow ? static_cast<std::uint64_t>(low32(st[0])) : st[0];
    return true;
}

bool BytecodeDecoder::CompileCodecProgram(
    const std::vector<DecodedInsn>& insns,
    char valueType,
    std::int32_t keyArg,
    bool isStaticMethod,
    CodecProgram& outProg,
    std::size_t startIdx,
    std::size_t endIdx
) {
    outProg = CodecProgram{};
    if (insns.empty() || startIdx >= insns.size()) return false;
    const std::size_t limit = (std::min)(endIdx, insns.size());
    const bool wide = (valueType == 'J' || valueType == 'D');

    using Frag = std::vector<CodecInsn>;
    constexpr std::size_t kMaxProg = 4096;
    auto isWideFrag = [&](const Frag& f) -> bool {
        if (f.empty()) return false;
        switch (f.back().op) {
        case CodecOp::Value: return wide;
        case CodecOp::LConst:
        case CodecOp::LAdd:
        case CodecOp::LSub:
        case CodecOp::LMul:
        case CodecOp::LAnd:
        case CodecOp::LOr:
        case CodecOp::LXor:
        case CodecOp::LShl:
        case CodecOp::LShr:
        case CodecOp::LUShr:
        case CodecOp::LNeg:
        case CodecOp::I2L:
            return true;
        default:
            return false;
        }
    };

    std::unordered_map<std::int32_t, Frag> locals;
    const std::int32_t valSlot = isStaticMethod ? 0 : 1;
    const std::int32_t keySlot = valSlot + (wide ? 2 : 1);
    locals[valSlot] = Frag{ CodecInsn{ CodecOp::Value, 0 } };
    locals[keySlot] = Frag{ CodecInsn{ CodecOp::Key, 0 } };

    std::vector<Frag> stack;
    if (startIdx > 0) {
        stack.push_back(Frag{ CodecInsn{ CodecOp::Value, 0 } });
    }

    auto binOp = [&](CodecOp op) -> bool {
        if (stack.size() < 2) return false;
        Frag b = std::move(stack.back()); stack.pop_back();
        Frag a = std::move(stack.back()); stack.pop_back();
        if (a.size() + b.size() + 1 > kMaxProg) return false;
        a.insert(a.end(), b.begin(), b.end());
        a.push_back(CodecInsn{ op, 0 });
        stack.push_back(std::move(a));
        return true;
    };
    auto unOp = [&](CodecOp op) -> bool {
        if (stack.empty()) return false;
        if (stack.back().size() + 1 > kMaxProg) return false;
        stack.back().push_back(CodecInsn{ op, 0 });
        return true;
    };

    for (std::size_t i = startIdx; i < limit; ++i) {
        const auto& ins = insns[i];
        const std::uint8_t op = ins.stdOp;
        if (op == 0x00) continue;

        if ((op >= 0x02 && op <= 0x08) || op == 0x10 || op == 0x11 ||
            ((op == 0x12 || op == 0x13) && ins.stringVal.empty() && ins.typeName.empty() && ins.isNumericConst) ||
            ((op == 0x12 || op == 0x13) && ins.stringVal.empty() && ins.typeName.empty() && !ins.isNumericConst && ins.intVal != 0)) {
            stack.push_back(Frag{ CodecInsn{ CodecOp::IConst, static_cast<std::int64_t>(ins.intVal) } });
            continue;
        }
        if (op == 0x09 || op == 0x0A || (op == 0x14 && ins.isNumericConst && (ins.longVal != 0 || ins.doubleVal == 0.0))) {
            stack.push_back(Frag{ CodecInsn{ CodecOp::LConst, ins.longVal } });
            continue;
        }
        if (ins.isLocalLoad) {
            const auto it = locals.find(ins.intVal);
            if (it == locals.end()) return false;
            stack.push_back(it->second);
            continue;
        }
        if (ins.isLocalStore) {
            if (stack.empty()) return false;
            locals[ins.intVal] = std::move(stack.back());
            stack.pop_back();
            continue;
        }
        if (op == 0x57) { // pop
            if (stack.empty()) return false;
            stack.pop_back();
            continue;
        }
        if (op == 0x58) { // pop2
            if (stack.empty()) return false;
            const bool w = isWideFrag(stack.back());
            stack.pop_back();
            if (!w) {
                if (stack.empty()) return false;
                stack.pop_back();
            }
            continue;
        }
        if (op == 0x59) { // dup
            if (stack.empty()) return false;
            stack.push_back(stack.back());
            continue;
        }
        if (op == 0x5C) { // dup2
            if (stack.empty()) return false;
            if (isWideFrag(stack.back())) {
                stack.push_back(stack.back());
            } else {
                if (stack.size() < 2) return false;
                Frag a = stack[stack.size() - 2];
                Frag b = stack[stack.size() - 1];
                stack.push_back(std::move(a));
                stack.push_back(std::move(b));
            }
            continue;
        }
        if (op == 0x5F) { // swap
            if (stack.size() < 2) return false;
            std::swap(stack[stack.size() - 1], stack[stack.size() - 2]);
            continue;
        }
        if (op == 0xB8 && ins.memberRef.valid &&
            ((ins.memberRef.owner == "java/lang/Double" &&
              (ins.memberRef.name == "doubleToRawLongBits" || ins.memberRef.name == "longBitsToDouble")) ||
             (ins.memberRef.owner == "java/lang/Float" &&
              (ins.memberRef.name == "floatToRawIntBits" || ins.memberRef.name == "intBitsToFloat")))) {
            continue;
        }
        if (op >= 0xAC && op <= 0xAF && endIdx == SIZE_MAX) {
            if (stack.size() != 1) return false;
            outProg.valid = true;
            outProg.type = valueType;
            outProg.keyArg = keyArg;
            outProg.insns = std::move(stack[0]);
            return true;
        }
        bool ok = false;
        switch (op) {
        case 0x60: ok = binOp(CodecOp::IAdd); break;
        case 0x64: ok = binOp(CodecOp::ISub); break;
        case 0x68: ok = binOp(CodecOp::IMul); break;
        case 0x7E: ok = binOp(CodecOp::IAnd); break;
        case 0x80: ok = binOp(CodecOp::IOr); break;
        case 0x82: ok = binOp(CodecOp::IXor); break;
        case 0x78: ok = binOp(CodecOp::IShl); break;
        case 0x7A: ok = binOp(CodecOp::IShr); break;
        case 0x7C: ok = binOp(CodecOp::IUShr); break;
        case 0x74: ok = unOp(CodecOp::INeg); break;
        case 0x61: ok = binOp(CodecOp::LAdd); break;
        case 0x65: ok = binOp(CodecOp::LSub); break;
        case 0x69: ok = binOp(CodecOp::LMul); break;
        case 0x7F: ok = binOp(CodecOp::LAnd); break;
        case 0x81: ok = binOp(CodecOp::LOr); break;
        case 0x83: ok = binOp(CodecOp::LXor); break;
        case 0x79: ok = binOp(CodecOp::LShl); break;
        case 0x7B: ok = binOp(CodecOp::LShr); break;
        case 0x7D: ok = binOp(CodecOp::LUShr); break;
        case 0x75: ok = unOp(CodecOp::LNeg); break;
        case 0x85: ok = unOp(CodecOp::I2L); break;
        case 0x88: ok = unOp(CodecOp::L2I); break;
        case 0x91: ok = unOp(CodecOp::I2B); break;
        case 0x92: ok = unOp(CodecOp::I2C); break;
        case 0x93: ok = unOp(CodecOp::I2S); break;
        default: return false;
        }
        if (!ok) return false;
    }

    if (stack.size() != 1) return false;
    outProg.valid = true;
    outProg.type = valueType;
    outProg.keyArg = keyArg;
    outProg.insns = std::move(stack[0]);
    return true;
}

StaticIndex::StaticIndex(JvmRuntime& jvm, BytecodeDecoder& decoder) noexcept
    : jvm_(jvm), decoder_(decoder) {}

void StaticIndex::SetStringDecryptorInfo(
    std::string owner,
    std::string field,
    const std::vector<std::string>* table
) {
    decryptOwner_ = std::move(owner);
    decryptField_ = std::move(field);
    decryptTable_ = table;
    decoder_.SetStringDecryptor(decryptOwner_, decryptField_, decryptTable_);
}

void StaticIndex::BuildMetadataIndex(bool includeBootstrap) {
    indexedKlasses_.clear();
    strExactToKlasses_.clear();
    refClassToKlasses_.clear();
    refMemberToKlasses_.clear();
    subclassesMap_.clear();
    implementersMap_.clear();
    superNamesCache_.clear();

    const auto& allClasses = jvm_.Classes();
    indexedKlasses_.reserve(allClasses.size());

    for (const auto& cls : allClasses) {
        if (cls.isArray) continue;
        if (!includeBootstrap && cls.isBootstrap) continue;
        indexedKlasses_.push_back(cls.klassVa);

        // Superclass chain
        const std::uintptr_t superVa = jvm_.ReadSuperKlass(cls.klassVa);
        if (superVa != 0) {
            const std::string superName = jvm_.ReadKlassName(superVa);
            if (!superName.empty()) {
                subclassesMap_[superName].push_back(cls.klassVa);
            }
        }

        // Constant pool strings + member refs
        const auto* cp = jvm_.ReadConstantPoolData(cls.klassVa);
        if (cp != nullptr) {
            std::unordered_set<std::string> seenStrs;
            auto addStr = [&](const std::string& s) {
                if (s.empty() || s.size() > 200) return;
                if (seenStrs.insert(s).second) {
                    strExactToKlasses_[s].push_back(cls.klassVa);
                }
            };
            for (const auto& [_, s] : cp->strings) addStr(s);
            for (const auto& [_, s] : cp->utf8) addStr(s);

            std::unordered_set<std::string> seenCls;
            for (const auto& [_, cn] : cp->classes) {
                if (!cn.empty() && cn != cls.internalName && seenCls.insert(cn).second) {
                    refClassToKlasses_[cn].push_back(cls.klassVa);
                }
            }
            std::unordered_set<std::string> seenRefs;
            for (const auto& [_, mr] : cp->memberRefs) {
                if (!mr.valid) continue;
                if (mr.owner != cls.internalName && seenCls.insert(mr.owner).second) {
                    refClassToKlasses_[mr.owner].push_back(cls.klassVa);
                }
                const std::string key = mr.owner + "." + mr.name + mr.descriptor;
                if (seenRefs.insert(key).second) {
                    refMemberToKlasses_[key].push_back(cls.klassVa);
                }
            }
        }
    }

    // Populate decrypted string table references across all callers of the string decryptor
    if (decryptTable_ != nullptr && !decryptOwner_.empty() && decoder_.IsCalibrated()) {
        const std::string decKey = decryptOwner_ + "." + decryptField_ + "[Ljava/lang/String;";
        const auto callerIt = refMemberToKlasses_.find(decKey);
        if (callerIt != refMemberToKlasses_.end()) {
            for (std::uintptr_t kva : callerIt->second) {
                const auto* cp = jvm_.ReadConstantPoolData(kva);
                if (cp == nullptr) continue;
                const auto rawMethods = jvm_.ReadClassMethodBytecodes(kva);
                if (rawMethods.empty()) continue;
                std::unordered_set<std::string> seenDec;
                std::vector<std::string> decStrs;
                for (const auto& rm : rawMethods) {
                    decStrs.clear();
                    decoder_.ExtractDecryptorStrings(rm, cp, decStrs);
                    for (const auto& s : decStrs) {
                        if (!s.empty() && s.size() <= 200 && seenDec.insert(s).second) {
                            strExactToKlasses_[s].push_back(kva);
                        }
                    }
                }
            }
        }
    }
}

void StaticIndex::EnsureClassDecoded(std::uintptr_t klassVa) {
    if (klassVa == 0 || decodedClasses_.count(klassVa)) return;
    decodedClasses_.insert(klassVa);
    (void)jvm_.ReadDeclaredFields(klassVa);
    const auto* cp = jvm_.ReadConstantPoolData(klassVa);
    const auto methods = jvm_.ReadDeclaredMethods(klassVa, true);
    auto& vec = decodedMethods_[klassVa];
    vec.reserve(methods.size());
    for (const auto& m : methods) {
        DecodedMethodBody body{};
        body.insns = decoder_.Decode(m, cp);
        body.method = m;
        vec.push_back(std::move(body));
    }
}

void StaticIndex::EnsureClassDecodedByName(std::string_view internalName) {
    for (const auto* lc : jvm_.FindAllClasses(internalName)) {
        if (lc != nullptr) EnsureClassDecoded(lc->klassVa);
    }
}

const LoadedClass* StaticIndex::PrimaryClass(std::string_view internalName) const {
    return jvm_.FindClass(internalName);
}

std::vector<const LoadedClass*> StaticIndex::AllClasses(std::string_view internalName) const {
    return jvm_.FindAllClasses(internalName);
}

std::vector<std::uintptr_t> StaticIndex::ClassesWithString(std::string_view exact) const {
    const auto it = strExactToKlasses_.find(std::string(exact));
    return (it != strExactToKlasses_.end()) ? it->second : std::vector<std::uintptr_t>{};
}

std::vector<std::uintptr_t> StaticIndex::ClassesWithStringContaining(std::string_view substr) const {
    std::vector<std::uintptr_t> out;
    if (substr.empty()) return out;
    std::unordered_set<std::uintptr_t> seen;
    for (const auto& [s, list] : strExactToKlasses_) {
        if (s.find(substr) != std::string::npos) {
            for (std::uintptr_t kva : list) {
                if (seen.insert(kva).second) out.push_back(kva);
            }
        }
    }
    return out;
}

std::vector<std::uintptr_t> StaticIndex::ClassesReferencingClass(std::string_view internalName) const {
    const auto it = refClassToKlasses_.find(std::string(internalName));
    return (it != refClassToKlasses_.end()) ? it->second : std::vector<std::uintptr_t>{};
}

std::vector<std::uintptr_t> StaticIndex::ClassesReferencingMember(
    std::string_view owner,
    std::string_view name,
    std::string_view descriptor
) const {
    const std::string key = std::string(owner) + "." + std::string(name) + std::string(descriptor);
    const auto it = refMemberToKlasses_.find(key);
    return (it != refMemberToKlasses_.end()) ? it->second : std::vector<std::uintptr_t>{};
}

std::vector<std::uintptr_t> StaticIndex::SubclassesOf(std::string_view baseInternalName) const {
    const auto it = subclassesMap_.find(std::string(baseInternalName));
    return (it != subclassesMap_.end()) ? it->second : std::vector<std::uintptr_t>{};
}

std::vector<std::uintptr_t> StaticIndex::SubclassesRecursive(std::string_view baseInternalName) const {
    std::vector<std::uintptr_t> out;
    std::unordered_set<std::uintptr_t> visited;
    std::vector<std::string> queue{ std::string(baseInternalName) };
    std::unordered_set<std::string> queued{ std::string(baseInternalName) };
    for (std::size_t qi = 0; qi < queue.size(); ++qi) {
        const auto it = subclassesMap_.find(queue[qi]);
        if (it == subclassesMap_.end()) continue;
        for (std::uintptr_t sub : it->second) {
            if (!visited.insert(sub).second) continue;
            out.push_back(sub);
            const std::string subName = jvm_.ReadKlassName(sub);
            if (!subName.empty() && queued.insert(subName).second) {
                queue.push_back(subName);
            }
        }
    }
    return out;
}

std::vector<std::uintptr_t> StaticIndex::ImplementersOf(std::string_view ifaceInternalName) const {
    const auto it = implementersMap_.find(std::string(ifaceInternalName));
    return (it != implementersMap_.end()) ? it->second : std::vector<std::uintptr_t>{};
}

std::vector<std::string> StaticIndex::SuperChainNames(std::uintptr_t klassVa) const {
    if (const auto it = superNamesCache_.find(klassVa); it != superNamesCache_.end()) {
        return it->second;
    }
    std::vector<std::string> out;
    for (std::uintptr_t k : jvm_.SuperChain(klassVa)) {
        const std::string nm = jvm_.ReadKlassName(k);
        if (!nm.empty()) out.push_back(nm);
    }
    return out;
}

bool StaticIndex::InheritsFrom(std::uintptr_t subKlassVa, std::string_view baseInternalName) const {
    for (std::uintptr_t k : jvm_.SuperChain(subKlassVa)) {
        if (jvm_.ReadKlassName(k) == baseInternalName) return true;
    }
    return false;
}

const std::vector<JavaField>& StaticIndex::FieldsOf(std::uintptr_t klassVa) {
    if (const auto it = decodedFields_.find(klassVa); it != decodedFields_.end()) {
        return it->second;
    }
    auto [insIt, _] = decodedFields_.emplace(klassVa, jvm_.ReadDeclaredFields(klassVa));
    return insIt->second;
}

const std::vector<StaticIndex::DecodedMethodBody>& StaticIndex::MethodsOf(std::uintptr_t klassVa) {
    EnsureClassDecoded(klassVa);
    return decodedMethods_[klassVa];
}

const StaticIndex::DecodedMethodBody* StaticIndex::FindMethod(
    std::uintptr_t klassVa,
    std::string_view name,
    std::string_view desc
) {
    const auto& ms = MethodsOf(klassVa);
    for (const auto& m : ms) {
        if (m.method.name == name && m.method.descriptor == desc) {
            return &m;
        }
    }
    return nullptr;
}

StaticIndex::HolderDispatchHit StaticIndex::TraceHolderDispatchField(
    std::uintptr_t implKlassVa,
    std::string_view methodName,
    std::string_view methodDesc,
    std::int32_t c0,
    std::int32_t c1
) {
    HolderDispatchHit hit{};
    const DecodedMethodBody* mb = FindMethod(implKlassVa, methodName, methodDesc);
    if (mb == nullptr || mb->insns.empty()) return hit;

    const auto& insns = mb->insns;
    std::map<std::uint32_t, std::size_t> pcToIdx;
    for (std::size_t i = 0; i < insns.size(); ++i) {
        pcToIdx.try_emplace(insns[i].pc, i);
    }
    auto resolveTargetIdx = [&](std::uint32_t targetPc, std::size_t& outIdx) -> bool {
        // Obfuscator NOP instructions are stripped from decoded insns; fall forward via lower_bound.
        const auto it = pcToIdx.lower_bound(targetPc);
        if (it == pcToIdx.end()) return false;
        outIdx = it->second;
        return true;
    };

    struct SimVal {
        enum class Kind { Unknown, This, Int, Field } kind = Kind::Unknown;
        std::int32_t iv = 0;
        CpMemberRef fieldRef;
        CpMemberRef cipherRef;
        bool hasCipher = false;
        CpMemberRef cipherHolderFieldRef;
        bool hasCipherHolderField = false;
        std::int32_t cipherCallKey = 0;
        bool hasCipherCallKey = false;
    };

    std::array<SimVal, 64> locals{};
    locals[0].kind = SimVal::Kind::This;
    locals[1].kind = SimVal::Kind::Int;
    locals[1].iv = c0;
    locals[2].kind = SimVal::Kind::Int;
    locals[2].iv = c1;

    std::vector<SimVal> stack;
    stack.reserve(32);

    auto pop = [&]() -> SimVal {
        if (stack.empty()) return SimVal{};
        SimVal v = std::move(stack.back());
        stack.pop_back();
        return v;
    };

    auto countArgs = [](std::string_view desc, bool& outVoidRet) -> int {
        outVoidRet = false;
        const auto open = desc.find('(');
        const auto close = desc.find(')');
        if (open == std::string_view::npos || close == std::string_view::npos || close < open) return -1;
        outVoidRet = (close + 1 < desc.size() && desc[close + 1] == 'V');
        int argc = 0;
        for (std::size_t k = open + 1; k < close; ++k) {
            while (k < close && desc[k] == '[') ++k;
            if (k >= close) break;
            if (desc[k] == 'L') {
                const auto semi = desc.find(';', k);
                if (semi == std::string_view::npos || semi >= close) return -1;
                k = semi;
            }
            ++argc;
        }
        return argc;
    };

    std::size_t ip = 0;
    std::int32_t takenSwitchKey = 0;
    bool hasTakenSwitch = false;
    for (int step = 0; step < 2048 && ip < insns.size(); ++step) {
        const DecodedInsn& ins = insns[ip];
        const std::uint8_t op = ins.stdOp;

        if (ins.isNumericConst) {
            SimVal v{};
            v.kind = (op == 0x09 || op == 0x0A || (op >= 0x0B && op <= 0x0F)) ? SimVal::Kind::Unknown : SimVal::Kind::Int;
            if (op == 0x12 || op == 0x13) {
                // Only mark Int if intVal was from cp->ints (float literals leave iv=0 and are treated Unknown for int branches)
                if (ins.intVal != 0 || ins.floatVal == 0.0f) v.kind = SimVal::Kind::Int;
            }
            v.iv = ins.intVal;
            stack.push_back(v);
            ++ip;
            continue;
        }
        if (op == 0x12 || op == 0x13 || op == 0x14 || op == 0x01) {
            stack.push_back(SimVal{});
            ++ip;
            continue;
        }
        if (ins.isLocalLoad) {
            const std::size_t slot = static_cast<std::size_t>(ins.intVal);
            stack.push_back(slot < locals.size() ? locals[slot] : SimVal{});
            ++ip;
            continue;
        }
        if (ins.isLocalStore) {
            const std::size_t slot = static_cast<std::size_t>(ins.intVal);
            SimVal v = pop();
            if (slot < locals.size()) locals[slot] = std::move(v);
            ++ip;
            continue;
        }
        if (op == 0x57 || op == 0x58) { // pop / pop2
            (void)pop();
            ++ip;
            continue;
        }
        if (op == 0x59) { // dup
            if (!stack.empty()) stack.push_back(stack.back());
            ++ip;
            continue;
        }
        if (op == 0x5F) { // swap
            if (stack.size() >= 2) std::swap(stack[stack.size() - 1], stack[stack.size() - 2]);
            ++ip;
            continue;
        }
        if (op == 0x84) { // iinc slot
            const std::size_t slot = static_cast<std::size_t>(ins.intVal);
            if (slot < locals.size()) locals[slot].kind = SimVal::Kind::Unknown;
            ++ip;
            continue;
        }
        if (op == 0x60 || op == 0x64 || op == 0x68 || op == 0x6C || op == 0x70 ||
            op == 0x78 || op == 0x7A || op == 0x7C || op == 0x7E || op == 0x80 || op == 0x82) {
            // 32-bit int binary ops
            const SimVal rhs = pop();
            const SimVal lhs = pop();
            SimVal out{};
            if (lhs.kind == SimVal::Kind::Int && rhs.kind == SimVal::Kind::Int) {
                const std::uint32_t ul = static_cast<std::uint32_t>(lhs.iv);
                const std::uint32_t ur = static_cast<std::uint32_t>(rhs.iv);
                out.kind = SimVal::Kind::Int;
                switch (op) {
                case 0x60: out.iv = static_cast<std::int32_t>(ul + ur); break;
                case 0x64: out.iv = static_cast<std::int32_t>(ul - ur); break;
                case 0x68: out.iv = static_cast<std::int32_t>(ul * ur); break;
                case 0x6C: out.iv = (rhs.iv != 0) ? (lhs.iv / rhs.iv) : 0; if (rhs.iv == 0) out.kind = SimVal::Kind::Unknown; break;
                case 0x70: out.iv = (rhs.iv != 0) ? (lhs.iv % rhs.iv) : 0; if (rhs.iv == 0) out.kind = SimVal::Kind::Unknown; break;
                case 0x78: out.iv = static_cast<std::int32_t>(ul << (ur & 31U)); break;
                case 0x7A: out.iv = lhs.iv >> (ur & 31U); break;
                case 0x7C: out.iv = static_cast<std::int32_t>(ul >> (ur & 31U)); break;
                case 0x7E: out.iv = lhs.iv & rhs.iv; break;
                case 0x80: out.iv = lhs.iv | rhs.iv; break;
                case 0x82: out.iv = lhs.iv ^ rhs.iv; break;
                default: out.kind = SimVal::Kind::Unknown; break;
                }
            } else if (lhs.kind == SimVal::Kind::Field) {
                out = lhs;
            } else if (rhs.kind == SimVal::Kind::Field) {
                out = rhs;
            }
            stack.push_back(std::move(out));
            ++ip;
            continue;
        }
        if (op == 0x74) { // ineg
            SimVal v = pop();
            if (v.kind == SimVal::Kind::Int) v.iv = static_cast<std::int32_t>(0U - static_cast<std::uint32_t>(v.iv));
            stack.push_back(std::move(v));
            ++ip;
            continue;
        }
        if ((op >= 0x61 && op <= 0x73) || (op >= 0x75 && op <= 0x83)) {
            if (op == 0x75 || op == 0x76 || op == 0x77) {
                SimVal v = pop();
                stack.push_back(v.kind == SimVal::Kind::Field ? v : SimVal{});
            } else {
                const SimVal rhs = pop();
                const SimVal lhs = pop();
                stack.push_back(lhs.kind == SimVal::Kind::Field ? lhs : (rhs.kind == SimVal::Kind::Field ? rhs : SimVal{}));
            }
            ++ip;
            continue;
        }
        if (op >= 0x85 && op <= 0x93) { // numeric conversions: preserve field tag
            SimVal v = pop();
            stack.push_back(v.kind == SimVal::Kind::Field ? v : SimVal{});
            ++ip;
            continue;
        }
        if (op == 0xB2) { // getstatic
            SimVal fv{};
            if (ins.memberRef.valid) {
                fv.kind = SimVal::Kind::Field;
                fv.fieldRef = ins.memberRef;
            }
            stack.push_back(std::move(fv));
            ++ip;
            continue;
        }
        if (op == 0xB4) { // getfield
            const SimVal obj = pop();
            SimVal fv{};
            if (obj.kind == SimVal::Kind::This && ins.memberRef.valid) {
                fv.kind = SimVal::Kind::Field;
                fv.fieldRef = ins.memberRef;
            }
            stack.push_back(std::move(fv));
            ++ip;
            continue;
        }
        if (op >= 0xB6 && op <= 0xB9) { // invokevirtual / invokespecial / invokestatic / invokeinterface
            bool isVoid = false;
            const int nArgs = countArgs(ins.memberRef.descriptor, isVoid);
            if (nArgs < 0) return hit;
            std::vector<SimVal> args;
            args.reserve(static_cast<std::size_t>(nArgs));
            for (int a = 0; a < nArgs; ++a) args.push_back(pop());
            SimVal recv{};
            if (op != 0xB8) recv = pop(); // receiver
            if (!isVoid) {
                SimVal ret{};
                const bool isBitCast = ins.memberRef.valid &&
                    ((ins.memberRef.owner == "java/lang/Float" &&
                      (ins.memberRef.name == "floatToRawIntBits" || ins.memberRef.name == "intBitsToFloat")) ||
                     (ins.memberRef.owner == "java/lang/Double" &&
                      (ins.memberRef.name == "doubleToRawLongBits" || ins.memberRef.name == "longBitsToDouble")));
                for (const auto& av : args) {
                    if (av.kind == SimVal::Kind::Field) {
                        ret = av;
                        if (ins.memberRef.valid && !isBitCast && !ret.hasCipher) {
                            ret.cipherRef = ins.memberRef;
                            ret.hasCipher = true;
                            if (recv.kind == SimVal::Kind::Field && recv.fieldRef.valid) {
                                ret.cipherHolderFieldRef = recv.fieldRef;
                                ret.hasCipherHolderField = true;
                            }
                            if (!args.empty() && args.front().kind == SimVal::Kind::Int) {
                                ret.cipherCallKey = args.front().iv;
                                ret.hasCipherCallKey = true;
                            }
                        }
                        break;
                    }
                }
                stack.push_back(std::move(ret));
            }
            ++ip;
            continue;
        }
        if (op == 0xA7 || op == 0xC8) { // goto / goto_w
            const std::uint32_t targetPc = static_cast<std::uint32_t>(static_cast<std::int32_t>(ins.pc) + ins.intVal);
            if (!resolveTargetIdx(targetPc, ip)) return hit;
            continue;
        }
        if (op >= 0x99 && op <= 0x9E) { // unary int branches
            const SimVal v = pop();
            if (v.kind != SimVal::Kind::Int) return hit;
            bool take = false;
            switch (op) {
            case 0x99: take = (v.iv == 0); break;
            case 0x9A: take = (v.iv != 0); break;
            case 0x9B: take = (v.iv < 0); break;
            case 0x9C: take = (v.iv >= 0); break;
            case 0x9D: take = (v.iv > 0); break;
            case 0x9E: take = (v.iv <= 0); break;
            default: break;
            }
            if (take) {
                const std::uint32_t targetPc = static_cast<std::uint32_t>(static_cast<std::int32_t>(ins.pc) + ins.intVal);
                if (!resolveTargetIdx(targetPc, ip)) return hit;
            } else {
                ++ip;
            }
            continue;
        }
        if (op >= 0x9F && op <= 0xA4) { // binary int branches
            const SimVal rhs = pop();
            const SimVal lhs = pop();
            if (lhs.kind != SimVal::Kind::Int || rhs.kind != SimVal::Kind::Int) return hit;
            bool take = false;
            switch (op) {
            case 0x9F: take = (lhs.iv == rhs.iv); break;
            case 0xA0: take = (lhs.iv != rhs.iv); break;
            case 0xA1: take = (lhs.iv < rhs.iv); break;
            case 0xA2: take = (lhs.iv >= rhs.iv); break;
            case 0xA3: take = (lhs.iv > rhs.iv); break;
            case 0xA4: take = (lhs.iv <= rhs.iv); break;
            default: break;
            }
            if (take) {
                const std::uint32_t targetPc = static_cast<std::uint32_t>(static_cast<std::int32_t>(ins.pc) + ins.intVal);
                if (!resolveTargetIdx(targetPc, ip)) return hit;
            } else {
                ++ip;
            }
            continue;
        }
        if (op == 0xAA || op == 0xAB) { // tableswitch / lookupswitch
            const SimVal key = pop();
            if (key.kind != SimVal::Kind::Int) return hit;
            takenSwitchKey = key.iv;
            hasTakenSwitch = true;
            std::int32_t targetPc = ins.switchDefaultPc;
            for (const auto& [ck, cpc] : ins.switchCases) {
                if (ck == key.iv) { targetPc = cpc; break; }
            }
            if (targetPc < 0) return hit;
            if (!resolveTargetIdx(static_cast<std::uint32_t>(targetPc), ip)) return hit;
            continue;
        }
        if (op >= 0xAC && op <= 0xB0) { // *return
            const SimVal rv = pop();
            if (rv.kind == SimVal::Kind::Field && rv.fieldRef.valid) {
                hit.ok = true;
                hit.fieldRef = rv.fieldRef;
                hit.cipherRef = rv.cipherRef;
                hit.hasCipher = rv.hasCipher;
                hit.cipherHolderFieldRef = rv.cipherHolderFieldRef;
                hit.hasCipherHolderField = rv.hasCipherHolderField;
                hit.switchKey = takenSwitchKey;
                hit.hasSwitchKey = hasTakenSwitch;
                hit.cipherCallKey = rv.cipherCallKey;
                hit.hasCipherCallKey = rv.hasCipherCallKey;
            }
            return hit;
        }
        if (op == 0xB1 || op == 0xBF) { // return / athrow
            return hit;
        }
        if (op == 0xB5 || op == 0xB3) { // putfield / putstatic
            (void)pop();
            if (op == 0xB5) (void)pop();
            ++ip;
            continue;
        }
        // Unhandled opcode: bail conservatively
        return hit;
    }
    return hit;
}

} // namespace szd
