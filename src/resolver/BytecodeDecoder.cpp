#include "resolver/StaticAnalyzer.hpp"

#include <algorithm>
#include <cstdio>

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
    usingStandardOpcodes_ = false;

    auto setOp = [&](std::uint8_t raw, std::uint8_t w, std::uint8_t stdOp) {
        table_[raw] = OpEntry{ w, stdOp, true };
    };

    // Observed STALZONE HotSpot bytecode permutation (verified against live JDK methods + cpCache)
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

void BytecodeDecoder::LoadStandardJvmDefaults() noexcept {
    table_.fill(OpEntry{ 0, 0, false });
    branchMap_.fill(0);
    switchMap_.fill(0);
    wideAllowed_.fill(false);
    usingStandardOpcodes_ = true;

    auto setOp = [&](std::uint8_t op, std::uint8_t w) {
        table_[op] = OpEntry{ w, op, true };
    };
    for (std::uint16_t op = 0x00; op <= 0x0F; ++op) setOp(static_cast<std::uint8_t>(op), 1);
    setOp(0x10, 2); setOp(0x11, 3); setOp(0x12, 2); setOp(0x13, 3); setOp(0x14, 3);
    for (std::uint16_t op = 0x15; op <= 0x19; ++op) setOp(static_cast<std::uint8_t>(op), 2);
    for (std::uint16_t op = 0x1A; op <= 0x35; ++op) setOp(static_cast<std::uint8_t>(op), 1);
    for (std::uint16_t op = 0x36; op <= 0x3A; ++op) setOp(static_cast<std::uint8_t>(op), 2);
    for (std::uint16_t op = 0x3B; op <= 0x83; ++op) setOp(static_cast<std::uint8_t>(op), 1);
    setOp(0x84, 3);
    for (std::uint16_t op = 0x85; op <= 0x98; ++op) setOp(static_cast<std::uint8_t>(op), 1);
    for (std::uint16_t op = 0x99; op <= 0xA8; ++op) branchMap_[op] = static_cast<std::uint8_t>(op);
    setOp(0xA9, 2);
    switchMap_[0xAA] = 0xAA;
    switchMap_[0xAB] = 0xAB;
    for (std::uint16_t op = 0xAC; op <= 0xB1; ++op) setOp(static_cast<std::uint8_t>(op), 1);
    for (std::uint16_t op = 0xB2; op <= 0xB8; ++op) setOp(static_cast<std::uint8_t>(op), 3);
    setOp(0xB9, 5); setOp(0xBA, 5); setOp(0xBB, 3); setOp(0xBC, 2); setOp(0xBD, 3);
    setOp(0xBE, 1); setOp(0xBF, 1); setOp(0xC0, 3); setOp(0xC1, 3); setOp(0xC2, 1); setOp(0xC3, 1);
    setOp(0xC5, 4);
    branchMap_[0xC6] = 0xC6; branchMap_[0xC7] = 0xC7; branchMap_[0xC8] = 0xC8; branchMap_[0xC9] = 0xC9;

    for (std::uint8_t wop : { std::uint8_t{0x15}, std::uint8_t{0x16}, std::uint8_t{0x17}, std::uint8_t{0x18},
                              std::uint8_t{0x19}, std::uint8_t{0x36}, std::uint8_t{0x37}, std::uint8_t{0x38},
                              std::uint8_t{0x39}, std::uint8_t{0x3A}, std::uint8_t{0x84}, std::uint8_t{0xA9} }) {
        wideAllowed_[wop] = true;
    }
    calibrated_ = true;
}

bool BytecodeDecoder::Calibrate(JvmRuntime& jvm) {
    auto verifyObjectToString = [&](const JavaMethod& m, const ConstantPoolData* cp) -> bool {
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
        return sawNewSb && sawHex && sawAt && sawAreturn;
    };

    const LoadedClass* objCls = jvm.FindClass("java/lang/Object");
    if (objCls == nullptr) {
        LoadStaticDefaults();
        calibrated_ = false;
        return false;
    }
    const auto* cp = jvm.ReadConstantPoolData(objCls->klassVa);
    const auto methods = jvm.ReadDeclaredMethods(objCls->klassVa, true);
    const JavaMethod* toStringMethod = nullptr;
    for (const auto& m : methods) {
        if (m.name == "toString" && m.descriptor == "()Ljava/lang/String;" && !m.bytecodes.empty()) {
            toStringMethod = &m;
            break;
        }
    }
    if (toStringMethod == nullptr) {
        LoadStaticDefaults();
        calibrated_ = false;
        return false;
    }

    LoadStaticDefaults();
    if (verifyObjectToString(*toStringMethod, cp)) {
        calibrated_ = true;
        return true;
    }

    LoadStandardJvmDefaults();
    if (verifyObjectToString(*toStringMethod, cp)) {
        std::printf("[static] Calibrate: detected standard unpermuted JVM bytecode table.\n");
        calibrated_ = true;
        return true;
    }

    LoadStaticDefaults();
    calibrated_ = false;
    std::printf("[static] Calibrate Object.toString failed for both STALZONE and standard JVM opcodes (raw bytes=%zu):",
                toStringMethod->bytecodes.size());
    const std::size_t preview = (std::min<std::size_t>)(toStringMethod->bytecodes.size(), 24);
    for (std::size_t i = 0; i < preview; ++i) {
        std::printf(" %02X", toStringMethod->bytecodes[i]);
    }
    std::printf("\n");
    return false;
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

        if (!usingStandardOpcodes_) {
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

            if (op == 0xE0 || op == 0xE4 || op == 0xF9) {
                if (cursor + 4 > code.size()) break;
                DecodedInsn a0{};
                a0.pc = pc;
                a0.rawOp = op;
                a0.stdOp = 0x2A;
                a0.length = 1;
                a0.intVal = 0;
                a0.isLocalLoad = true;
                a0.isFusedAload0Getfield = true;

                DecodedInsn gf{};
                gf.pc = pc + 1;
                gf.rawOp = op;
                gf.stdOp = 0xB4;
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
                } else {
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
        }

        const std::uint8_t wideRaw = usingStandardOpcodes_ ? 0xC4 : 0x23;
        const std::uint8_t iincRaw = usingStandardOpcodes_ ? 0x84 : 0x8A;
        if (op == wideRaw) {
            if (cursor + 2 > code.size()) break;
            const std::uint8_t sub = code[cursor + 1];
            const std::size_t w = (sub == iincRaw) ? 6 : 4;
            if (!wideAllowed_[sub] || cursor + w > code.size()) break;
            DecodedInsn d{};
            d.pc = pc;
            d.rawOp = sub;
            d.stdOp = table_[sub].known ? table_[sub].stdOp : 0x00;
            d.length = static_cast<std::uint8_t>(w);
            d.intVal = ReadBe16(&code[cursor + 2]);
            d.isLocalLoad = (d.stdOp >= 0x15 && d.stdOp <= 0x19);
            d.isLocalStore = (d.stdOp >= 0x36 && d.stdOp <= 0x3A);
            out.push_back(std::move(d));
            lastStdOp = d.stdOp;
            cursor += w;
            continue;
        }

        if (switchMap_[op] != 0) {
            const std::uint8_t sOp = switchMap_[op];
            const std::size_t pad = (4 - ((cursor + 1) & 3)) & 3;
            std::size_t p = cursor + 1 + pad;
            if (p + 8 > code.size()) break;
            const std::int32_t def = ReadBeS32(&code[p]);
            if (def > 0 && cursor + def < code.size()) {
                maxTarget = (std::max)(maxTarget, static_cast<std::uint32_t>(cursor + def));
            }
            const std::int32_t defPc = static_cast<std::int32_t>(pc) + def;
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

    std::erase_if(out, [](const DecodedInsn& d) { return d.stdOp == 0x00; });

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

} // namespace szd
