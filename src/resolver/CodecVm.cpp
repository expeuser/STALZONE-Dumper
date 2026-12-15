#include "resolver/StaticAnalyzer.hpp"
#include "resolver/StalzoneResolver.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <unordered_map>

namespace szd {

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
        } else if (op == 0x5C || op == 0x59) {
            if (stack.empty()) return false;
            stack.push_back(stack.back());
        } else if (op == 0x57 || op == 0x58) {
            if (stack.empty()) return false;
            stack.pop_back();
        } else if (op == 0x61 || op == 0x65 || op == 0x83 || op == 0x79 || op == 0x7D || op == 0x81) {
            if (stack.size() < 2) return false;
            const int b = stack.back(); stack.pop_back();
            const int a = stack.back(); stack.pop_back();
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
                const Expr shl = (arena[a].kind == ExprKind::Shl) ? arena[a] : arena[b];
                const Expr shr = (arena[a].kind == ExprKind::LShr) ? arena[a] : arena[b];
                if (shl.lhs != shr.lhs) return false;
                if (arena[shl.rhs].kind != ExprKind::Const || arena[shr.rhs].kind != ExprKind::Const) return false;
                const std::uint32_t lAmt = static_cast<std::uint32_t>(arena[shl.rhs].imm & 63U);
                const std::uint32_t rAmt = static_cast<std::uint32_t>(arena[shr.rhs].imm & 63U);
                if (lAmt + rAmt != 64U) return false;
                arena.push_back(Expr{ ExprKind::Rol, lAmt, shl.lhs, -1 });
                stack.push_back(static_cast<int>(arena.size() - 1));
            } else if (op == 0x61 || op == 0x65 || op == 0x83 || op == 0x79 || op == 0x7D) {
                const ExprKind ek = (op == 0x61) ? ExprKind::Add :
                                    (op == 0x65) ? ExprKind::Sub :
                                    (op == 0x83) ? ExprKind::Xor :
                                    (op == 0x79) ? ExprKind::Shl : ExprKind::LShr;
                stack.push_back(mkBin(ek, a, b));
            } else {
                return false;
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
        } else if (op == 0x74) {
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
                const Expr shl = (arena[a].kind == ExprKind::Shl) ? arena[a] : arena[b];
                const Expr shr = (arena[a].kind == ExprKind::LShr) ? arena[a] : arena[b];
                if (arena[shl.rhs].kind != ExprKind::Const || arena[shr.rhs].kind != ExprKind::Const) return false;
                if (shl.lhs != shr.lhs) return false;
                const std::uint32_t lAmt = arena[shl.rhs].imm & 31U;
                const std::uint32_t rAmt = arena[shr.rhs].imm & 31U;
                if (((lAmt + rAmt) & 31U) != 0U) return false;
                arena.push_back(Expr{ ExprKind::Ror, rAmt, shr.lhs, -1 });
                stack.push_back(static_cast<int>(arena.size() - 1));
            } else if (op == 0x60 || op == 0x64 || op == 0x82 || op == 0x78 || op == 0x7C) {
                const ExprKind ek = (op == 0x60) ? ExprKind::Add :
                                    (op == 0x64) ? ExprKind::Sub :
                                    (op == 0x82) ? ExprKind::Xor :
                                    (op == 0x78) ? ExprKind::Shl : ExprKind::LShr;
                stack.push_back(mkBin(ek, a, b));
            } else {
                return false;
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
        if (op == 0x57) {
            if (stack.empty()) return false;
            stack.pop_back();
            continue;
        }
        if (op == 0x58) {
            if (stack.empty()) return false;
            const bool w = isWideFrag(stack.back());
            stack.pop_back();
            if (!w) {
                if (stack.empty()) return false;
                stack.pop_back();
            }
            continue;
        }
        if (op == 0x59) {
            if (stack.empty()) return false;
            stack.push_back(stack.back());
            continue;
        }
        if (op == 0x5C) {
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
        if (op == 0x5F) {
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

} // namespace szd
