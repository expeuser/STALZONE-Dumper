#include "resolver/StaticAnalyzer.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <unordered_set>

namespace szd {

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

        const std::uintptr_t superVa = jvm_.ReadSuperKlass(cls.klassVa);
        if (superVa != 0) {
            const std::string superName = jvm_.ReadKlassName(superVa);
            if (!superName.empty()) {
                subclassesMap_[superName].push_back(cls.klassVa);
            }
        }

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
        if (op == 0x57 || op == 0x58) {
            (void)pop();
            ++ip;
            continue;
        }
        if (op == 0x59) {
            if (!stack.empty()) stack.push_back(stack.back());
            ++ip;
            continue;
        }
        if (op == 0x5F) {
            if (stack.size() >= 2) std::swap(stack[stack.size() - 1], stack[stack.size() - 2]);
            ++ip;
            continue;
        }
        if (op == 0x84) {
            const std::size_t slot = static_cast<std::size_t>(ins.intVal);
            if (slot < locals.size()) locals[slot].kind = SimVal::Kind::Unknown;
            ++ip;
            continue;
        }
        if (op == 0x60 || op == 0x64 || op == 0x68 || op == 0x6C || op == 0x70 ||
            op == 0x78 || op == 0x7A || op == 0x7C || op == 0x7E || op == 0x80 || op == 0x82) {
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
        if (op == 0x74) {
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
        if (op >= 0x85 && op <= 0x93) {
            SimVal v = pop();
            stack.push_back(v.kind == SimVal::Kind::Field ? v : SimVal{});
            ++ip;
            continue;
        }
        if (op == 0xB2) {
            SimVal fv{};
            if (ins.memberRef.valid) {
                fv.kind = SimVal::Kind::Field;
                fv.fieldRef = ins.memberRef;
            }
            stack.push_back(std::move(fv));
            ++ip;
            continue;
        }
        if (op == 0xB4) {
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
        if (op >= 0xB6 && op <= 0xB9) {
            bool isVoid = false;
            const int nArgs = countArgs(ins.memberRef.descriptor, isVoid);
            if (nArgs < 0) return hit;
            std::vector<SimVal> args;
            args.reserve(static_cast<std::size_t>(nArgs));
            for (int a = 0; a < nArgs; ++a) args.push_back(pop());
            SimVal recv{};
            if (op != 0xB8) recv = pop();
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
        if (op == 0xA7 || op == 0xC8) {
            const std::uint32_t targetPc = static_cast<std::uint32_t>(static_cast<std::int32_t>(ins.pc) + ins.intVal);
            if (!resolveTargetIdx(targetPc, ip)) return hit;
            continue;
        }
        if (op >= 0x99 && op <= 0x9E) {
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
        if (op >= 0x9F && op <= 0xA4) {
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
        if (op == 0xAA || op == 0xAB) {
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
        if (op >= 0xAC && op <= 0xB0) {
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
        if (op == 0xB1 || op == 0xBF) {
            return hit;
        }
        if (op == 0xB5 || op == 0xB3) {
            (void)pop();
            if (op == 0xB5) (void)pop();
            ++ip;
            continue;
        }
        return hit;
    }
    return hit;
}

} // namespace szd
