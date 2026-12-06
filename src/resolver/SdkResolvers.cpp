#include "resolver/SdkResolvers.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <set>
#include <unordered_set>

namespace szd {

namespace {

using MethodBody = StaticIndex::DecodedMethodBody;

[[nodiscard]] const JavaField* LookupDeclaredField(
    StaticIndex& idx,
    std::uintptr_t klassVa,
    std::string_view name,
    std::string_view desc
) {
    if (klassVa == 0) return nullptr;
    for (const auto& f : idx.FieldsOf(klassVa)) {
        if (f.name == name && f.descriptor == desc) return &f;
    }
    return nullptr;
}

[[nodiscard]] const JavaField* LookupFieldInHierarchy(
    StaticIndex& idx,
    std::uintptr_t klassVa,
    std::string_view ownerHint,
    std::string_view name,
    std::string_view desc
) {
    for (std::uintptr_t k : idx.Jvm().SuperChain(klassVa)) {
        if (!ownerHint.empty() && idx.Jvm().ReadKlassName(k) != ownerHint) continue;
        if (const auto* f = LookupDeclaredField(idx, k, name, desc)) return f;
    }
    if (!ownerHint.empty()) {
        if (const auto* lc = idx.PrimaryClass(ownerHint)) {
            if (const auto* f = LookupDeclaredField(idx, lc->klassVa, name, desc)) return f;
        }
    }
    return nullptr;
}

struct FieldChainResult {
    bool ok = false;
    bool viaHolder = false;
    bool isStatic = false;
    std::string ownerClass;
    std::string fieldName;
    std::string fieldDesc;
    std::uint32_t offset = 0;
    std::string holderClass;
    std::string holderFieldName;
    std::uint32_t holderFieldOffset = 0;
    std::string cipherDesc;
    CpMemberRef cipherRef;
    std::uint32_t cipherFieldOffset = 0;
    bool hasSwitchKey = false;
    std::int32_t switchKey = 0;
    bool hasCipherCallKey = false;
    std::int32_t cipherCallKey = 0;
    std::vector<FieldChainResult> variants;
};

[[nodiscard]] bool IsReturnDescCompatible(
    StaticIndex& idx,
    std::string_view wantRet,
    const std::string& fieldDesc
) {
    if (wantRet.empty() || wantRet == "V") return false;
    if (fieldDesc == wantRet) return true;
    if (wantRet.size() == 1 || fieldDesc.size() == 1) return false;
    if (wantRet == "Ljava/lang/Object;") return true;
    if (wantRet.front() == '[' || fieldDesc.front() == '[') return false;
    const std::string fCls = DescriptorInternalName(fieldDesc);
    const std::string wCls = DescriptorInternalName(wantRet);
    if (fCls.empty() || wCls.empty()) return false;
    const auto* fcCls = idx.PrimaryClass(fCls);
    return fcCls != nullptr && idx.InheritsFrom(fcCls->klassVa, wCls);
}

[[nodiscard]] FieldChainResult ResolveFieldReturnedByMethod(
    StaticIndex& idx,
    std::uintptr_t klassVa,
    std::string_view methodName,
    std::string_view methodDesc,
    int depth = 0
) {
    FieldChainResult res{};
    if (klassVa == 0 || depth > 2) return res;
    const std::string wantRet = ReturnDescriptorOf(methodDesc);
    const MethodBody* mb = idx.FindMethod(klassVa, methodName, methodDesc);
    if (mb == nullptr || mb->insns.empty()) {
        // Abstract / interface delegate method: check concrete implementers only if unambiguous
        if (depth > 0) {
            const std::string ownerName = idx.Jvm().ReadKlassName(klassVa);
            if (!ownerName.empty()) {
                std::vector<FieldChainResult> found;
                for (std::uintptr_t cva : idx.ClassesReferencingClass(ownerName)) {
                    if (cva == klassVa) continue;
                    const MethodBody* subMb = idx.FindMethod(cva, methodName, methodDesc);
                    if (subMb == nullptr || subMb->insns.empty()) continue;
                    auto subRes = ResolveFieldReturnedByMethod(idx, cva, methodName, methodDesc, depth + 1);
                    if (subRes.ok && !subRes.viaHolder && IsReturnDescCompatible(idx, wantRet, subRes.fieldDesc)) {
                        found.push_back(std::move(subRes));
                        if (found.size() > 1) break;
                    }
                }
                if (found.size() == 1) return found.front();
            }
        }
        return res;
    }

    // Collect distinct field reads and calls (including invokeinterface 0xB9) with instruction indices
    std::vector<std::size_t> readIdxs;
    std::vector<std::size_t> callIdxs;
    for (std::size_t i = 0; i < mb->insns.size(); ++i) {
        const auto& ins = mb->insns[i];
        if ((ins.stdOp == 0xB2 || ins.stdOp == 0xB4) && ins.memberRef.valid) readIdxs.push_back(i);
        else if ((ins.stdOp == 0xB6 || ins.stdOp == 0xB8 || ins.stdOp == 0xB7 || ins.stdOp == 0xB9) && ins.memberRef.valid) callIdxs.push_back(i);
    }

    const std::string selfName = idx.Jvm().ReadKlassName(klassVa);

    if (readIdxs.size() == 1 && callIdxs.empty()) {
        const auto& ins = mb->insns[readIdxs[0]];
        const auto& r = ins.memberRef;
        if (const auto* f = LookupFieldInHierarchy(idx, klassVa, r.owner, r.name, r.descriptor)) {
            if (!IsReturnDescCompatible(idx, wantRet, f->descriptor)) return res;
            res.ok = true;
            res.isStatic = (ins.stdOp == 0xB2) || f->IsStatic();
            res.ownerClass = f->ownerName.empty() ? r.owner : f->ownerName;
            res.fieldName = f->name;
            res.fieldDesc = f->descriptor;
            res.offset = f->offset;
            return res;
        }
    }

    // Direct field read transformed by self scalar cipher helper (e.g. aload_0; getfield rawD; invokevirtual self.xor(D)D)
    if (readIdxs.size() == 1 && callIdxs.size() == 1) {
        const auto& r = mb->insns[readIdxs[0]].memberRef;
        const auto& c = mb->insns[callIdxs[0]].memberRef;
        if (c.owner == selfName && c.descriptor == "(" + wantRet + ")" + wantRet) {
            if (const auto* f = LookupFieldInHierarchy(idx, klassVa, r.owner, r.name, r.descriptor)) {
                if (IsReturnDescCompatible(idx, wantRet, f->descriptor)) {
                    res.ok = true;
                    res.isStatic = (mb->insns[readIdxs[0]].stdOp == 0xB2) || f->IsStatic();
                    res.ownerClass = f->ownerName.empty() ? r.owner : f->ownerName;
                    res.fieldName = f->name;
                    res.fieldDesc = f->descriptor;
                    res.offset = f->offset;
                    res.cipherDesc = c.owner + "." + c.name + c.descriptor;
                    return res;
                }
            }
        }
    }

    // Two consecutive field reads (e.g. aload_0; getfield holder; getfield inner)
    if (readIdxs.size() == 2 && callIdxs.empty()) {
        const auto& r0 = mb->insns[readIdxs[0]].memberRef;
        const auto& r1 = mb->insns[readIdxs[1]].memberRef;
        const auto* hf = LookupFieldInHierarchy(idx, klassVa, r0.owner, r0.name, r0.descriptor);
        const auto* hCls = idx.PrimaryClass(DescriptorInternalName(r0.descriptor));
        const auto* inf = (hCls != nullptr) ? LookupFieldInHierarchy(idx, hCls->klassVa, r1.owner, r1.name, r1.descriptor) : nullptr;
        if (hf != nullptr && inf != nullptr && IsReturnDescCompatible(idx, wantRet, inf->descriptor)) {
            res.ok = true;
            res.viaHolder = true;
            res.isStatic = hf->IsStatic();
            res.ownerClass = hCls->internalName;
            res.fieldName = inf->name;
            res.fieldDesc = inf->descriptor;
            res.offset = inf->offset;
            res.holderClass = r0.owner;
            res.holderFieldName = hf->name;
            res.holderFieldOffset = hf->offset;
            return res;
        }
    }

    // Holder delegate call: getfield/getstatic holder -> (optional c0,c1) invoke* holderMethod -> optional self scalar cipher
    if (readIdxs.size() == 1 && (callIdxs.size() == 1 || (callIdxs.size() == 2 &&
        mb->insns[callIdxs[1]].memberRef.owner == selfName &&
        mb->insns[callIdxs[1]].memberRef.descriptor == "(" + wantRet + ")" + wantRet))) {
        const auto& r0 = mb->insns[readIdxs[0]].memberRef;
        const std::size_t callPos = callIdxs[0];
        const auto& c0 = mb->insns[callPos].memberRef;
        const auto* hf = LookupFieldInHierarchy(idx, klassVa, r0.owner, r0.name, r0.descriptor);
        const auto* hCls = idx.PrimaryClass(c0.owner);
        if (hf != nullptr && hCls != nullptr) {
            std::string hFieldCls = DescriptorInternalName(hf->descriptor);
            if (hFieldCls.empty()) hFieldCls = r0.owner;

            // Check polymorphic (II)R dispatch with two trailing constant int arguments
            if (c0.descriptor.rfind("(II)", 0) == 0 && callPos >= 2) {
                std::vector<std::int32_t> ints;
                for (std::size_t back = callPos; back > 0 && ints.size() < 2; --back) {
                    const auto& di = mb->insns[back - 1];
                    if (di.isNumericConst && (di.stdOp <= 0x13)) {
                        ints.push_back(di.intVal);
                    } else {
                        break;
                    }
                }
                if (ints.size() == 2) {
                    const std::int32_t arg1 = ints[1];
                    const std::int32_t arg2 = ints[0];
                    std::vector<FieldChainResult> cands;
                    std::unordered_set<std::uintptr_t> seenImpls;
                    std::vector<std::uintptr_t> implCandidates = idx.ImplementersOf(hCls->internalName);
                    const auto refUsers = idx.ClassesReferencingClass(hCls->internalName);
                    implCandidates.insert(implCandidates.end(), refUsers.begin(), refUsers.end());
                    for (std::uintptr_t implVa : implCandidates) {
                        if (implVa == hCls->klassVa || !seenImpls.insert(implVa).second) continue;
                        const auto hit = idx.TraceHolderDispatchField(implVa, c0.name, c0.descriptor, arg1, arg2);
                        if (!hit.ok) continue;
                        const auto* inf = LookupFieldInHierarchy(idx, implVa, hit.fieldRef.owner, hit.fieldRef.name, hit.fieldRef.descriptor);
                        if (inf == nullptr || !IsReturnDescCompatible(idx, wantRet, inf->descriptor)) continue;
                        const std::string implName = idx.Jvm().ReadKlassName(implVa);
                        FieldChainResult fc{};
                        fc.ok = true;
                        fc.viaHolder = true;
                        fc.isStatic = hf->IsStatic();
                        fc.ownerClass = implName;
                        fc.fieldName = inf->name;
                        fc.fieldDesc = inf->descriptor;
                        fc.offset = inf->offset;
                        fc.holderClass = implName.empty() ? hFieldCls : implName;
                        fc.holderFieldName = hf->name;
                        fc.holderFieldOffset = hf->offset;
                        if (hit.hasCipher) {
                            fc.cipherDesc = hit.cipherRef.owner + "." + hit.cipherRef.name + hit.cipherRef.descriptor;
                            fc.cipherRef = hit.cipherRef;
                        }
                        if (hit.hasCipherHolderField) {
                            if (const auto* cf = LookupFieldInHierarchy(idx, implVa, hit.cipherHolderFieldRef.owner,
                                                                        hit.cipherHolderFieldRef.name, hit.cipherHolderFieldRef.descriptor)) {
                                fc.cipherFieldOffset = cf->offset;
                            }
                        }
                        fc.hasSwitchKey = hit.hasSwitchKey;
                        fc.switchKey = hit.switchKey;
                        fc.hasCipherCallKey = hit.hasCipherCallKey;
                        fc.cipherCallKey = hit.cipherCallKey;
                        cands.push_back(std::move(fc));
                    }
                    if (!cands.empty()) {
                        res = cands.front();
                        res.variants = std::move(cands);
                        return res;
                    }
                }
            }

            if (callIdxs.size() == 1) {
                auto sub = ResolveFieldReturnedByMethod(idx, hCls->klassVa, c0.name, c0.descriptor, depth + 1);
                if (sub.ok && !sub.viaHolder && IsReturnDescCompatible(idx, wantRet, sub.fieldDesc)) {
                    res = sub;
                    res.viaHolder = true;
                    res.holderClass = hFieldCls;
                    res.holderFieldName = hf->name;
                    res.holderFieldOffset = hf->offset;
                    res.isStatic = hf->IsStatic();
                    return res;
                }
            }
        }
    }
    return res;
}

void RecordSdkFieldChain(
    StalzoneResolvedMap& map,
    const std::string& roleKey,
    const std::string& ownerKey,
    const std::string& ownerClass,
    const FieldChainResult& fc,
    int confidence,
    const std::string& source,
    const std::string& evidence
) {
    if (!fc.ok) return;
    map.PutSdkField(roleKey, ownerKey, ownerClass, fc.fieldName, fc.fieldDesc, fc.offset,
                    fc.isStatic, confidence, source, evidence);
    if (fc.viaHolder) {
        auto& ent = map.sdkFields[roleKey];
        ent.viaHolder = true;
        ent.holderClass = fc.holderClass;
        ent.holderFieldName = fc.holderFieldName;
        ent.holderFieldOffset = fc.holderFieldOffset;
        ent.innerFieldName = fc.fieldName;
        ent.innerFieldOffset = fc.offset;
        for (const auto& v : fc.variants) {
            const std::string sym = v.holderClass + "." + v.fieldName;
            const bool exists = std::any_of(ent.variants.begin(), ent.variants.end(), [&](const VariantCandidate& ex) {
                return ex.symbolName == sym && ex.offset == v.offset;
            });
            if (!exists) {
                std::string ev = "holder +" + [&]() {
                    char buf[24];
                    std::snprintf(buf, sizeof(buf), "0x%X", v.holderFieldOffset);
                    return std::string(buf);
                }();
                if (!v.cipherDesc.empty()) ev += " cipher=" + v.cipherDesc;
                ent.variants.push_back(VariantCandidate{ sym, 0, v.offset, confidence, source, std::move(ev) });
            }
        }
    }
}

void SyncRuntimeFindingsToSdk(JvmRuntime& jvm, StalzoneResolvedMap& map) {
    if (map.minecraftKlass != 0) {
        map.PutSdkClass("Minecraft", map.minecraftName, map.minecraftKlass, 92, "runtime", "runtime string decryptor/singleton");
        if (map.mcInstanceField.offset != 0) {
            map.PutSdkField("Minecraft.instance", "Minecraft", map.minecraftName, map.mcInstanceField.name,
                            map.mcInstanceField.descriptor, map.mcInstanceField.offset, true, 92, "runtime", "live singleton instance");
        }
        if (map.mcPlayerField.offset != 0) {
            const auto dot = map.mcPlayerField.name.find('.');
            if (dot != std::string::npos) {
                const std::string hName = map.mcPlayerField.name.substr(0, dot);
                const std::string iName = map.mcPlayerField.name.substr(dot + 1);
                map.PutSdkField("Minecraft.player", "Minecraft", map.minecraftName, iName,
                                map.mcPlayerField.descriptor, map.mcPlayerField.offset, false, 94, "runtime", "live holder->LocalPlayer chain");
                for (const auto& mf : jvm.ReadDeclaredFields(map.minecraftKlass)) {
                    if (!mf.IsStatic() && mf.name == hName) {
                        auto& sf = map.sdkFields["Minecraft.player"];
                        sf.viaHolder = true;
                        sf.holderClass = DescriptorInternalName(mf.descriptor);
                        sf.holderFieldName = hName;
                        sf.holderFieldOffset = mf.offset;
                        sf.innerFieldName = iName;
                        sf.innerFieldOffset = map.mcPlayerField.offset;
                        break;
                    }
                }
            } else {
                map.PutSdkField("Minecraft.player", "Minecraft", map.minecraftName, map.mcPlayerField.name,
                                map.mcPlayerField.descriptor, map.mcPlayerField.offset, false, 92, "runtime", "live localPlayer reference");
            }
        }
        if (map.mcWorldField.offset != 0) {
            map.PutSdkField("Minecraft.world", "Minecraft", map.minecraftName, map.mcWorldField.name,
                            map.mcWorldField.descriptor, map.mcWorldField.offset, false, 92, "runtime", "live worldClient reference");
        }
    }
    if (map.entityPlayerKlass != 0) {
        map.PutSdkClass("EntityPlayer", map.entityPlayerName, map.entityPlayerKlass, 92, "runtime", "PlayerPersisted & SelectedItemSlot");
        if (map.telemetry.playerNameField.offset != 0) {
            map.PutSdkField("EntityPlayer.name", "EntityPlayer", map.entityPlayerName, map.telemetry.playerNameField.name,
                            map.telemetry.playerNameField.descriptor, map.telemetry.playerNameField.offset, false, 90, "runtime", "live IGN string match");
        }
    }
    if (map.localPlayerKlass != 0) {
        map.PutSdkClass("LocalPlayer", map.localPlayerName, map.localPlayerKlass, 92, "runtime", "Minecraft LocalPlayer field subtype");
    }
    if (map.worldClientKlass != 0) {
        map.PutSdkClass("WorldClient", map.worldClientName, map.worldClientKlass, 92, "runtime", "Minecraft world field subtype");
    }
    if (map.worldKlass != 0) {
        map.PutSdkClass("World", map.worldName, map.worldKlass, 92, "runtime", "WorldClient superclass / World entity container");
    }
    if (map.livingEntityKlass != 0) {
        map.PutSdkClass("LivingEntity", map.livingEntityName, map.livingEntityKlass, 90, "runtime", "DataEntry health owner");
        if (map.telemetry.healthDataField.offset != 0) {
            map.PutSdkField("LivingEntity.healthEntry", "LivingEntity", map.livingEntityName, map.telemetry.healthDataField.name,
                            map.telemetry.healthDataField.descriptor, map.telemetry.healthDataField.offset, false, 90, "runtime", "live DataEntry<Float>");
        }
    }
    if (map.telemetry.dataEntryKlass != 0) {
        map.PutSdkClass("DataEntry", map.telemetry.dataEntryClassName, map.telemetry.dataEntryKlass, 90, "runtime", "Entity synced data entry");
    }
    if (map.livingBaseKlass != 0) {
        map.PutSdkClass("LivingBase", map.livingBaseName, map.livingBaseKlass, 90, "runtime", "yaw/pitch hierarchy layer");
        if (map.telemetry.yawField.offset != 0)
            map.PutSdkField("LivingBase.yaw", "LivingBase", map.livingBaseName, map.telemetry.yawField.name, "F", map.telemetry.yawField.offset, false, 85, "runtime", "paired float rotation");
        if (map.telemetry.prevYawField.offset != 0)
            map.PutSdkField("LivingBase.prevYaw", "LivingBase", map.livingBaseName, map.telemetry.prevYawField.name, "F", map.telemetry.prevYawField.offset, false, 85, "runtime", "paired float rotation");
        if (map.telemetry.pitchField.offset != 0)
            map.PutSdkField("LivingBase.pitch", "LivingBase", map.livingBaseName, map.telemetry.pitchField.name, "F", map.telemetry.pitchField.offset, false, 85, "runtime", "paired float rotation");
        if (map.telemetry.prevPitchField.offset != 0)
            map.PutSdkField("LivingBase.prevPitch", "LivingBase", map.livingBaseName, map.telemetry.prevPitchField.name, "F", map.telemetry.prevPitchField.offset, false, 85, "runtime", "paired float rotation");
    }
    if (map.entityKlass != 0) {
        map.PutSdkClass("Entity", map.entityName, map.entityKlass, 92, "runtime", "x=%.2f, y=%.2f, z=%.2f base");
        auto syncCoord = [&](const char* role, const CoordAxisCodec& c) {
            if (!c.valid) return;
            map.PutSdkField(role, "Entity", map.entityName, c.viaHolder ? c.holderInnerName : c.entityFieldName,
                            "D", c.viaHolder ? c.holderInnerOff : c.entityFieldOff, false, 94, "runtime", "JIT/ALU world-verified coord");
            if (c.viaHolder) {
                auto& sf = map.sdkFields[role];
                sf.viaHolder = true;
                sf.holderClass = c.holderClassName;
                sf.holderFieldName = c.entityFieldName;
                sf.holderFieldOffset = c.entityFieldOff;
                sf.innerFieldName = c.holderInnerName;
                sf.innerFieldOffset = c.holderInnerOff;
            }
        };
        syncCoord("Entity.rawX", map.coordX);
        syncCoord("Entity.rawY", map.coordY);
        syncCoord("Entity.rawZ", map.coordZ);
        syncCoord("Entity.rawPrevZ", map.coordPrevZ);
    }
    if (map.matrix4fKlass != 0) {
        map.PutSdkClass("Matrix4f", map.matrix4fName, map.matrix4fKlass, 90, "runtime", "16-float matrix object");
    }

    // Populate non-SystemClassLoader / dynamic classes record
    map.dynamicClasses.clear();
    for (const auto& lc : jvm.Classes()) {
        if (!lc.isBootstrap && !lc.isSystemLoader && !lc.isArray) {
            map.dynamicClasses.push_back(SdkDynamicClassRecord{
                lc.internalName, lc.klassVa, lc.loaderDataVa, false, true, false
            });
        }
    }
}

void ResolveCoreAndStaticCoords(StaticIndex& idx, StalzoneResolvedMap& map) {
    // 1. Minecraft & Timer
    for (std::uintptr_t kva : idx.ClassesWithString("Timer hack thread")) {
        const std::string kn = idx.Jvm().ReadKlassName(kva);
        if (kn.empty()) continue;
        map.PutSdkClass("Minecraft", kn, kva, 96, "static", "\"Timer hack thread\" anchor");
        if (map.minecraftKlass == 0) {
            map.minecraftKlass = kva;
            map.minecraftName = kn;
        }
    }
    if (map.minecraftKlass != 0) {
        const std::string selfRet = "()L" + map.minecraftName + ";";
        for (const auto& mb : idx.MethodsOf(map.minecraftKlass)) {
            if (mb.method.IsStatic() && mb.method.descriptor == selfRet) {
                const auto fc = ResolveFieldReturnedByMethod(idx, map.minecraftKlass, mb.method.name, mb.method.descriptor);
                if (fc.ok && fc.isStatic) {
                    map.PutSdkMethod("Minecraft.getInstance", "Minecraft", map.minecraftName, mb.method.name, mb.method.descriptor,
                                     mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan,
                                     95, "static", "static ()Minecraft singleton getter");
                    RecordSdkFieldChain(map, "Minecraft.instance", "Minecraft", map.minecraftName, fc, 95, "static",
                                        "returned by static ()Minecraft getter");
                    if (map.mcInstanceField.offset == 0 && !fc.viaHolder) {
                        map.mcInstanceField = ResolvedFieldRef{ fc.fieldName, fc.fieldDesc, fc.offset, true, 0 };
                    }
                    break;
                }
            }
        }
    }

    // 2. EntityPlayer & Entity & World & LocalPlayer & WorldClient & LivingEntity
    {
        auto p1 = idx.ClassesWithString("PlayerPersisted");
        auto p2 = idx.ClassesWithString("SelectedItemSlot");
        std::unordered_set<std::uintptr_t> s2(p2.begin(), p2.end());
        for (std::uintptr_t kva : p1) {
            if (!s2.count(kva)) continue;
            const std::string kn = idx.Jvm().ReadKlassName(kva);
            if (!kn.empty()) {
                map.PutSdkClass("EntityPlayer", kn, kva, 96, "static", "\"PlayerPersisted\" + \"SelectedItemSlot\"");
                if (map.entityPlayerKlass == 0) {
                    map.entityPlayerKlass = kva;
                    map.entityPlayerName = kn;
                }
            }
        }
    }

    if (map.entityPlayerKlass != 0) {
        const auto chain = idx.Jvm().SuperChain(map.entityPlayerKlass);
        std::unordered_set<std::uintptr_t> chainSet(chain.begin(), chain.end());

        // Entity: super formatting "x=%.2f, y=%.2f, z=%.2f"
        for (std::uintptr_t kva : idx.ClassesWithStringContaining("x=%.2f, y=%.2f, z=%.2f")) {
            if (kva == map.entityPlayerKlass || !chainSet.count(kva)) continue;
            const std::string kn = idx.Jvm().ReadKlassName(kva);
            map.PutSdkClass("Entity", kn, kva, 96, "static", "EntityPlayer super formatting \"x=%.2f, y=%.2f, z=%.2f\"");
            if (map.entityKlass == 0) {
                map.entityKlass = kva;
                map.entityName = kn;
            }
        }

        // Static Coordinate Codec Extractor from Entity.toString() or Entity getter-to-bits method (fills/verifies rawX/Y/Z + positionKey + post-ALU)
        if (map.entityKlass != 0) {
            auto extractFromBody = [&](const MethodBody& mb) -> bool {
                struct StaticCoordFound {
                    std::string getter;
                    std::vector<AluOp> ops;
                    CodecProgram program;
                    FieldChainResult rawField;
                    FieldChainResult keyField;
                };
                std::vector<StaticCoordFound> coords;
                const auto& ins = mb.insns;
                for (std::size_t i = 0; i + 2 < ins.size(); ++i) {
                    if (ins[i].stdOp == 0xB6 && ins[i].memberRef.owner == map.entityName &&
                        ins[i].memberRef.descriptor == "()D" &&
                        ins[i + 1].stdOp == 0xB8 && ins[i + 1].memberRef.owner == "java/lang/Double" &&
                        ins[i + 1].memberRef.name == "doubleToRawLongBits") {
                        std::size_t endIdx = 0;
                        for (std::size_t j = i + 2; j < ins.size(); ++j) {
                            if (ins[j].stdOp == 0xB8 && ins[j].memberRef.owner == "java/lang/Double" &&
                                ins[j].memberRef.name == "longBitsToDouble") {
                                endIdx = j;
                                break;
                            }
                        }
                        if (endIdx == 0) continue;
                        std::vector<CodecAluStep> steps;
                        const bool linearOk = BytecodeDecoder::ExtractCoordCodecSteps(ins, i + 1, endIdx, steps);
                        CodecProgram prog{};
                        const bool progOk = BytecodeDecoder::CompileCodecProgram(ins, 'D', 0, false, prog, i + 1, endIdx);
                        if (!linearOk && !progOk) continue;

                        StaticCoordFound scf{};
                        scf.getter = ins[i].memberRef.name;
                        scf.program = std::move(prog);
                        for (const auto& st : steps) {
                            AluOp ao{};
                            ao.imm = st.imm;
                            switch (st.kind) {
                            case CodecAluStep::Kind::Add: ao.kind = AluOp::Kind::AddImm; break;
                            case CodecAluStep::Kind::Sub: ao.kind = AluOp::Kind::SubImm; break;
                            case CodecAluStep::Kind::Xor: ao.kind = AluOp::Kind::XorImm; break;
                            case CodecAluStep::Kind::Rol: ao.kind = AluOp::Kind::RolImm; ao.imm = st.rot; break;
                            case CodecAluStep::Kind::Ror: ao.kind = AluOp::Kind::RorImm; ao.imm = st.rot; break;
                            }
                            scf.ops.push_back(ao);
                        }

                        if (const auto* gm = idx.FindMethod(map.entityKlass, scf.getter, "()D")) {
                            scf.rawField = ResolveFieldReturnedByMethod(idx, map.entityKlass, scf.getter, "()D");
                            for (const auto& gi : gm->insns) {
                                if (!scf.rawField.ok && gi.stdOp == 0xB4 && gi.memberRef.descriptor == "D") {
                                    if (const auto* f = LookupFieldInHierarchy(idx, map.entityKlass, gi.memberRef.owner, gi.memberRef.name, "D")) {
                                        scf.rawField.ok = true;
                                        scf.rawField.ownerClass = f->ownerName;
                                        scf.rawField.fieldName = f->name;
                                        scf.rawField.fieldDesc = "D";
                                        scf.rawField.offset = f->offset;
                                    }
                                } else if (gi.stdOp == 0xB6 && gi.memberRef.owner == map.entityName && gi.memberRef.descriptor == "(D)D") {
                                    if (const auto* xm = idx.FindMethod(map.entityKlass, gi.memberRef.name, "(D)D")) {
                                        map.PutSdkMethod("Entity.xorCoordKey", "Entity", map.entityName, xm->method.name, xm->method.descriptor,
                                                         xm->method.flags, xm->method.methodVa, xm->method.nmethodVa, xm->method.codeSpan,
                                                         95, "static", "per-entity J key double XOR helper");
                                        for (const auto& xi : xm->insns) {
                                            if (xi.stdOp == 0xB4 && xi.memberRef.descriptor == "J") {
                                                if (const auto* kf = LookupFieldInHierarchy(idx, map.entityKlass, xi.memberRef.owner, xi.memberRef.name, "J")) {
                                                    scf.keyField.ok = true;
                                                    scf.keyField.ownerClass = kf->ownerName;
                                                    scf.keyField.fieldName = kf->name;
                                                    scf.keyField.fieldDesc = "J";
                                                    scf.keyField.offset = kf->offset;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        coords.push_back(std::move(scf));
                    }
                }
                if (coords.size() != 3) return false;
                const char* axisNames[3] = { "posX", "posY", "posZ" };
                const char* rawNames[3] = { "Entity.rawX", "Entity.rawY", "Entity.rawZ" };
                const char* getNames[3] = { "Entity.getX", "Entity.getY", "Entity.getZ" };
                CoordAxisCodec* codecs[3] = { &map.coordX, &map.coordY, &map.coordZ };

                std::vector<CoordAxisCodec> rtPool;
                for (const CoordAxisCodec* rc : codecs) {
                    if (rc->valid) rtPool.push_back(*rc);
                }
                std::vector<bool> rtUsed(rtPool.size(), false);
                std::array<CoordAxisCodec, 3> aligned{};

                for (int axis = 0; axis < 3; ++axis) {
                    const auto& c = coords[static_cast<std::size_t>(axis)];
                    const auto* gm = idx.FindMethod(map.entityKlass, c.getter, "()D");
                    map.PutSdkMethod(getNames[axis], "Entity", map.entityName, c.getter, "()D",
                                     gm ? gm->method.flags : 0, gm ? gm->method.methodVa : 0,
                                     gm ? gm->method.nmethodVa : 0, gm ? gm->method.codeSpan : 0,
                                     96, "static", "coordinate getter");
                    RecordSdkFieldChain(map, rawNames[axis], "Entity", map.entityName, c.rawField, 96, "static", "raw coordinate from Entity getter");
                    if (c.keyField.ok) {
                        RecordSdkFieldChain(map, "Entity.positionKey", "Entity", map.entityName, c.keyField, 96, "static", "long XOR key used by Entity coordinate helper");
                        if (map.positionKeyField.offset == 0) {
                            map.positionKeyField = ResolvedFieldRef{ c.keyField.fieldName, "J", c.keyField.offset, false, 0 };
                        }
                    }

                    CoordAxisCodec chosen{};
                    bool matchedRt = false;
                    if (c.rawField.ok) {
                        const std::uint32_t staticEntOff = c.rawField.viaHolder ? c.rawField.holderFieldOffset : c.rawField.offset;
                        const std::uint32_t staticInOff  = c.rawField.viaHolder ? c.rawField.offset : 0;
                        for (std::size_t ri = 0; ri < rtPool.size(); ++ri) {
                            if (rtUsed[ri]) continue;
                            const auto& rc = rtPool[ri];
                            if (rc.viaHolder == c.rawField.viaHolder &&
                                rc.entityFieldOff == staticEntOff &&
                                (!rc.viaHolder || rc.holderInnerOff == staticInOff)) {
                                chosen = rc;
                                rtUsed[ri] = true;
                                matchedRt = true;
                                break;
                            }
                        }
                    }
                    if (!matchedRt && c.rawField.ok) {
                        chosen.valid = true;
                        chosen.viaHolder = c.rawField.viaHolder;
                        chosen.entityFieldOff = c.rawField.viaHolder ? c.rawField.holderFieldOffset : c.rawField.offset;
                        chosen.entityFieldName = c.rawField.viaHolder ? c.rawField.holderFieldName : c.rawField.fieldName;
                        chosen.holderInnerOff = c.rawField.viaHolder ? c.rawField.offset : 0;
                        chosen.holderInnerName = c.rawField.viaHolder ? c.rawField.fieldName : "";
                        chosen.holderClassName = c.rawField.holderClass;
                        if (gm != nullptr && gm->method.IsCompiled() && gm->method.fromCompiledEntry != 0) {
                            chosen.getterMethodEntry = gm->method.fromCompiledEntry;
                        }
                        chosen.decodeOps = c.ops;
                    }
                    if (chosen.valid) {
                        chosen.axisName = axisNames[axis];
                        if (!chosen.program.valid && c.program.valid) chosen.program = c.program;
                        if (c.keyField.ok) {
                            chosen.usesPositionKey = true;
                            chosen.positionKeyOff = c.keyField.offset;
                        }
                    }
                    aligned[static_cast<std::size_t>(axis)] = std::move(chosen);
                }

                // Assign aligned (X, Y, Z) slots cleanly while preserving any extra unmatched runtime axis only if an aligned slot is still empty
                for (int axis = 0; axis < 3; ++axis) {
                    if (!aligned[static_cast<std::size_t>(axis)].valid) {
                        for (std::size_t ri = 0; ri < rtPool.size(); ++ri) {
                            if (!rtUsed[ri]) {
                                aligned[static_cast<std::size_t>(axis)] = rtPool[ri];
                                aligned[static_cast<std::size_t>(axis)].axisName = axisNames[axis];
                                rtUsed[ri] = true;
                                break;
                            }
                        }
                    }
                    if (aligned[static_cast<std::size_t>(axis)].valid) {
                        *codecs[axis] = std::move(aligned[static_cast<std::size_t>(axis)]);
                    }
                }
                return true;
            };

            bool matchedCoords = false;
            for (const auto& mb : idx.MethodsOf(map.entityKlass)) {
                bool hasFmt = false;
                for (const auto& ins : mb.insns) {
                    if ((ins.stdOp == 0x12 || ins.stdOp == 0x13) &&
                        ins.stringVal.find("x=%.2f, y=%.2f, z=%.2f") != std::string::npos) {
                        hasFmt = true;
                        break;
                    }
                }
                if (hasFmt && extractFromBody(mb)) {
                    matchedCoords = true;
                    break;
                }
            }
            if (!matchedCoords) {
                for (const auto& mb : idx.MethodsOf(map.entityKlass)) {
                    if (!mb.method.IsStatic() && mb.method.descriptor.rfind("(F)L", 0) == 0 && extractFromBody(mb)) {
                        break;
                    }
                }
            }
        }

        // EntityBase: super of Entity
        if (map.entityKlass != 0) {
            const std::uintptr_t baseVa = idx.Jvm().ReadSuperKlass(map.entityKlass);
            if (baseVa != 0) {
                const std::string bn = idx.Jvm().ReadKlassName(baseVa);
                if (!bn.empty() && bn != "java/lang/Object") {
                    map.PutSdkClass("EntityBase", bn, baseVa, 94, "static", "superclass of Entity");
                }
            }

            // World: single constructor argument of Entity(LWorld;)V
            for (const auto& mb : idx.MethodsOf(map.entityKlass)) {
                if (mb.method.name == "<init>") {
                    const auto args = ArgDescriptorsOf(mb.method.descriptor);
                    if (args.size() == 1) {
                        const std::string wName = DescriptorInternalName(args[0]);
                        if (const auto* wCls = idx.PrimaryClass(wName)) {
                            map.PutSdkClass("World", wName, wCls->klassVa, 96, "static", "Entity constructor (LWorld;)V");
                            if (map.worldKlass == 0) {
                                map.worldKlass = wCls->klassVa;
                                map.worldName = wName;
                            }
                        }
                    }
                }
            }
        }

        // LivingEntity: super formatting/using "HealF"
        for (std::uintptr_t kva : idx.ClassesWithString("HealF")) {
            if (kva == map.entityPlayerKlass || !chainSet.count(kva)) continue;
            const std::string kn = idx.Jvm().ReadKlassName(kva);
            map.PutSdkClass("LivingEntity", kn, kva, 96, "static", "EntityPlayer super with \"HealF\"");
            if (map.livingEntityKlass == 0) {
                map.livingEntityKlass = kva;
                map.livingEntityName = kn;
            }
        }
        if (map.livingEntityKlass != 0) {
            for (const auto& mb : idx.MethodsOf(map.livingEntityKlass)) {
                for (std::size_t i = 0; i + 2 < mb.insns.size(); ++i) {
                    if ((mb.insns[i].stdOp == 0x12 || mb.insns[i].stdOp == 0x13) &&
                        mb.insns[i].stringVal == "HealF" &&
                        mb.insns[i + 1].isLocalLoad && mb.insns[i + 1].intVal == 0 &&
                        mb.insns[i + 2].stdOp == 0xB6 &&
                        mb.insns[i + 2].memberRef.descriptor == "()F") {
                        const auto& ref = mb.insns[i + 2].memberRef;
                        std::uintptr_t methVa = 0, nmVa = 0;
                        std::uint16_t flags = 0; std::uint32_t cspan = 0;
                        if (const auto* gm = idx.FindMethod(map.livingEntityKlass, ref.name, ref.descriptor)) {
                            methVa = gm->method.methodVa; nmVa = gm->method.nmethodVa;
                            flags = gm->method.flags; cspan = gm->method.codeSpan;
                            const auto fc = ResolveFieldReturnedByMethod(idx, map.livingEntityKlass, ref.name, ref.descriptor);
                            RecordSdkFieldChain(map, "LivingEntity.healthEntry", "LivingEntity", map.livingEntityName, fc, 92, "static", "DataEntry read by getHealth");
                        }
                        map.PutSdkMethod("LivingEntity.getHealth", "LivingEntity", map.livingEntityName, ref.name, ref.descriptor,
                                         flags, methVa, nmVa, cspan, 96, "static", "()F stored under NBT \"HealF\"");
                        break;
                    }
                }
            }
            if (const auto* hm = idx.FindMethod(map.livingEntityKlass,
                    map.sdkMethods.count("LivingEntity.getHealth") ? map.sdkMethods["LivingEntity.getHealth"].name : "",
                    "()F")) {
                for (const auto& ins : hm->insns) {
                    if ((ins.stdOp == 0xB2 || ins.stdOp == 0xB4) && ins.memberRef.valid &&
                        ins.memberRef.descriptor.size() > 3 && ins.memberRef.descriptor.front() == 'L') {
                        const std::string dtName = DescriptorInternalName(ins.memberRef.descriptor);
                        if (const auto* dc = idx.PrimaryClass(dtName)) {
                            map.PutSdkClass("DataEntry", dtName, dc->klassVa, 94, "static", "type read by LivingEntity.getHealth");
                        }
                    } else if (ins.stdOp == 0xB6 && ins.memberRef.descriptor == "()Ljava/lang/Object;") {
                        if (const auto* dc = idx.PrimaryClass(ins.memberRef.owner)) {
                            const auto* gm = idx.FindMethod(dc->klassVa, ins.memberRef.name, ins.memberRef.descriptor);
                            map.PutSdkMethod("DataEntry.get", "DataEntry", dc->internalName, ins.memberRef.name, ins.memberRef.descriptor,
                                             gm ? gm->method.flags : 0, gm ? gm->method.methodVa : 0, gm ? gm->method.nmethodVa : 0, gm ? gm->method.codeSpan : 0,
                                             94, "static", "getter called by LivingEntity.getHealth");
                            const auto fc = ResolveFieldReturnedByMethod(idx, dc->klassVa, ins.memberRef.name, ins.memberRef.descriptor);
                            RecordSdkFieldChain(map, "DataEntry.value", "DataEntry", dc->internalName, fc, 92, "static", "boxed value returned by DataEntry.get");
                        }
                    }
                }
            }
        }
    }

    // Minecraft.player / LocalPlayer & Minecraft.world / WorldClient
    if (map.minecraftKlass != 0 && map.entityPlayerKlass != 0) {
        for (const auto& mb : idx.MethodsOf(map.minecraftKlass)) {
            if (mb.method.IsStatic() || !ArgDescriptorsOf(mb.method.descriptor).empty()) continue;
            const std::string retName = DescriptorInternalName(ReturnDescriptorOf(mb.method.descriptor));
            if (retName.empty() || retName == map.entityPlayerName) continue;
            const auto* rc = idx.PrimaryClass(retName);
            if (rc != nullptr && idx.InheritsFrom(rc->klassVa, map.entityPlayerName)) {
                map.PutSdkClass("LocalPlayer", retName, rc->klassVa, 94, "static", "EntityPlayer subtype returned by Minecraft getter");
                map.PutSdkMethod("Minecraft.getPlayer", "Minecraft", map.minecraftName, mb.method.name, mb.method.descriptor,
                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan,
                                 94, "static", "instance ()LocalPlayer on Minecraft");
                const auto fc = ResolveFieldReturnedByMethod(idx, map.minecraftKlass, mb.method.name, mb.method.descriptor);
                RecordSdkFieldChain(map, "Minecraft.player", "Minecraft", map.minecraftName, fc, 94, "static", "returned by Minecraft.getPlayer");
                if (map.localPlayerKlass == 0) { map.localPlayerKlass = rc->klassVa; map.localPlayerName = retName; }
                break;
            }
        }
    }

    if (map.minecraftKlass != 0 && map.worldKlass != 0) {
        for (const auto& mb : idx.MethodsOf(map.minecraftKlass)) {
            if (mb.method.IsStatic() || !ArgDescriptorsOf(mb.method.descriptor).empty()) continue;
            const std::string retName = DescriptorInternalName(ReturnDescriptorOf(mb.method.descriptor));
            if (retName.empty()) continue;
            const auto* rc = idx.PrimaryClass(retName);
            if (rc != nullptr && idx.InheritsFrom(rc->klassVa, map.worldName)) {
                map.PutSdkClass("WorldClient", retName, rc->klassVa, 94, "static", "World subtype returned by Minecraft getter");
                map.PutSdkMethod("Minecraft.getWorld", "Minecraft", map.minecraftName, mb.method.name, mb.method.descriptor,
                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan,
                                 94, "static", "instance ()WorldClient on Minecraft");
                const auto fc = ResolveFieldReturnedByMethod(idx, map.minecraftKlass, mb.method.name, mb.method.descriptor);
                RecordSdkFieldChain(map, "Minecraft.world", "Minecraft", map.minecraftName, fc, 94, "static", "returned by Minecraft.getWorld");
                if (map.worldClientKlass == 0) { map.worldClientKlass = rc->klassVa; map.worldClientName = retName; }
                break;
            }
        }
    }

    // World.getPlayerByName / World.players / EntityPlayer.getName
    if (map.worldKlass != 0 && map.entityPlayerKlass != 0) {
        const std::string wantDesc = "(Ljava/lang/String;)L" + map.entityPlayerName + ";";
        for (const auto& mb : idx.MethodsOf(map.worldKlass)) {
            if (!mb.method.IsStatic() && mb.method.descriptor == wantDesc) {
                map.PutSdkMethod("World.getPlayerByName", "World", map.worldName, mb.method.name, mb.method.descriptor,
                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan,
                                 95, "static", "unique World (String)EntityPlayer method");
                for (const auto& ins : mb.insns) {
                    if (ins.stdOp == 0xB4 && ins.memberRef.descriptor == "Ljava/util/List;") {
                        if (const auto* f = LookupFieldInHierarchy(idx, map.worldKlass, ins.memberRef.owner, ins.memberRef.name, ins.memberRef.descriptor)) {
                            map.PutSdkField("World.players", "World", map.worldName, f->name, f->descriptor, f->offset, false,
                                            95, "static", "List iterated by World.getPlayerByName");
                        }
                    } else if ((ins.stdOp == 0xB6 || ins.stdOp == 0xB7) &&
                               ins.memberRef.owner == map.worldName &&
                               ins.memberRef.descriptor == "()Ljava/util/List;") {
                        const auto fc = ResolveFieldReturnedByMethod(idx, map.worldKlass, ins.memberRef.name, ins.memberRef.descriptor);
                        if (fc.ok) {
                            RecordSdkFieldChain(map, "World.players", "World", map.worldName, fc, 94, "static", "player List via getter in World.getPlayerByName");
                        }
                    } else if (ins.stdOp == 0xB6 && ins.memberRef.owner == map.entityPlayerName &&
                               ins.memberRef.descriptor == "()Ljava/lang/String;") {
                        const auto* gm = idx.FindMethod(map.entityPlayerKlass, ins.memberRef.name, ins.memberRef.descriptor);
                        map.PutSdkMethod("EntityPlayer.getName", "EntityPlayer", map.entityPlayerName, ins.memberRef.name,
                                         ins.memberRef.descriptor, gm ? gm->method.flags : 0, gm ? gm->method.methodVa : 0,
                                         gm ? gm->method.nmethodVa : 0, gm ? gm->method.codeSpan : 0,
                                         95, "static", "()String compared by World.getPlayerByName");
                        const auto fc = ResolveFieldReturnedByMethod(idx, map.entityPlayerKlass, ins.memberRef.name, ins.memberRef.descriptor);
                        RecordSdkFieldChain(map, "EntityPlayer.name", "EntityPlayer", map.entityPlayerName, fc, 92, "static", "returned by EntityPlayer.getName");
                    }
                }
                break;
            }
        }
    }

    // Minecraft.timer -> Timer & Timer.partialTicks
    if (map.minecraftKlass != 0) {
        std::string timerClsName;
        std::uintptr_t timerKlassVa = 0;
        // Primary: find ldc 20.0f -> invokespecial Timer.<init>(F)V in Minecraft
        for (const auto& mb : idx.MethodsOf(map.minecraftKlass)) {
            const auto& ins = mb.insns;
            for (std::size_t i = 0; i + 1 < ins.size(); ++i) {
                if ((ins[i].stdOp == 0x12 || ins[i].stdOp == 0x13) && std::fabs(ins[i].floatVal - 20.0f) < 0.001f &&
                    ins[i + 1].stdOp == 0xB7 && ins[i + 1].memberRef.name == "<init>" &&
                    ins[i + 1].memberRef.descriptor == "(F)V") {
                    if (const auto* tc = idx.PrimaryClass(ins[i + 1].memberRef.owner)) {
                        timerClsName = tc->internalName;
                        timerKlassVa = tc->klassVa;
                        break;
                    }
                }
            }
            if (timerKlassVa != 0) break;
        }
        for (const auto& f : idx.FieldsOf(map.minecraftKlass)) {
            if (f.descriptor.size() < 3 || f.descriptor.front() != 'L') continue;
            const std::string fClsName = DescriptorInternalName(f.descriptor);
            const auto* tc = idx.PrimaryClass(fClsName);
            if (tc == nullptr) continue;
            bool matchTimer = (timerKlassVa != 0 && tc->klassVa == timerKlassVa);
            if (!matchTimer && timerKlassVa == 0) {
                const auto* cp = idx.Jvm().ReadConstantPoolData(tc->klassVa);
                bool has20 = false;
                if (cp != nullptr) {
                    for (const auto& [_, fv] : cp->floats) {
                        if (std::fabs(fv - 20.0f) < 0.001f) { has20 = true; break; }
                    }
                }
                int fCnt = 0;
                for (const auto& tf : idx.FieldsOf(tc->klassVa)) {
                    if (!tf.IsStatic() && tf.descriptor == "F") ++fCnt;
                }
                matchTimer = has20 && fCnt >= 2 && fCnt <= 6;
            }
            if (matchTimer) {
                map.PutSdkClass("Timer", tc->internalName, tc->klassVa, 94, "static", "Minecraft Timer constructed with 20.0f TPS");
                map.PutSdkField("Minecraft.timer", "Minecraft", map.minecraftName, f.name, f.descriptor, f.offset, f.IsStatic(),
                                94, "static", f.IsStatic() ? "static Minecraft Timer field" : "instance Minecraft Timer field");
                // Timer.partialTicks: prefer 0..1 partialTicks getter (not tickLength / tps divider or delta)
                // Heuristic: in Minecraft / GameRenderer, partialTicks getter is either direct field getter called during render
                // or not the 1000.0f / arg initialized field in <init>(F)V.
                std::string tickLenField;
                if (const auto* tinit = idx.FindMethod(tc->klassVa, "<init>", "(F)V")) {
                    for (std::size_t ii = 0; ii + 1 < tinit->insns.size(); ++ii) {
                        if (tinit->insns[ii].stdOp == 0x6E && tinit->insns[ii + 1].stdOp == 0xB5 &&
                            tinit->insns[ii + 1].memberRef.owner == tc->internalName &&
                            tinit->insns[ii + 1].memberRef.descriptor == "F") {
                            tickLenField = tinit->insns[ii + 1].memberRef.name;
                            break;
                        }
                    }
                }
                // Check which Timer ()F methods are called by Minecraft / GameRenderer or other render classes
                std::vector<const MethodBody*> fGetters;
                for (const auto& tm : idx.MethodsOf(tc->klassVa)) {
                    if (!tm.method.IsStatic() && tm.method.descriptor == "()F") {
                        fGetters.push_back(&tm);
                    }
                }
                const MethodBody* chosen = nullptr;
                FieldChainResult chosenFc{};
                int bestScore = -999;
                for (const auto* tm : fGetters) {
                    const auto fc = ResolveFieldReturnedByMethod(idx, tc->klassVa, tm->method.name, tm->method.descriptor);
                    if (!fc.ok) continue;
                    int score = 0;
                    if (!tickLenField.empty() && fc.fieldName == tickLenField && !fc.viaHolder) score -= 50;
                    if (!fc.viaHolder) score += 10;
                    const auto callers = idx.ClassesReferencingMember(tc->internalName, tm->method.name, "()F");
                    score += static_cast<int>((std::min<std::size_t>)(callers.size(), 10)) * 3;
                    for (std::uintptr_t ck : callers) {
                        if (ck == map.minecraftKlass) score += 20;
                    }
                    if (score > bestScore) {
                        bestScore = score;
                        chosen = tm;
                        chosenFc = fc;
                    }
                }
                if (chosen != nullptr && chosenFc.ok) {
                    map.PutSdkMethod("Timer.getPartialTicks", "Timer", tc->internalName, chosen->method.name, chosen->method.descriptor,
                                     chosen->method.flags, chosen->method.methodVa, chosen->method.nmethodVa, chosen->method.codeSpan,
                                     88, "static", "()F getter on Timer (renderPartialTicks)");
                    RecordSdkFieldChain(map, "Timer.partialTicks", "Timer", tc->internalName, chosenFc, 88, "static", "Timer partialTicks field");
                }
                break;
            }
        }
    }
}

void ResolveMatricesStatic(StaticIndex& idx, StalzoneResolvedMap& map) {
    std::vector<std::uintptr_t> uploaders;
    for (auto cls : { "org/lwjgl/opengl/GL31", "org/lwjgl/opengl/GL15" }) {
        for (std::uintptr_t k : idx.ClassesReferencingMember(cls, "glBufferSubData", "(IJLjava/nio/FloatBuffer;)V")) {
            if (std::find(uploaders.begin(), uploaders.end(), k) == uploaders.end()) {
                uploaders.push_back(k);
            }
        }
    }

    std::string projOwner, projField, projDesc;
    std::string mvOwner, mvField, mvDesc;
    std::string matrixName;

    for (std::uintptr_t kva : uploaders) {
        const auto* cp = idx.Jvm().ReadConstantPoolData(kva);
        bool hasUboConst = false;
        if (cp != nullptr) {
            for (const auto& [_, iv] : cp->ints) {
                if (iv == 0x8A11) { hasUboConst = true; break; }
            }
        }
        if (!hasUboConst) continue;

        for (const auto& mb : idx.MethodsOf(kva)) {
            const auto& insns = mb.insns;
            bool callsUpload = false;
            for (const auto& ins : insns) {
                if (ins.stdOp == 0xB8 && ins.memberRef.name == "glBufferSubData" &&
                    ins.memberRef.descriptor == "(IJLjava/nio/FloatBuffer;)V") {
                    callsUpload = true;
                    break;
                }
            }
            if (!callsUpload) continue;

            std::vector<CpMemberRef> writes;
            for (std::size_t i = 0; i + 2 < insns.size(); ++i) {
                if (insns[i].stdOp == 0xB2 &&
                    !insns[i].memberRef.descriptor.empty() && insns[i].memberRef.descriptor[0] == 'L' &&
                    insns[i + 1].stdOp == 0xB2 &&
                    insns[i + 1].memberRef.descriptor == "Ljava/nio/FloatBuffer;" &&
                    insns[i + 2].stdOp == 0xB6 &&
                    insns[i + 2].memberRef.descriptor == "(Ljava/nio/FloatBuffer;)Ljava/nio/FloatBuffer;" &&
                    insns[i + 2].memberRef.owner == DescriptorInternalName(insns[i].memberRef.descriptor)) {
                    writes.push_back(insns[i].memberRef);
                }
            }
            if (writes.size() == 2 && writes[0].descriptor == writes[1].descriptor &&
                writes[0].owner != writes[1].owner) {
                matrixName = DescriptorInternalName(writes[0].descriptor);
                projOwner = writes[0].owner; projField = writes[0].name; projDesc = writes[0].descriptor;
                mvOwner   = writes[1].owner; mvField   = writes[1].name; mvDesc   = writes[1].descriptor;
                break;
            }
        }
        if (!matrixName.empty()) break;
    }

    if (matrixName.empty()) return;
    const auto* matCls = idx.PrimaryClass(matrixName);
    if (matCls != nullptr) {
        map.PutSdkClass("Matrix4f", matrixName, matCls->klassVa, 98, "static", "matrix uploaded to glBufferSubData camera UBO");
        if (map.matrix4fKlass == 0) {
            map.matrix4fKlass = matCls->klassVa;
            map.matrix4fName = matrixName;
        }
    }

    auto regStack = [&](const char* key, const std::string& owner, const std::string& fname, const std::string& fdesc, const char* ev) {
        const auto* cls = idx.PrimaryClass(owner);
        if (cls == nullptr) return;
        map.PutSdkClass(key, owner, cls->klassVa, 96, "static", ev);
        if (const auto* f = LookupDeclaredField(idx, cls->klassVa, fname, fdesc)) {
            map.PutSdkField(std::string(key) + ".current", key, owner, f->name, f->descriptor, f->offset, true, 96, "static", ev);
        }
    };
    regStack("ProjectionStack", projOwner, projField, projDesc, "first matrix uploaded at offset 0 of camera UBO");
    regStack("ModelViewStack", mvOwner, mvField, mvDesc, "second matrix uploaded at offset 16 of camera UBO");

    // Verify/fill Matrix4f column-major 16 floats from <init>(FFFFFFFFFFFFFFFF)V
    if (matCls != nullptr && !map.matrix4fColMajorOk) {
        const std::string initDesc = "(FFFFFFFFFFFFFFFF)V";
        if (const auto* ctor = idx.FindMethod(matCls->klassVa, "<init>", initDesc)) {
            std::array<std::uint32_t, 16> offs{};
            std::array<std::string, 16> names{};
            int foundCount = 0;
            for (std::size_t i = 0; i + 1 < ctor->insns.size(); ++i) {
                const auto& ld = ctor->insns[i];
                const auto& call = ctor->insns[i + 1];
                    if (ld.isLocalLoad && ld.intVal >= 1 && ld.intVal <= 16) {
                        const std::size_t slotIdx = static_cast<std::size_t>(ld.intVal - 1);
                        if (offs[slotIdx] != 0) continue;
                        if (call.stdOp == 0xB5 && call.memberRef.owner == matrixName && call.memberRef.descriptor == "F") {
                            if (const auto* jf = LookupDeclaredField(idx, matCls->klassVa, call.memberRef.name, "F")) {
                                offs[slotIdx] = jf->offset;
                                names[slotIdx] = jf->name;
                                ++foundCount;
                            }
                        } else if (call.stdOp == 0xB6 && call.memberRef.owner == matrixName &&
                                   call.memberRef.descriptor == "(F)L" + matrixName + ";") {
                            const MethodBody* sb = idx.FindMethod(matCls->klassVa, call.memberRef.name, call.memberRef.descriptor);
                            if (sb != nullptr) {
                                for (const auto& si : sb->insns) {
                                    if (si.stdOp == 0xB5 && si.memberRef.owner == matrixName && si.memberRef.descriptor == "F") {
                                        if (const auto* jf = LookupDeclaredField(idx, matCls->klassVa, si.memberRef.name, "F")) {
                                            offs[slotIdx] = jf->offset;
                                            names[slotIdx] = jf->name;
                                            ++foundCount;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
            }
            if (foundCount == 16) {
                map.matrix4fColMajorOffsets = offs;
                map.matrix4fColMajorNames = names;
                map.matrix4fColMajorOk = true;
            }
        }
    }

    // ViewCapture: static copy(projection).mul(modelView)
    const std::string mDesc = "L" + matrixName + ";";
    for (std::uintptr_t kva : idx.ClassesReferencingMember(projOwner, projField, projDesc)) {
        for (const auto& mb : idx.MethodsOf(kva)) {
            if (!mb.method.IsStatic()) continue;
            const auto& ins = mb.insns;
            for (std::size_t i = 0; i + 4 < ins.size(); ++i) {
                if (ins[i].stdOp == 0xB2 && ins[i].memberRef.descriptor == mDesc &&
                    ins[i + 1].stdOp == 0xB2 && ins[i + 1].memberRef.owner == projOwner && ins[i + 1].memberRef.name == projField &&
                    ins[i + 2].stdOp == 0xB6 && ins[i + 2].memberRef.owner == matrixName &&
                    ins[i + 3].stdOp == 0xB2 && ins[i + 3].memberRef.owner == mvOwner && ins[i + 3].memberRef.name == mvField &&
                    ins[i + 4].stdOp == 0xB6 && ins[i + 4].memberRef.owner == matrixName &&
                    ReturnDescriptorOf(ins[i + 2].memberRef.descriptor) == mDesc &&
                    ReturnDescriptorOf(ins[i + 4].memberRef.descriptor) == mDesc) {
                    const std::string vcName = idx.Jvm().ReadKlassName(kva);
                    if (const auto* vc = idx.PrimaryClass(vcName)) {
                        map.PutSdkClass("ViewCapture", vcName, vc->klassVa, 96, "static", "static copy(projection).mul(modelView)");
                        if (const auto* f = LookupDeclaredField(idx, vc->klassVa, ins[i].memberRef.name, mDesc)) {
                            map.PutSdkField("ViewCapture.viewProjection", "ViewCapture", vcName, f->name, f->descriptor,
                                            f->offset, true, 96, "static", "per-frame projection*modelView capture");
                        }
                    }
                    break;
                }
            }
        }
    }

    // SkeletonDebugRenderer: GL11.glLineWidth(F)V in (SkeletonState, Skeleton)V
    if (map.sdkClasses.count("SkeletonState") && map.sdkClasses.count("Skeleton")) {
        const std::string drawDesc = "(L" + map.sdkClasses["SkeletonState"].className + ";L" +
                                     map.sdkClasses["Skeleton"].className + ";)V";
        for (std::uintptr_t kva : idx.ClassesReferencingMember("org/lwjgl/opengl/GL11", "glLineWidth", "(F)V")) {
            for (const auto& mb : idx.MethodsOf(kva)) {
                if (mb.method.IsStatic() && mb.method.descriptor == drawDesc) {
                    const std::string kn = idx.Jvm().ReadKlassName(kva);
                    map.PutSdkClass("SkeletonDebugRenderer", kn, kva, 96, "static", "GL11.glLineWidth(SkeletonState, Skeleton)");
                    map.PutSdkMethod("SkeletonDebugRenderer.draw", "SkeletonDebugRenderer", kn, mb.method.name, mb.method.descriptor,
                                     mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 96, "static", "draw skeleton lines");
                    const std::string boneTransDesc = "(L" + map.sdkClasses["SkeletonState"].className + ";I)V";
                    if (const auto* bt = [&]() -> const MethodBody* {
                        for (const auto& m2 : idx.MethodsOf(kva)) {
                            if (m2.method.IsStatic() && m2.method.descriptor == boneTransDesc) return &m2;
                        }
                        return nullptr;
                    }()) {
                        map.PutSdkMethod("SkeletonDebugRenderer.applyBoneTransform", "SkeletonDebugRenderer", kn,
                                         bt->method.name, bt->method.descriptor, bt->method.flags, bt->method.methodVa,
                                         bt->method.nmethodVa, bt->method.codeSpan, 95, "static", "bone transform helper");
                    }
                    break;
                }
            }
        }
    }
}

void ResolveCameraRotationStatic(StaticIndex& idx, StalzoneResolvedMap& map) {
    if (!map.sdkClasses.count("ModelViewStack") || map.entityPlayerName.empty() || map.entityName.empty()) return;
    const std::string stack = map.sdkClasses["ModelViewStack"].className;
    const auto cands = idx.ClassesReferencingMember(stack,
        "", ""); // fallback via class ref below

    for (std::uintptr_t kva : idx.ClassesReferencingClass(stack)) {
        for (const auto& mb : idx.MethodsOf(kva)) {
            if (!mb.method.IsStatic()) continue;
            const auto args = ArgDescriptorsOf(mb.method.descriptor);
            if (args.size() != 2 || args[1] != "F" || ReturnDescriptorOf(mb.method.descriptor) != "V") continue;
            const std::string arg0Cls = DescriptorInternalName(args[0]);
            const auto* a0 = idx.PrimaryClass(arg0Cls);
            if (a0 == nullptr || !idx.InheritsFrom(a0->klassVa, map.entityPlayerName)) continue;

            const auto& ins = mb.insns;
            std::vector<std::size_t> rotIdx;
            bool has180 = false;
            for (std::size_t i = 0; i < ins.size(); ++i) {
                if ((ins[i].stdOp == 0x12 || ins[i].stdOp == 0x13) && std::fabs(ins[i].floatVal - 180.0f) < 0.001f) {
                    has180 = true;
                }
                if (ins[i].stdOp == 0xB8 && ins[i].memberRef.owner == stack && ins[i].memberRef.descriptor == "(FFFF)V") {
                    rotIdx.push_back(i);
                }
            }
            if (!has180 || rotIdx.size() != 2) continue;

            auto isAxis = [&](std::size_t callIdx, int ex, int ey, int ez) {
                if (callIdx < 3) return false;
                auto fcVal = [&](const DecodedInsn& d) -> int {
                    if (d.stdOp == 0x0B) return 0; // fconst_0
                    if (d.stdOp == 0x0C) return 1; // fconst_1
                    if ((d.stdOp == 0x12 || d.stdOp == 0x13) && std::fabs(d.floatVal - 0.0f) < 1e-4f) return 0;
                    if ((d.stdOp == 0x12 || d.stdOp == 0x13) && std::fabs(d.floatVal - 1.0f) < 1e-4f) return 1;
                    return -1;
                };
                return fcVal(ins[callIdx - 3]) == ex && fcVal(ins[callIdx - 2]) == ey && fcVal(ins[callIdx - 1]) == ez;
            };
            if (!isAxis(rotIdx[0], 1, 0, 0) || !isAxis(rotIdx[1], 0, 1, 0)) continue;

            auto gettersBetween = [&](std::size_t lo, std::size_t hi) {
                std::vector<CpMemberRef> gs;
                for (std::size_t i = lo; i < hi; ++i) {
                    if (ins[i].stdOp == 0xB6 && ins[i].memberRef.descriptor == "()F") {
                        gs.push_back(ins[i].memberRef);
                    }
                }
                return gs;
            };
            const auto pCalls = gettersBetween(0, rotIdx[0]);
            const auto yCalls = gettersBetween(rotIdx[0] + 1, rotIdx[1]);
            if (pCalls.size() == 3 && pCalls[0].name == pCalls[2].name && yCalls.size() == 2) {
                auto regRot = [&](const char* keyMethod, const char* keyField, const CpMemberRef& ref,
                                  ResolvedFieldRef& fallback, RotChannelInfo& chan) {
                    std::uintptr_t declVa = 0;
                    std::string declName;
                    for (std::uintptr_t cva : idx.Jvm().SuperChain(a0->klassVa)) {
                        if (idx.FindMethod(cva, ref.name, ref.descriptor) != nullptr) {
                            declVa = cva;
                            declName = idx.Jvm().ReadKlassName(cva);
                            break;
                        }
                    }
                    if (declVa == 0) return;
                    map.PutSdkClass("LivingBase", declName, declVa, 96, "static", "declares camera yaw/pitch getters");
                    if (map.livingBaseKlass == 0) { map.livingBaseKlass = declVa; map.livingBaseName = declName; }
                    const auto* gm = idx.FindMethod(declVa, ref.name, ref.descriptor);
                    map.PutSdkMethod(keyMethod, "LivingBase", declName, ref.name, ref.descriptor,
                                     gm ? gm->method.flags : 0, gm ? gm->method.methodVa : 0, gm ? gm->method.nmethodVa : 0,
                                     gm ? gm->method.codeSpan : 0, 96, "static", "camera rotation getter");
                    if (gm != nullptr && gm->method.IsCompiled() && gm->method.fromCompiledEntry != 0) {
                        chan.getterCompiledEntry = gm->method.fromCompiledEntry;
                    }
                    const auto fc = ResolveFieldReturnedByMethod(idx, declVa, ref.name, ref.descriptor);
                    RecordSdkFieldChain(map, keyField, "LivingBase", declName, fc, 96, "static", "returned by LivingBase getter");
                    if (fc.ok) {
                        chan.viaHolder = fc.viaHolder;
                        chan.holderFieldOffset = fc.holderFieldOffset;
                        chan.innerFieldOffset = fc.offset;
                        chan.hasCipher = !fc.cipherDesc.empty();
                        chan.cipherFieldOffset = fc.cipherFieldOffset;
                        chan.cipherOwnerClass = fc.cipherRef.owner;
                        chan.cipherMethodName = fc.cipherRef.name;
                        chan.cipherMethodDesc = fc.cipherRef.descriptor;
                        chan.hasCipherKeyArg = fc.hasCipherCallKey || fc.hasSwitchKey;
                        chan.cipherKeyArg = fc.hasCipherCallKey ? fc.cipherCallKey : fc.switchKey;
                        if (chan.hasCipher && fc.cipherRef.valid) {
                            const auto* ifaceCls = idx.PrimaryClass(fc.cipherRef.owner);
                            std::vector<std::uintptr_t> codecImpls;
                            std::unordered_set<std::uintptr_t> seenCodec;
                            auto addCands = [&](const std::vector<std::uintptr_t>& v) {
                                for (std::uintptr_t x : v) {
                                    if ((ifaceCls == nullptr || x != ifaceCls->klassVa) && seenCodec.insert(x).second) {
                                        codecImpls.push_back(x);
                                    }
                                }
                            };
                            addCands(idx.ImplementersOf(fc.cipherRef.owner));
                            addCands(idx.SubclassesRecursive(fc.cipherRef.owner));
                            auto addUsersAndSubs = [&](const std::vector<std::uintptr_t>& users) {
                                addCands(users);
                                for (std::uintptr_t rva : users) {
                                    const std::string rName = idx.Jvm().ReadKlassName(rva);
                                    if (!rName.empty()) addCands(idx.SubclassesRecursive(rName));
                                }
                            };
                            addUsersAndSubs(idx.ClassesReferencingClass(fc.cipherRef.owner));
                            addUsersAndSubs(idx.ClassesWithString(fc.cipherRef.owner));
                            if (ifaceCls != nullptr && codecImpls.empty()) codecImpls.push_back(ifaceCls->klassVa);

                            const std::int32_t keyArg = chan.hasCipherKeyArg ? chan.cipherKeyArg : 0;
                            chan.floatCandidatePrograms.clear();
                            for (std::uintptr_t implVa : codecImpls) {
                                const auto* cm = idx.FindMethod(implVa, fc.cipherRef.name, fc.cipherRef.descriptor);
                                if (cm == nullptr || cm->insns.empty()) continue;
                                const std::string implClsName = idx.Jvm().ReadKlassName(implVa);
                                CodecProgram prog{};
                                if (BytecodeDecoder::CompileCodecProgram(cm->insns, 'F', keyArg, cm->method.IsStatic(), prog)) {
                                    chan.floatCandidatePrograms.emplace_back(implClsName, prog);
                                    if (!chan.floatProgram.valid && codecImpls.size() == 1) {
                                        chan.floatProgram = prog;
                                    }
                                }
                                if (chan.floatDecodeOps.empty()) {
                                    std::vector<CodecAluStep> fSteps;
                                    if (BytecodeDecoder::ExtractFloatCipherSteps(cm->insns, keyArg, fSteps)) {
                                        for (const auto& st : fSteps) {
                                            AluOp ao{};
                                            ao.imm = (st.kind == CodecAluStep::Kind::Rol || st.kind == CodecAluStep::Kind::Ror) ? st.rot : st.imm;
                                            switch (st.kind) {
                                            case CodecAluStep::Kind::Add: ao.kind = AluOp::Kind::AddImm; break;
                                            case CodecAluStep::Kind::Sub: ao.kind = AluOp::Kind::SubImm; break;
                                            case CodecAluStep::Kind::Xor: ao.kind = AluOp::Kind::XorImm; break;
                                            case CodecAluStep::Kind::Rol: ao.kind = AluOp::Kind::RolImm; break;
                                            case CodecAluStep::Kind::Ror: ao.kind = AluOp::Kind::RorImm; break;
                                            }
                                            chan.floatDecodeOps.push_back(ao);
                                        }
                                    }
                                }
                            }
                        }
                        if (fallback.offset == 0) {
                            const std::string symName = fc.viaHolder ? (fc.holderFieldName + "." + fc.fieldName) : fc.fieldName;
                            fallback = ResolvedFieldRef{ symName, "F", fc.offset, false, 0 };
                        }
                    }
                };
                regRot("LivingBase.getPitch",     "LivingBase.pitch",     pCalls[1], map.telemetry.pitchField,     map.telemetry.pitchChan);
                regRot("LivingBase.getPrevPitch", "LivingBase.prevPitch", pCalls[0], map.telemetry.prevPitchField, map.telemetry.prevPitchChan);
                regRot("LivingBase.getYaw",       "LivingBase.yaw",       yCalls[1], map.telemetry.yawField,       map.telemetry.yawChan);
                regRot("LivingBase.getPrevYaw",   "LivingBase.prevYaw",   yCalls[0], map.telemetry.prevYawField,   map.telemetry.prevYawChan);
                return;
            }
        }
    }
    (void)cands;
}

void ResolveVisibilityStatic(StaticIndex& idx, StalzoneResolvedMap& map) {
    if (map.worldName.empty() || map.entityName.empty()) return;

    for (std::uintptr_t kva : idx.ClassesReferencingClass(map.worldName)) {
        const auto* cp = idx.Jvm().ReadConstantPoolData(kva);
        if (cp == nullptr) continue;
        bool hasSeekOnly = false;
        for (const auto& [_, mr] : cp->memberRefs) {
            if (!mr.isMethod && mr.name == "SEEK_ONLY") { hasSeekOnly = true; break; }
        }
        if (!hasSeekOnly) continue;

        for (const auto& mb : idx.MethodsOf(kva)) {
            if (!mb.method.IsStatic()) continue;
            const auto args = ArgDescriptorsOf(mb.method.descriptor);
            if (args.size() != 9 || ReturnDescriptorOf(mb.method.descriptor) != "Z") continue;
            if (args[0] != "L" + map.worldName + ";" || args[7] != "L" + map.entityName + ";") continue;
            bool sixDoubles = true;
            for (int a = 1; a <= 6; ++a) if (args[a] != "D") sixDoubles = false;
            if (!sixDoubles) continue;

            int newVecCount = 0;
            bool seekInMethod = false;
            std::string vecName;
            std::vector<CpMemberRef> worldCalls;
            for (const auto& ins : mb.insns) {
                if (ins.stdOp == 0xBB && !ins.typeName.empty()) {
                    vecName = ins.typeName;
                    ++newVecCount;
                } else if (ins.stdOp == 0xB2 && ins.memberRef.name == "SEEK_ONLY") {
                    seekInMethod = true;
                } else if (ins.stdOp == 0xB6 && ins.memberRef.owner == map.worldName) {
                    const auto wArgs = ArgDescriptorsOf(ins.memberRef.descriptor);
                    if (wArgs.size() == 6 && wArgs[2] == "Z" && wArgs[3] == "Z" && wArgs[4] == args[8]) {
                        worldCalls.push_back(ins.memberRef);
                    }
                }
            }
            if (!seekInMethod || newVecCount != 2 || worldCalls.size() != 1) continue;

            const std::string rayClsName = idx.Jvm().ReadKlassName(kva);
            map.PutSdkClass("Raycast", rayClsName, kva, 97, "static", "point trace with SEEK_ONLY & World.rayTraceBlocks");
            map.PutSdkMethod("Raycast.hasLineOfSightFiltered", "Raycast", rayClsName, mb.method.name, mb.method.descriptor,
                             mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 97, "static", "filtered LOS");

            if (!vecName.empty()) {
                if (const auto* vc = idx.PrimaryClass(vecName)) {
                    map.PutSdkClass("Vector3d", vecName, vc->klassVa, 95, "static", "3D double vector allocated by Raycast");
                }
            }

            const auto& blkCall = worldCalls[0];
            const std::string hitName = DescriptorInternalName(ReturnDescriptorOf(blkCall.descriptor));
            if (const auto* hc = idx.PrimaryClass(hitName)) {
                map.PutSdkClass("BlockRayHit", hitName, hc->klassVa, 95, "static", "return type of World.rayTraceBlocksFiltered");
            }
            if (const auto* wm = idx.FindMethod(map.worldKlass, blkCall.name, blkCall.descriptor)) {
                map.PutSdkMethod("World.rayTraceBlocksFiltered", "World", map.worldName, wm->method.name, wm->method.descriptor,
                                 wm->method.flags, wm->method.methodVa, wm->method.nmethodVa, wm->method.codeSpan, 95, "static", "filtered block raycast");
            }

            // World.rayTraceBlocks(Vector3d, Vector3d, Z, Z) -> BlockRayHit
            if (!vecName.empty() && !hitName.empty()) {
                const std::string blkDesc = "(L" + vecName + ";L" + vecName + ";ZZ)L" + hitName + ";";
                for (const auto& wm : idx.MethodsOf(map.worldKlass)) {
                    if (!wm.method.IsStatic() && wm.method.descriptor == blkDesc) {
                        map.PutSdkMethod("World.rayTraceBlocks", "World", map.worldName, wm.method.name, wm.method.descriptor,
                                         wm.method.flags, wm.method.methodVa, wm.method.nmethodVa, wm.method.codeSpan, 95, "static", "unfiltered block raycast");
                        break;
                    }
                }
            }

            // Raycast.hasLineOfSight (drop last arg) & Raycast.canSeeEntity (Entity, EntityBase)Z
            std::string simpleDesc = "(";
            for (std::size_t a = 0; a + 1 < args.size(); ++a) simpleDesc += args[a];
            simpleDesc += ")Z";
            for (const auto& rm : idx.MethodsOf(kva)) {
                if (rm.method.IsStatic() && rm.method.descriptor == simpleDesc) {
                    map.PutSdkMethod("Raycast.hasLineOfSight", "Raycast", rayClsName, rm.method.name, rm.method.descriptor,
                                     rm.method.flags, rm.method.methodVa, rm.method.nmethodVa, rm.method.codeSpan, 95, "static", "default LOS");
                }
            }

            if (map.sdkClasses.count("EntityBase")) {
                const std::string eBaseName = map.sdkClasses["EntityBase"].className;
                const std::string canSeeDesc = "(L" + map.entityName + ";L" + eBaseName + ";)Z";
                for (const auto& rm : idx.MethodsOf(kva)) {
                    if (rm.method.IsStatic() && rm.method.descriptor == canSeeDesc) {
                        map.PutSdkMethod("Raycast.canSeeEntity", "Raycast", rayClsName, rm.method.name, rm.method.descriptor,
                                         rm.method.flags, rm.method.methodVa, rm.method.nmethodVa, rm.method.codeSpan, 96, "static", "eye-to-eye trace");
                        for (const auto& ins : rm.insns) {
                            if (ins.stdOp == 0xB6 && ins.memberRef.owner == map.entityName &&
                                ins.memberRef.descriptor == "()L" + map.worldName + ";") {
                                const auto* gm = idx.FindMethod(map.entityKlass, ins.memberRef.name, ins.memberRef.descriptor);
                                map.PutSdkMethod("Entity.getWorld", "Entity", map.entityName, ins.memberRef.name, ins.memberRef.descriptor,
                                                 gm ? gm->method.flags : 0, gm ? gm->method.methodVa : 0, gm ? gm->method.nmethodVa : 0,
                                                 gm ? gm->method.codeSpan : 0, 94, "static", "used by Raycast.canSeeEntity");
                            } else if (ins.stdOp == 0xB6 && !map.livingBaseName.empty() &&
                                       ins.memberRef.owner == map.livingBaseName && ins.memberRef.descriptor == "()F") {
                                const auto* gm = idx.FindMethod(map.livingBaseKlass, ins.memberRef.name, ins.memberRef.descriptor);
                                map.PutSdkMethod("LivingBase.getEyeHeight", "LivingBase", map.livingBaseName, ins.memberRef.name, ins.memberRef.descriptor,
                                                 gm ? gm->method.flags : 0, gm ? gm->method.methodVa : 0, gm ? gm->method.nmethodVa : 0,
                                                 gm ? gm->method.codeSpan : 0, 94, "static", "eye-height endpoint offset");
                            }
                        }
                        if (map.livingEntityKlass != 0) {
                            const std::string leDesc = "(L" + eBaseName + ";)Z";
                            for (const auto& lm : idx.MethodsOf(map.livingEntityKlass)) {
                                if (!lm.method.IsStatic() && lm.method.descriptor == leDesc) {
                                    for (const auto& li : lm.insns) {
                                        if (li.stdOp == 0xB8 && li.memberRef.owner == rayClsName && li.memberRef.name == rm.method.name) {
                                            map.PutSdkMethod("LivingEntity.canSeeEntity", "LivingEntity", map.livingEntityName,
                                                             lm.method.name, lm.method.descriptor, lm.method.flags, lm.method.methodVa,
                                                             lm.method.nmethodVa, lm.method.codeSpan, 95, "static", "delegates to Raycast.canSeeEntity");
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        break;
                    }
                }
            }
            return;
        }
    }
}

void ResolveAffiliationStatic(StaticIndex& idx, StalzoneResolvedMap& map) {
    if (map.entityPlayerName.empty()) return;
    const std::string ppDesc = "(L" + map.entityPlayerName + ";L" + map.entityPlayerName + ";)Z";

    // Party
    for (std::uintptr_t kva : idx.ClassesWithString("party")) {
        const std::string kn = idx.Jvm().ReadKlassName(kva);
        for (const auto& mb : idx.MethodsOf(kva)) {
            if (mb.method.IsStatic() && mb.method.descriptor == ppDesc) {
                map.PutSdkClass("PlayerPartyComponent", kn, kva, 94, "static", "\"party\" + static (Player, Player)Z");
                map.PutSdkMethod("PlayerPartyComponent.isSameParty", "PlayerPartyComponent", kn, mb.method.name, mb.method.descriptor,
                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 94, "static", "party pair check");
                for (const auto& ins : mb.insns) {
                    if (ins.stdOp == 0xB4 && map.sdkClasses.count("DataEntry") &&
                        DescriptorInternalName(ins.memberRef.descriptor) == map.sdkClasses["DataEntry"].className) {
                        if (const auto* f = LookupDeclaredField(idx, kva, ins.memberRef.name, ins.memberRef.descriptor)) {
                            map.PutSdkField("PlayerPartyComponent.idEntry", "PlayerPartyComponent", kn, f->name, f->descriptor, f->offset, false,
                                            94, "static", "DataEntry<Long> read by isSameParty");
                        }
                    }
                }
                break;
            }
        }
        for (const auto& mb : idx.MethodsOf(kva)) {
            if (mb.method.IsStatic() && mb.method.descriptor == "(Ljava/lang/Long;Ljava/lang/Long;)Z") {
                map.PutSdkMethod("PlayerPartyComponent.areSamePartyIds", "PlayerPartyComponent", kn, mb.method.name, mb.method.descriptor,
                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 92, "static", "Long party id compare");
            } else if (mb.method.IsStatic() && mb.method.descriptor == "(L" + map.entityPlayerName + ";)L" + kn + ";") {
                map.PutSdkMethod("PlayerPartyComponent.get", "PlayerPartyComponent", kn, mb.method.name, mb.method.descriptor,
                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 92, "static", "party lookup");
            }
        }
    }

    // Alliance handler
    for (std::uintptr_t kva : idx.ClassesWithString("alliance_handler")) {
        const std::string kn = idx.Jvm().ReadKlassName(kva);
        for (const auto& mb : idx.MethodsOf(kva)) {
            if (mb.method.IsStatic() && mb.method.descriptor == "(L" + map.entityPlayerName + ";)L" + kn + ";") {
                map.PutSdkClass("PlayerAllianceComponent", kn, kva, 95, "static", "\"alliance_handler\" component");
                map.PutSdkMethod("PlayerAllianceComponent.get", "PlayerAllianceComponent", kn, mb.method.name, mb.method.descriptor,
                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 95, "static", "alliance lookup");
            } else if (mb.method.IsStatic() && mb.method.descriptor == ppDesc) {
                map.PutSdkMethod("PlayerAllianceComponent.hasSameAlliance", "PlayerAllianceComponent", kn, mb.method.name, mb.method.descriptor,
                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 94, "static", "alliance pair check");
            } else if (!mb.method.IsStatic() && mb.method.descriptor == "()Ljava/lang/String;") {
                for (const auto& ins : mb.insns) {
                    if ((ins.stdOp == 0x12 || ins.stdOp == 0x13) && ins.stringVal == "stalkers") {
                        map.PutSdkMethod("PlayerAllianceComponent.getId", "PlayerAllianceComponent", kn, mb.method.name, mb.method.descriptor,
                                         mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 94, "static", "stalkers fallback");
                        break;
                    }
                }
            }
        }
        if (map.sdkMethods.count("PlayerAllianceComponent.getId")) {
            const auto& gid = map.sdkMethods["PlayerAllianceComponent.getId"];
            for (const auto& mb : idx.MethodsOf(kva)) {
                if (!mb.method.IsStatic() && ArgDescriptorsOf(mb.method.descriptor).empty()) {
                    const std::string retCls = DescriptorInternalName(ReturnDescriptorOf(mb.method.descriptor));
                    if (retCls.empty() || retCls == "java/lang/String") continue;
                    bool callsGid = false;
                    for (const auto& ins : mb.insns) {
                        if (ins.stdOp == 0xB6 && ins.memberRef.owner == kn && ins.memberRef.name == gid.name) { callsGid = true; break; }
                    }
                    if (callsGid) {
                        if (const auto* ac = idx.PrimaryClass(retCls)) {
                            map.PutSdkClass("Alliance", retCls, ac->klassVa, 94, "static", "returned by PlayerAllianceComponent.getAlliance");
                            map.PutSdkMethod("PlayerAllianceComponent.getAlliance", "PlayerAllianceComponent", kn, mb.method.name, mb.method.descriptor,
                                             mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 94, "static", "alliance resolver");
                            for (const auto& am : idx.MethodsOf(ac->klassVa)) {
                                if (am.method.name == "<init>") {
                                    const auto iArgs = ArgDescriptorsOf(am.method.descriptor);
                                    if (iArgs.size() >= 2 && iArgs[0] == "I" && iArgs[1] == "Ljava/lang/String;") {
                                        for (std::size_t k = 0; k + 2 < am.insns.size(); ++k) {
                                            if (am.insns[k].isLocalLoad && am.insns[k].intVal == 0 &&
                                                am.insns[k + 1].isLocalLoad && am.insns[k + 1].intVal == 2 &&
                                                am.insns[k + 2].stdOp == 0xB5 && am.insns[k + 2].memberRef.owner == retCls &&
                                                am.insns[k + 2].memberRef.descriptor == "Ljava/lang/String;") {
                                                if (const auto* f = LookupDeclaredField(idx, ac->klassVa, am.insns[k + 2].memberRef.name, "Ljava/lang/String;")) {
                                                    map.PutSdkField("Alliance.id", "Alliance", retCls, f->name, f->descriptor, f->offset, false,
                                                                    94, "static", "String arg 2 stored by Alliance.<init>");
                                                }
                                            }
                                        }
                                    }
                                } else if (!am.method.IsStatic() && am.method.descriptor == "()I") {
                                    const auto fc = ResolveFieldReturnedByMethod(idx, ac->klassVa, am.method.name, am.method.descriptor);
                                    if (fc.ok && !map.sdkFields.count("Alliance.color")) {
                                        RecordSdkFieldChain(map, "Alliance.color", "Alliance", retCls, fc, 88, "static", "int getter on Alliance");
                                    }
                                } else {
                                    bool hasDisplayAnchor = false;
                                    for (const auto& ai : am.insns) {
                                        if ((ai.stdOp == 0x12 || ai.stdOp == 0x13) && ai.stringVal.find("stalker.alliance.name.") != std::string::npos) {
                                            hasDisplayAnchor = true;
                                            break;
                                        }
                                    }
                                    if (hasDisplayAnchor) {
                                        map.PutSdkMethod("Alliance.getDisplayName", "Alliance", retCls, am.method.name, am.method.descriptor,
                                                         am.method.flags, am.method.methodVa, am.method.nmethodVa, am.method.codeSpan,
                                                         94, "static", "localized alliance display name");
                                    }
                                }
                                const auto aArgs = ArgDescriptorsOf(am.method.descriptor);
                                const std::string aRet = DescriptorInternalName(ReturnDescriptorOf(am.method.descriptor));
                                if (!am.method.IsStatic() && aArgs.size() == 1 && aArgs[0] == "L" + retCls + ";" && !aRet.empty()) {
                                    if (const auto* rel = idx.PrimaryClass(aRet)) {
                                        map.PutSdkClass("AllianceRelation", aRet, rel->klassVa, 94, "static", "FRIENDLY/HOSTILE relation enum");
                                        map.PutSdkMethod("Alliance.getRelation", "Alliance", retCls, am.method.name, am.method.descriptor,
                                                         am.method.flags, am.method.methodVa, am.method.nmethodVa, am.method.codeSpan, 94, "static", "relation compare");
                                        const std::string relPlrDesc = "(L" + map.entityPlayerName + ";)L" + aRet + ";";
                                        for (const auto& am2 : idx.MethodsOf(ac->klassVa)) {
                                            if (!am2.method.IsStatic() && am2.method.descriptor == relPlrDesc) {
                                                map.PutSdkMethod("Alliance.getRelationToPlayer", "Alliance", retCls, am2.method.name, am2.method.descriptor,
                                                                 am2.method.flags, am2.method.methodVa, am2.method.nmethodVa, am2.method.codeSpan,
                                                                 93, "static", "relation to EntityPlayer");
                                            }
                                        }
                                        const std::string btwDesc = "(L" + map.entityPlayerName + ";L" + map.entityPlayerName + ";)L" + aRet + ";";
                                        for (const auto& rm : idx.MethodsOf(rel->klassVa)) {
                                            if (rm.method.IsStatic() && rm.method.descriptor == btwDesc) {
                                                map.PutSdkMethod("AllianceRelation.betweenPlayers", "AllianceRelation", aRet, rm.method.name, rm.method.descriptor,
                                                                 rm.method.flags, rm.method.methodVa, rm.method.nmethodVa, rm.method.codeSpan,
                                                                 94, "static", "static player-vs-player relation");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // NpcFactionDefinition & Npc.factionInfo
    std::string defName;
    for (auto c1 = idx.ClassesWithString("parentAllianceId"); !c1.empty();) {
        auto c2 = idx.ClassesWithString("AttackFactions");
        auto c3 = idx.ClassesWithString("DefaultPoints");
        std::unordered_set<std::uintptr_t> s2(c2.begin(), c2.end()), s3(c3.begin(), c3.end());
        for (std::uintptr_t kva : c1) {
            if (!s2.count(kva) || !s3.count(kva)) continue;
            defName = idx.Jvm().ReadKlassName(kva);
            map.PutSdkClass("NpcFactionDefinition", defName, kva, 96, "static", "parentAllianceId + AttackFactions + DefaultPoints");
            break;
        }
        break;
    }

    if (!defName.empty()) {
        for (std::uintptr_t nva : idx.ClassesWithString("NPCDialogOptions")) {
            const auto& nms = idx.MethodsOf(nva);
            const std::string npcName = idx.Jvm().ReadKlassName(nva);
            for (const auto& mb : nms) {
                const auto args = ArgDescriptorsOf(mb.method.descriptor);
                const std::string infoCls = DescriptorInternalName(ReturnDescriptorOf(mb.method.descriptor));
                if (!mb.method.IsStatic() && args.size() == 1 && args[0] == "L" + defName + ";" && !infoCls.empty()) {
                    if (const auto* ic = idx.PrimaryClass(infoCls)) {
                        map.PutSdkClass("NpcFactionInfo", infoCls, ic->klassVa, 95, "static", "faction info copied from NpcFactionDefinition");
                        for (const auto& im : idx.MethodsOf(nva)) {
                            if (!im.method.IsStatic() && im.method.descriptor == "()L" + infoCls + ";") {
                                map.PutSdkMethod("Npc.getFactionInfo", "Npc", npcName, im.method.name, im.method.descriptor,
                                                 im.method.flags, im.method.methodVa, im.method.nmethodVa, im.method.codeSpan, 95, "static", "()NpcFactionInfo");
                                const auto fc = ResolveFieldReturnedByMethod(idx, nva, im.method.name, im.method.descriptor);
                                RecordSdkFieldChain(map, "Npc.factionInfo", "Npc", npcName, fc, 95, "static", "synchronized NPC faction info");
                                break;
                            }
                        }
                        if (!map.entityPlayerName.empty()) {
                            const std::string epDesc = "(L" + map.entityPlayerName + ";)Z";
                            for (const auto& im : idx.MethodsOf(ic->klassVa)) {
                                if (!im.method.IsStatic() && im.method.descriptor == epDesc) {
                                    map.PutSdkMethod("NpcFactionInfo.isFriendlyTo", "NpcFactionInfo", infoCls, im.method.name, im.method.descriptor,
                                                     im.method.flags, im.method.methodVa, im.method.nmethodVa, im.method.codeSpan, 93, "static", "(EntityPlayer)Z");
                                } else if (!im.method.IsStatic() && ArgDescriptorsOf(im.method.descriptor).empty()) {
                                    const std::string dispCls = DescriptorInternalName(ReturnDescriptorOf(im.method.descriptor));
                                    if (!dispCls.empty()) {
                                        if (const auto* dc = idx.PrimaryClass(dispCls)) {
                                            int hits = 0;
                                            for (const auto& df : idx.FieldsOf(dc->klassVa)) {
                                                if (df.name == "FRIENDLY" || df.name == "AGGRESSIVE" || df.name == "DEFAULT") ++hits;
                                            }
                                            if (hits == 3) {
                                                map.PutSdkClass("NpcFactionDisposition", dispCls, dc->klassVa, 95, "static", "FRIENDLY/AGGRESSIVE/DEFAULT enum");
                                                map.PutSdkMethod("NpcFactionInfo.getLocalDisposition", "NpcFactionInfo", infoCls, im.method.name, im.method.descriptor,
                                                                 im.method.flags, im.method.methodVa, im.method.nmethodVa, im.method.codeSpan,
                                                                 94, "static", "client-local faction disposition");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    break;
                }
            }
            break;
        }
    }
}

void ResolveSkeletonAndBonesStatic(StaticIndex& idx, StalzoneResolvedMap& map) {
    // SkeletonState
    std::uintptr_t stateVa = 0;
    std::string stateName;
    for (std::uintptr_t kva : idx.ClassesWithString("Can not copy skeleton state from state with different number of bones!")) {
        stateVa = kva;
        stateName = idx.Jvm().ReadKlassName(kva);
        map.PutSdkClass("SkeletonState", stateName, kva, 98, "static", "skeleton state copy validation message");
        break;
    }

    // AnimationContext
    std::uintptr_t animCtxVa = 0;
    std::string animCtxName;
    for (std::uintptr_t kva : idx.ClassesWithString("Tried to create animation context with null skeleton, model: ")) {
        animCtxVa = kva;
        animCtxName = idx.Jvm().ReadKlassName(kva);
        map.PutSdkClass("AnimationContext", animCtxName, kva, 98, "static", "animation context null skeleton message");
        break;
    }

    if (stateVa != 0) {
        std::string vec3Name, quatName;
        for (const auto& f : idx.FieldsOf(stateVa)) {
            if (!f.IsStatic() && f.descriptor.rfind("[L", 0) == 0 && f.descriptor.back() == ';') {
                const std::string elem = f.descriptor.substr(2, f.descriptor.size() - 3);
                if (const auto* ec = idx.PrimaryClass(elem)) {
                    int fCnt = 0;
                    for (const auto& ef : idx.FieldsOf(ec->klassVa)) if (!ef.IsStatic() && ef.descriptor == "F") ++fCnt;
                    if (fCnt == 3) {
                        vec3Name = elem;
                        map.PutSdkClass("Vector3f", elem, ec->klassVa, 96, "static", "3-float SkeletonState array element");
                        map.PutSdkField("SkeletonState.positions", "SkeletonState", stateName, f.name, f.descriptor, f.offset, false, 96, "static", "positions array");
                    } else if (fCnt == 4) {
                        quatName = elem;
                        map.PutSdkClass("Quaternionf", elem, ec->klassVa, 96, "static", "4-float SkeletonState array element");
                        map.PutSdkField("SkeletonState.rotations", "SkeletonState", stateName, f.name, f.descriptor, f.offset, false, 96, "static", "rotations array");
                    }
                }
            }
        }

        // Vector3f.x/y/z & Quaternionf.x/y/z/w from (FFF)V / (FFFF)V constructors
        auto mapVecComps = [&](const char* key, const std::string& clsName, std::initializer_list<const char*> axes) {
            const auto* vc = idx.PrimaryClass(clsName);
            if (vc == nullptr) return;
            std::string desc = "(";
            for (std::size_t k = 0; k < axes.size(); ++k) desc += "F";
            desc += ")V";
            if (const auto* ctor = idx.FindMethod(vc->klassVa, "<init>", desc)) {
                std::size_t axIdx = 0;
                for (const char* ax : axes) {
                    const int slot = static_cast<int>(axIdx + 1);
                    for (std::size_t i = 0; i + 2 < ctor->insns.size(); ++i) {
                        if (ctor->insns[i].isLocalLoad && ctor->insns[i].intVal == 0 &&
                            ctor->insns[i + 1].isLocalLoad && ctor->insns[i + 1].intVal == slot &&
                            ctor->insns[i + 2].stdOp == 0xB5 && ctor->insns[i + 2].memberRef.owner == clsName &&
                            ctor->insns[i + 2].memberRef.descriptor == "F") {
                            if (const auto* jf = LookupDeclaredField(idx, vc->klassVa, ctor->insns[i + 2].memberRef.name, "F")) {
                                map.PutSdkField(std::string(key) + "." + ax, key, clsName, jf->name, "F", jf->offset, false,
                                                96, "static", "constructor component store");
                                break;
                            }
                        }
                    }
                    ++axIdx;
                }
            }
        };
        if (!vec3Name.empty()) mapVecComps("Vector3f", vec3Name, { "x", "y", "z" });
        if (!quatName.empty()) mapVecComps("Quaternionf", quatName, { "x", "y", "z", "w" });

        // SkeletonState.getBoneCount / getX / getY / getZ
        for (const auto& mb : idx.MethodsOf(stateVa)) {
            if (mb.method.IsStatic()) continue;
            if (mb.method.descriptor == "()I") {
                for (const auto& ins : mb.insns) {
                    if (ins.stdOp == 0xBE) { // arraylength
                        map.PutSdkMethod("SkeletonState.getBoneCount", "SkeletonState", stateName, mb.method.name, mb.method.descriptor,
                                         mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 95, "static", "arraylength on positions");
                        break;
                    }
                }
            } else if (mb.method.descriptor == "(I)F") {
                for (const auto& ins : mb.insns) {
                    if (ins.stdOp == 0xB4 && ins.memberRef.owner == vec3Name && ins.memberRef.descriptor == "F") {
                        for (const char* ax : { "x", "y", "z" }) {
                            const std::string fk = std::string("Vector3f.") + ax;
                            if (map.sdkFields.count(fk) && map.sdkFields[fk].name == ins.memberRef.name) {
                                const std::string mkey = std::string("SkeletonState.get") + static_cast<char>(std::toupper(ax[0]));
                                map.PutSdkMethod(mkey, "SkeletonState", stateName, mb.method.name, mb.method.descriptor,
                                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 95, "static", "reads Vector3f component");
                            }
                        }
                    }
                }
            }
        }
    }

    // Skeleton + Bone from AnimationContext field
    std::uintptr_t skeletonVa = 0;
    std::string skeletonName;
    if (animCtxVa != 0) {
        for (const auto& f : idx.FieldsOf(animCtxVa)) {
            if (f.IsStatic() || f.descriptor.front() != 'L') continue;
            const std::string cand = DescriptorInternalName(f.descriptor);
            const auto* cc = idx.PrimaryClass(cand);
            if (cc == nullptr) continue;
            for (const auto& mb : idx.MethodsOf(cc->klassVa)) {
                const auto args = ArgDescriptorsOf(mb.method.descriptor);
                if (mb.method.name == "<init>" && args.size() == 3 &&
                    args[0].rfind("[L", 0) == 0 && args[0] == args[1] && args[2] == "Ljava/util/List;") {
                    skeletonVa = cc->klassVa;
                    skeletonName = cand;
                    map.PutSdkClass("Skeleton", skeletonName, skeletonVa, 97, "static", "AnimationContext field owning (Bone[], Bone[], List)<init>");
                    const std::string boneName = args[0].substr(2, args[0].size() - 3);
                    if (const auto* bc = idx.PrimaryClass(boneName)) {
                        map.PutSdkClass("Bone", boneName, bc->klassVa, 97, "static", "Skeleton constructor array element");
                        for (const auto& bf : idx.FieldsOf(bc->klassVa)) {
                            if (bf.IsStatic()) continue;
                            if (bf.descriptor == "Ljava/lang/String;") map.PutSdkField("Bone.name", "Bone", boneName, bf.name, bf.descriptor, bf.offset, false, 90, "static", "unique String field");
                            else if (bf.descriptor == "I") map.PutSdkField("Bone.index", "Bone", boneName, bf.name, bf.descriptor, bf.offset, false, 90, "static", "unique int field");
                            else if (bf.descriptor == "L" + boneName + ";") map.PutSdkField("Bone.parent", "Bone", boneName, bf.name, bf.descriptor, bf.offset, false, 90, "static", "unique Bone field");
                            else if (bf.descriptor == "Ljava/util/List;") map.PutSdkField("Bone.children", "Bone", boneName, bf.name, bf.descriptor, bf.offset, false, 90, "static", "unique List field");
                        }
                    }
                    if (!skeletonName.empty()) {
                        for (const auto& af : idx.FieldsOf(animCtxVa)) {
                            if (!af.IsStatic() && af.descriptor == "L" + skeletonName + ";") {
                                map.PutSdkField("AnimationContext.skeleton", "AnimationContext", animCtxName, af.name, af.descriptor, af.offset, false,
                                                96, "static", "Skeleton field on AnimationContext");
                            } else if (!af.IsStatic() && !stateName.empty() && af.descriptor == "L" + stateName + ";") {
                                map.PutSdkField("AnimationContext.skeletonState", "AnimationContext", animCtxName, af.name, af.descriptor, af.offset, false,
                                                96, "static", "SkeletonState field on AnimationContext");
                            }
                        }
                    }
                    if (!stateName.empty()) {
                        for (const auto& sf : idx.FieldsOf(skeletonVa)) {
                            if (!sf.IsStatic() && sf.descriptor == "L" + stateName + ";") {
                                map.PutSdkField("Skeleton.defaultPose", "Skeleton", skeletonName, sf.name, sf.descriptor, sf.offset, false, 90, "static", "SkeletonState field");
                            }
                        }
                    }
                    for (const auto& sm : idx.MethodsOf(skeletonVa)) {
                        if (!sm.method.IsStatic() && sm.method.descriptor == "(Ljava/lang/String;)L" + boneName + ";") {
                            map.PutSdkMethod("Skeleton.findBone", "Skeleton", skeletonName, sm.method.name, sm.method.descriptor,
                                             sm.method.flags, sm.method.methodVa, sm.method.nmethodVa, sm.method.codeSpan, 95, "static", "(String)Bone");
                        } else if (!sm.method.IsStatic() && sm.method.descriptor == "(I)L" + boneName + ";") {
                            map.PutSdkMethod("Skeleton.getBone", "Skeleton", skeletonName, sm.method.name, sm.method.descriptor,
                                             sm.method.flags, sm.method.methodVa, sm.method.nmethodVa, sm.method.codeSpan, 93, "static", "(I)Bone");
                        }
                    }
                    if (!stateName.empty()) {
                        for (std::uintptr_t iv : idx.ClassesReferencingClass(stateName)) {
                            const std::string iname = idx.Jvm().ReadKlassName(iv);
                            const auto impls = idx.ImplementersOf(iname);
                            if (std::find(impls.begin(), impls.end(), stateVa) == impls.end()) continue;
                            for (const auto& im : idx.MethodsOf(iv)) {
                                if (!im.method.IsStatic() && im.method.descriptor == "()L" + stateName + ";") {
                                    map.PutSdkClass("SkeletonPoseSource", iname, iv, 94, "static", "SkeletonState interface declaring ()SkeletonState");
                                    map.PutSdkMethod("SkeletonPoseSource.getPose", "SkeletonPoseSource", iname, im.method.name, im.method.descriptor,
                                                     im.method.flags, im.method.methodVa, im.method.nmethodVa, im.method.codeSpan, 94, "static", "()SkeletonState");
                                    break;
                                }
                            }
                        }
                    }
                    break;
                }
            }
            if (skeletonVa != 0) break;
        }
    }
}

void ResolveEntityBoneAndInterpolationStatic(StaticIndex& idx, StalzoneResolvedMap& map) {
    if (map.entityPlayerName.empty() || map.entityName.empty()) return;

    // PlayerAnimationLookup & PlayerAnimation & BodyModel & CharacterAnimationController
    for (std::uintptr_t kva : idx.ClassesWithString("character_anim")) {
        const std::string kn = idx.Jvm().ReadKlassName(kva);
        for (const auto& mb : idx.MethodsOf(kva)) {
            if (!mb.method.IsStatic() && mb.method.descriptor.rfind("(L" + map.entityPlayerName + ";)L", 0) == 0) {
                const std::string animName = DescriptorInternalName(ReturnDescriptorOf(mb.method.descriptor));
                const auto* ac = idx.PrimaryClass(animName);
                if (ac == nullptr) continue;
                map.PutSdkClass("PlayerAnimationLookup", kn, kva, 95, "static", "character_anim lookup");
                map.PutSdkClass("PlayerAnimation", animName, ac->klassVa, 95, "static", "returned by PlayerAnimationLookup");
                map.PutSdkMethod("PlayerAnimationLookup.getPlayerAnimation", "PlayerAnimationLookup", kn, mb.method.name, mb.method.descriptor,
                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 95, "static", "character_anim getter");
                const std::uintptr_t sup = idx.Jvm().ReadSuperKlass(ac->klassVa);
                if (sup != 0) {
                    const std::string sname = idx.Jvm().ReadKlassName(sup);
                    if (!sname.empty() && sname != "java/lang/Object") {
                        map.PutSdkClass("CharacterAnimation", sname, sup, 93, "static", "PlayerAnimation superclass");
                    }
                }
                break;
            }
        }
    }

    for (std::uintptr_t kva : idx.ClassesWithString("animationContextArmored")) {
        const std::string bmName = idx.Jvm().ReadKlassName(kva);
        map.PutSdkClass("BodyModel", bmName, kva, 96, "static", "\"animationContextArmored\" string");
        // Find isReady ()Z + getController ()L<Controller>; + CharacterAnimationController.getContext ()L<AnimationContext>;
        const std::string animCtxCls = map.sdkClasses.count("AnimationContext") ? map.sdkClasses["AnimationContext"].className : "";
        for (const auto& mb : idx.MethodsOf(kva)) {
            if (mb.method.IsStatic()) continue;
            std::string readyName, readyDesc, ctrlName, ctrlGetName, ctrlGetDesc, ctxGetName, ctxGetDesc;
            for (const auto& ins : mb.insns) {
                if (ins.stdOp == 0xB6 && ins.memberRef.owner == bmName && ins.memberRef.descriptor == "()Z" && readyName.empty()) {
                    readyName = ins.memberRef.name;
                    readyDesc = ins.memberRef.descriptor;
                } else if (ins.stdOp == 0xB6 && ins.memberRef.owner == bmName &&
                           ArgDescriptorsOf(ins.memberRef.descriptor).empty() &&
                           ReturnDescriptorOf(ins.memberRef.descriptor).rfind("L", 0) == 0 && ctrlGetName.empty()) {
                    ctrlGetName = ins.memberRef.name;
                    ctrlGetDesc = ins.memberRef.descriptor;
                    ctrlName = DescriptorInternalName(ReturnDescriptorOf(ctrlGetDesc));
                } else if ((ins.stdOp == 0xB6 || ins.stdOp == 0xB9) && !ctrlName.empty() &&
                           ins.memberRef.owner == ctrlName && !animCtxCls.empty() &&
                           ins.memberRef.descriptor == "()L" + animCtxCls + ";") {
                    ctxGetName = ins.memberRef.name;
                    ctxGetDesc = ins.memberRef.descriptor;
                }
            }
            if (!readyName.empty() && !ctrlName.empty() && !ctxGetName.empty()) {
                if (const auto* rm = idx.FindMethod(kva, readyName, readyDesc)) {
                    map.PutSdkMethod("BodyModel.isReady", "BodyModel", bmName, rm->method.name, rm->method.descriptor,
                                     rm->method.flags, rm->method.methodVa, rm->method.nmethodVa, rm->method.codeSpan,
                                     95, "static", "checked before controller access");
                }
                if (const auto* gm = idx.FindMethod(kva, ctrlGetName, ctrlGetDesc)) {
                    map.PutSdkMethod("BodyModel.getController", "BodyModel", bmName, gm->method.name, gm->method.descriptor,
                                     gm->method.flags, gm->method.methodVa, gm->method.nmethodVa, gm->method.codeSpan,
                                     95, "static", "controller getter");
                }
                if (const auto* cc = idx.PrimaryClass(ctrlName)) {
                    map.PutSdkClass("CharacterAnimationController", ctrlName, cc->klassVa, 95, "static", "controller returned by BodyModel.getController");
                    if (const auto* cm = idx.FindMethod(cc->klassVa, ctxGetName, ctxGetDesc)) {
                        map.PutSdkMethod("CharacterAnimationController.getContext", "CharacterAnimationController", ctrlName,
                                         cm->method.name, cm->method.descriptor, cm->method.flags, cm->method.methodVa,
                                         cm->method.nmethodVa, cm->method.codeSpan, 95, "static", "()AnimationContext");
                    }
                    for (const auto& bf : idx.FieldsOf(kva)) {
                        if (!bf.IsStatic() && bf.descriptor == "L" + ctrlName + ";") {
                            map.PutSdkField("BodyModel.controller", "BodyModel", bmName, bf.name, bf.descriptor, bf.offset, false,
                                            94, "static", "controller field on BodyModel");
                            break;
                        }
                    }
                }
                break;
            }
        }
        break;
    }

    {
        auto n1 = idx.ClassesWithString("NPCDialogOptions");
        auto n2 = idx.ClassesWithString("NpcDeathTime");
        std::unordered_set<std::uintptr_t> ns2(n2.begin(), n2.end());
        for (std::uintptr_t kva : n1) {
            if (ns2.count(kva)) {
                const std::string npcCls = idx.Jvm().ReadKlassName(kva);
                map.PutSdkClass("Npc", npcCls, kva, 97, "static", "NPCDialogOptions + NpcDeathTime");
                for (const auto& nm : idx.MethodsOf(kva)) {
                    if (!nm.method.IsStatic() && nm.method.descriptor == "()Z") {
                        for (const auto& ni : nm.insns) {
                            if (ni.stdOp == 0xB2 && ni.memberRef.name == "SNEAKING") {
                                map.PutSdkMethod("Npc.isSneaking", "Npc", npcCls, nm.method.name, nm.method.descriptor,
                                                 nm.method.flags, nm.method.methodVa, nm.method.nmethodVa, nm.method.codeSpan,
                                                 94, "static", "compares pose to SNEAKING");
                                break;
                            }
                        }
                    }
                }
                if (map.sdkClasses.count("BodyModel") && map.sdkClasses.count("CharacterAnimationController")) {
                    const std::string bm = map.sdkClasses["BodyModel"].className;
                    const std::string cc = map.sdkClasses["CharacterAnimationController"].className;
                    for (std::uintptr_t ava : idx.ClassesReferencingClass(bm)) {
                        if (ava == kva || (map.sdkClasses.count("PlayerAnimation") && ava == map.sdkClasses["PlayerAnimation"].klassVa)) continue;
                        bool hasBm = false, hasCc = false, hasNpcCtor = false;
                        for (const auto& af : idx.FieldsOf(ava)) {
                            if (af.descriptor == "L" + bm + ";") hasBm = true;
                            else if (af.descriptor == "L" + cc + ";") hasCc = true;
                        }
                        for (const auto& am : idx.MethodsOf(ava)) {
                            if (am.method.name == "<init>" && !ArgDescriptorsOf(am.method.descriptor).empty() &&
                                ArgDescriptorsOf(am.method.descriptor)[0] == "L" + npcCls + ";") {
                                hasNpcCtor = true;
                            }
                        }
                        if (hasBm && hasCc && hasNpcCtor) {
                            const std::string naName = idx.Jvm().ReadKlassName(ava);
                            map.PutSdkClass("NpcAnimation", naName, ava, 95, "static", "NPC ctor + BodyModel + CharacterAnimationController");
                            for (const auto& nf : idx.FieldsOf(kva)) {
                                if (!nf.IsStatic() && nf.descriptor.front() == 'L') {
                                    const std::string ft = DescriptorInternalName(nf.descriptor);
                                    if (idx.InheritsFrom(ava, ft)) {
                                        map.PutSdkField("Npc.animation", "Npc", npcCls, nf.name, nf.descriptor, nf.offset, false,
                                                        94, "static", "NpcAnimation field on Npc");
                                        break;
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
                break;
            }
        }
    }

    for (std::uintptr_t kva : idx.ClassesWithStringContaining("{DynamicAnimationContext for ")) {
        const std::string dynName = idx.Jvm().ReadKlassName(kva);
        map.PutSdkClass("DynamicAnimationContext", dynName, kva, 97, "static", "DynamicAnimationContext toString");
        if (map.sdkClasses.count("AnimationContext") && map.sdkClasses.count("Skeleton")) {
            const std::uintptr_t actxVa = map.sdkClasses["AnimationContext"].klassVa;
            const std::string skelDesc = "()L" + map.sdkClasses["Skeleton"].className + ";";
            const auto* dynCp = idx.Jvm().ReadConstantPoolData(kva);
            if (actxVa != 0 && dynCp != nullptr) {
                std::unordered_set<std::string> dynRefs;
                for (const auto& [_, cn] : dynCp->classes) dynRefs.insert(cn);
                for (const auto& u8 : idx.Jvm().ReadConstantPoolStrings(kva)) {
                    std::size_t pos = 0;
                    while ((pos = u8.find('L', pos)) != std::string::npos) {
                        const auto semi = u8.find(';', pos + 1);
                        const auto lt = u8.find('<', pos + 1);
                        const auto end = (lt != std::string::npos && (semi == std::string::npos || lt < semi)) ? lt : semi;
                        if (end != std::string::npos && end > pos + 1) {
                            dynRefs.insert(u8.substr(pos + 1, end - (pos + 1)));
                        }
                        pos = (end != std::string::npos) ? (end + 1) : (pos + 1);
                    }
                }
                for (const auto& af : idx.FieldsOf(actxVa)) {
                    if (af.IsStatic() || af.descriptor.front() != 'L') continue;
                    const std::string fCls = DescriptorInternalName(af.descriptor);
                    if (!dynRefs.count(fCls)) continue;
                    if (const auto* pc = idx.PrimaryClass(fCls)) {
                        for (const auto& pm : idx.MethodsOf(pc->klassVa)) {
                            if (!pm.method.IsStatic() && pm.method.descriptor == skelDesc) {
                                map.PutSdkClass("AnimationPoseSource", fCls, pc->klassVa, 94, "static", "AnimationContext field interface with ()Skeleton");
                                map.PutSdkField("AnimationContext.poseSource", "AnimationContext", map.sdkClasses["AnimationContext"].className,
                                                af.name, af.descriptor, af.offset, false, 94, "static", "AnimationPoseSource field on AnimationContext");
                                map.PutSdkMethod("AnimationPoseSource.getSkeleton", "AnimationPoseSource", fCls, pm.method.name, pm.method.descriptor,
                                                 pm.method.flags, pm.method.methodVa, pm.method.nmethodVa, pm.method.codeSpan, 94, "static", "()Skeleton");
                                break;
                            }
                        }
                    }
                }
            }
        }
        break;
    }

    for (std::uintptr_t kva : idx.ClassesWithString("Shouldn't read mutants from NBT!")) {
        const std::string mn = idx.Jvm().ReadKlassName(kva);
        map.PutSdkClass("Mutant", mn, kva, 97, "static", "\"Shouldn't read mutants from NBT!\"");
        if (map.sdkClasses.count("DynamicAnimationContext")) {
            const std::string dynCls = map.sdkClasses["DynamicAnimationContext"].className;
            for (const auto& mb : idx.MethodsOf(kva)) {
                if (!mb.method.IsStatic() && ArgDescriptorsOf(mb.method.descriptor).empty()) {
                    const std::string retCls = DescriptorInternalName(ReturnDescriptorOf(mb.method.descriptor));
                    if (const auto* hc = retCls.empty() ? nullptr : idx.PrimaryClass(retCls)) {
                        for (const auto& hf : idx.FieldsOf(hc->klassVa)) {
                            if (!hf.IsStatic() && hf.descriptor == "L" + dynCls + ";") {
                                map.PutSdkClass("MutantAnimationHandler", retCls, hc->klassVa, 95, "static", "DynamicAnimationContext field handler");
                                map.PutSdkMethod("Mutant.getAnimationHandler", "Mutant", mn, mb.method.name, mb.method.descriptor,
                                                 mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan,
                                                 94, "static", "mutant handler getter");
                                map.PutSdkField("MutantAnimationHandler.context", "MutantAnimationHandler", retCls, hf.name, hf.descriptor, hf.offset, false,
                                                94, "static", "DynamicAnimationContext field");
                                break;
                            }
                        }
                    }
                }
            }
        }
        if (map.sdkClasses.count("Vector3d")) {
            const std::string v3d = map.sdkClasses["Vector3d"].className;
            for (const auto& mb : idx.MethodsOf(kva)) {
                const auto args = ArgDescriptorsOf(mb.method.descriptor);
                const std::string retCls = DescriptorInternalName(ReturnDescriptorOf(mb.method.descriptor));
                if (args.size() == 3 && args.back() == "Ljava/lang/String;" && !retCls.empty()) {
                    if (const auto* ps = idx.PrimaryClass(retCls)) {
                        if (idx.FindMethod(ps->klassVa, "<init>", "(L" + map.entityName + ";)V") != nullptr) {
                            map.PutSdkClass("EntityPositionSource", retCls, ps->klassVa, 95, "static", "returned by mutant attachment factory");
                            for (const auto& pm : idx.MethodsOf(ps->klassVa)) {
                                if (!pm.method.IsStatic() && pm.method.descriptor == "(L" + v3d + ";Ljava/lang/String;)L" + v3d + ";") {
                                    map.PutSdkMethod("EntityPositionSource.getPosition", "EntityPositionSource", retCls,
                                                     pm.method.name, pm.method.descriptor, pm.method.flags, pm.method.methodVa,
                                                     pm.method.nmethodVa, pm.method.codeSpan, 95, "static", "(Vector3d, String)Vector3d");
                                }
                            }
                            for (const auto& ins : mb.insns) {
                                if (ins.stdOp == 0xBB && !ins.typeName.empty() && ins.typeName != retCls) {
                                    if (const auto* mps = idx.PrimaryClass(ins.typeName)) {
                                        map.PutSdkClass("MutantBonePositionSource", ins.typeName, mps->klassVa, 94, "static", "allocated by mutant factory");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        break;
    }

    for (std::uintptr_t kva : idx.ClassesWithString("ItemAnimationHandler")) {
        map.PutSdkClass("ItemAnimationHandler", idx.Jvm().ReadKlassName(kva), kva, 95, "static", "\"ItemAnimationHandler\" tag");
        break;
    }

    // Entity.getInterpolatedPosition(F)LVector3d; + Vector3d.x/y/z + prevX/Y/Z + World.snapshotEntityPosition
    if (map.entityKlass != 0 && map.sdkClasses.count("Vector3d")) {
        const std::string v3d = map.sdkClasses["Vector3d"].className;
        const std::uintptr_t v3dVa = map.sdkClasses["Vector3d"].klassVa;
        if (v3dVa != 0) {
            if (const auto* vc = idx.FindMethod(v3dVa, "<init>", "(DDD)V")) {
                const char* axes[3] = { "x", "y", "z" };
                const int dslots[3] = { 1, 3, 5 };
                for (int ax = 0; ax < 3; ++ax) {
                    for (std::size_t i = 0; i + 2 < vc->insns.size(); ++i) {
                        if (vc->insns[i].isLocalLoad && vc->insns[i].intVal == 0 &&
                            vc->insns[i + 1].isLocalLoad && vc->insns[i + 1].intVal == dslots[ax] &&
                            vc->insns[i + 2].stdOp == 0xB5 && vc->insns[i + 2].memberRef.owner == v3d &&
                            vc->insns[i + 2].memberRef.descriptor == "D") {
                            if (const auto* jf = LookupDeclaredField(idx, v3dVa, vc->insns[i + 2].memberRef.name, "D")) {
                                map.PutSdkField(std::string("Vector3d.") + axes[ax], "Vector3d", v3d, jf->name, "D", jf->offset, false,
                                                96, "static", "argument of Vector3d(DDD)");
                                break;
                            }
                        }
                    }
                }
            }
        }
        for (const auto& mb : idx.MethodsOf(map.entityKlass)) {
            if (mb.method.IsStatic()) continue;
            const auto args = ArgDescriptorsOf(mb.method.descriptor);
            const std::string retCls = DescriptorInternalName(ReturnDescriptorOf(mb.method.descriptor));
            const auto isVecRet = [&]() -> bool {
                if (retCls == v3d) return true;
                if (v3dVa == 0) return false;
                const auto refs = idx.ClassesReferencingClass(retCls);
                if (std::find(refs.begin(), refs.end(), v3dVa) != refs.end()) return true;
                for (const auto& ins : mb.insns) {
                    if ((ins.stdOp == 0xBB && ins.typeName == v3d) ||
                        (ins.stdOp == 0xB7 && ins.memberRef.owner == v3d)) {
                        return true;
                    }
                }
                return false;
            };
            if (args.size() != 1 || args[0] != "F" || retCls.empty() || !isVecRet()) continue;
            {
                int dsub = 0, dmul = 0, dadd = 0, f2d = 0;
                std::vector<CpMemberRef> coordCalls;
                for (const auto& ins : mb.insns) {
                    if (ins.stdOp == 0x67) ++dsub;
                    else if (ins.stdOp == 0x6B) ++dmul;
                    else if (ins.stdOp == 0x63) ++dadd;
                    else if (ins.stdOp == 0x8D) ++f2d;
                    else if ((ins.stdOp == 0xB6 || ins.stdOp == 0xB7) &&
                             ins.memberRef.owner == map.entityName && ins.memberRef.descriptor == "()D") {
                        coordCalls.push_back(ins.memberRef);
                    }
                }
                // Also record Vector3dc & Entity.getInterpolatedPosition if this is the unique (F)Vec method with arithmetic or getters
                if ((dsub >= 1 || dmul >= 1 || dadd >= 1 || f2d >= 1 || !coordCalls.empty()) ||
                    (!mb.insns.empty() && retCls != v3d)) {
                    map.PutSdkMethod("Entity.getInterpolatedPosition", "Entity", map.entityName, mb.method.name, mb.method.descriptor,
                                     mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 97, "static",
                                     "double-precision lerp returning Vector3d/Vector3dc");
                    if (retCls != v3d) {
                        if (const auto* vic = idx.PrimaryClass(retCls)) {
                            map.PutSdkClass("Vector3dc", retCls, vic->klassVa, 94, "static", "Vector3d interface returned by Entity.getInterpolatedPosition");
                        }
                    }

                    // Match Entity ()D getters used in lerp to find cur/prev raw coordinate fields if any are missing
                    auto sameFieldLoc = [&](const FieldChainResult& fc, std::string_view key) -> bool {
                        const auto it = map.sdkFields.find(std::string(key));
                        if (it == map.sdkFields.end()) return false;
                        if (fc.viaHolder != it->second.viaHolder) return false;
                        if (!fc.viaHolder) return fc.offset == it->second.offset;
                        return fc.holderFieldOffset == it->second.holderFieldOffset && fc.offset == it->second.innerFieldOffset;
                    };
                    std::vector<std::pair<CpMemberRef, FieldChainResult>> uniqueGetters;
                    for (const auto& cg : coordCalls) {
                        bool dup = false;
                        for (const auto& [prevCg, _] : uniqueGetters) {
                            if (prevCg.name == cg.name && prevCg.descriptor == cg.descriptor) { dup = true; break; }
                        }
                        if (dup) continue;
                        const auto fc = ResolveFieldReturnedByMethod(idx, map.entityKlass, cg.name, cg.descriptor);
                        if (fc.ok) uniqueGetters.emplace_back(cg, fc);
                    }
                    // Also inspect all Entity ()D methods if lerp calls fewer than 6 directly
                    if (uniqueGetters.size() < 4) {
                        for (const auto& em : idx.MethodsOf(map.entityKlass)) {
                            if (em.method.IsStatic() || em.method.descriptor != "()D") continue;
                            bool seen = false;
                            for (const auto& [ug, _] : uniqueGetters) {
                                if (ug.name == em.method.name) { seen = true; break; }
                            }
                            if (seen) continue;
                            const auto fc = ResolveFieldReturnedByMethod(idx, map.entityKlass, em.method.name, "()D");
                            if (fc.ok && fc.fieldDesc == "D") {
                                CpMemberRef mr{};
                                mr.valid = true;
                                mr.isMethod = true;
                                mr.owner = map.entityName;
                                mr.name = em.method.name;
                                mr.descriptor = "()D";
                                uniqueGetters.emplace_back(std::move(mr), fc);
                            }
                        }
                    }

                    // Assign prev coordinates cleanly from getters sharing the same XOR / holder structure as known rawX/rawY/rawZ
                    const std::uint32_t rawYHolderOff = map.sdkFields.count("Entity.rawY") ? map.sdkFields["Entity.rawY"].holderFieldOffset : 0;
                    const bool rawYViaHolder = map.sdkFields.count("Entity.rawY") && map.sdkFields["Entity.rawY"].viaHolder;
                    for (const auto& [cg, fc] : uniqueGetters) {
                        if (sameFieldLoc(fc, "Entity.rawX") || sameFieldLoc(fc, "Entity.rawY") ||
                            sameFieldLoc(fc, "Entity.rawZ") || sameFieldLoc(fc, "Entity.rawPrevZ")) {
                            continue;
                        }
                        // If same holder as Entity.rawY (e.g. +0x90 -> innerOffset != rawY.innerOffset), that's rawPrevY
                        if (rawYViaHolder && fc.viaHolder && fc.holderFieldOffset == rawYHolderOff) {
                            if (!map.sdkFields.count("Entity.rawPrevY")) {
                                RecordSdkFieldChain(map, "Entity.rawPrevY", "Entity", map.entityName, fc, 92, "static",
                                                    "prevY field inside Entity Y coordinate holder");
                            }
                        } else if (!fc.viaHolder && !fc.cipherDesc.empty() && !map.sdkFields.count("Entity.rawPrevX")) {
                            // Direct D field with XOR cipher on Entity that isn't rawX/rawZ/rawPrevZ -> rawPrevX candidate
                            RecordSdkFieldChain(map, "Entity.rawPrevX", "Entity", map.entityName, fc, 90, "static",
                                                "prevX encrypted D field getter inside Entity");
                        }
                    }

                    // Fallback positional mapping if still missing rawX/Y/Z or rawPrevX/Y/Z
                    if (coordCalls.size() == 3) {
                        const char* curGetNames[3] = { "Entity.getX", "Entity.getY", "Entity.getZ" };
                        const char* curRawNames[3] = { "Entity.rawX", "Entity.rawY", "Entity.rawZ" };
                        for (int axis = 0; axis < 3; ++axis) {
                            const auto& cg = coordCalls[static_cast<std::size_t>(axis)];
                            const auto* gm = idx.FindMethod(map.entityKlass, cg.name, cg.descriptor);
                            if (!map.sdkMethods.count(curGetNames[axis])) {
                                map.PutSdkMethod(curGetNames[axis], "Entity", map.entityName, cg.name, cg.descriptor,
                                                 gm ? gm->method.flags : 0, gm ? gm->method.methodVa : 0,
                                                 gm ? gm->method.nmethodVa : 0, gm ? gm->method.codeSpan : 0,
                                                 93, "static", "coordinate getter from Entity.getInterpolatedPosition");
                            }
                            const auto fc = ResolveFieldReturnedByMethod(idx, map.entityKlass, cg.name, cg.descriptor);
                            if (fc.ok && !map.sdkFields.count(curRawNames[axis])) {
                                RecordSdkFieldChain(map, curRawNames[axis], "Entity", map.entityName, fc, 95, "static", "raw coordinate via Entity getter/holder");
                            }
                        }
                    }
                    // World.snapshotEntityPosition calling Entity.getInterpolatedPosition
                    if (map.worldKlass != 0) {
                        for (const auto& wm : idx.MethodsOf(map.worldKlass)) {
                            const auto wArgs = ArgDescriptorsOf(wm.method.descriptor);
                            bool takesEntity = false;
                            for (const auto& wa : wArgs) {
                                if (wa == "L" + map.entityName + ";") { takesEntity = true; break; }
                            }
                            if (!takesEntity) continue;
                            bool callsInterp = false;
                            for (const auto& wi : wm.insns) {
                                if (wi.stdOp == 0xB6 && wi.memberRef.owner == map.entityName &&
                                    wi.memberRef.name == mb.method.name && wi.memberRef.descriptor == mb.method.descriptor) {
                                    callsInterp = true;
                                    break;
                                }
                            }
                            if (callsInterp) {
                                map.PutSdkMethod("World.snapshotEntityPosition", "World", map.worldName,
                                                 wm.method.name, wm.method.descriptor, wm.method.flags,
                                                 wm.method.methodVa, wm.method.nmethodVa, wm.method.codeSpan,
                                                 94, "static", "calls Entity.getInterpolatedPosition");
                                break;
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    // Extract Entity.rawPrevX / Entity.rawPrevY unconditionally from Entity ()D getters
    if (map.entityKlass != 0) {
        auto sameEntityFieldLoc = [&](const FieldChainResult& fc, std::string_view key) -> bool {
            const auto it = map.sdkFields.find(std::string(key));
            if (it == map.sdkFields.end()) return false;
            if (fc.viaHolder != it->second.viaHolder) return false;
            if (!fc.viaHolder) return fc.offset == it->second.offset;
            return fc.holderFieldOffset == it->second.holderFieldOffset && fc.offset == it->second.innerFieldOffset;
        };
        const std::uint32_t rawYHolderOff = map.sdkFields.count("Entity.rawY") ? map.sdkFields["Entity.rawY"].holderFieldOffset : 0;
        const bool rawYViaHolder = map.sdkFields.count("Entity.rawY") && map.sdkFields["Entity.rawY"].viaHolder;
        for (const auto& em : idx.MethodsOf(map.entityKlass)) {
            if (em.method.IsStatic() || em.method.descriptor != "()D") continue;
            const auto fc = ResolveFieldReturnedByMethod(idx, map.entityKlass, em.method.name, "()D");
            if (!fc.ok || fc.fieldDesc != "D") continue;
            if (sameEntityFieldLoc(fc, "Entity.rawX") || sameEntityFieldLoc(fc, "Entity.rawY") ||
                sameEntityFieldLoc(fc, "Entity.rawZ") || sameEntityFieldLoc(fc, "Entity.rawPrevZ")) {
                continue;
            }
            if (rawYViaHolder && fc.viaHolder && fc.holderFieldOffset == rawYHolderOff) {
                if (!map.sdkFields.count("Entity.rawPrevY")) {
                    RecordSdkFieldChain(map, "Entity.rawPrevY", "Entity", map.entityName, fc, 92, "static",
                                        "prevY field inside Entity Y coordinate holder");
                }
            } else if (!fc.viaHolder && !fc.cipherDesc.empty() && !map.sdkFields.count("Entity.rawPrevX")) {
                RecordSdkFieldChain(map, "Entity.rawPrevX", "Entity", map.entityName, fc, 90, "static",
                                    "prevX encrypted D field getter inside Entity");
            }
        }
        // Populate coordPrevX / coordPrevY / coordPrevZ codecs from resolved prev fields + positionKey
        auto fillPrevCodec = [&](CoordAxisCodec& dst, const char* axName, const char* sdkFieldKey, const CoordAxisCodec& curAxis) {
            const auto fit = map.sdkFields.find(sdkFieldKey);
            if (fit == map.sdkFields.end()) return;
            const auto& f = fit->second;
            dst.valid = true;
            dst.axisName = axName;
            dst.viaHolder = f.viaHolder;
            dst.entityFieldOff = f.viaHolder ? f.holderFieldOffset : f.offset;
            dst.entityFieldName = f.viaHolder ? f.holderFieldName : f.name;
            dst.holderInnerOff = f.viaHolder ? f.innerFieldOffset : 0;
            dst.holderInnerName = f.viaHolder ? f.innerFieldName : "";
            dst.holderClassName = f.holderClass;
            if (dst.decodeOps.empty()) dst.decodeOps = curAxis.decodeOps;
            if (!dst.program.valid && curAxis.program.valid) dst.program = curAxis.program;
            dst.usesPositionKey = curAxis.usesPositionKey || (map.positionKeyField.offset != 0);
            dst.positionKeyOff = curAxis.positionKeyOff != 0 ? curAxis.positionKeyOff : map.positionKeyField.offset;
        };
        fillPrevCodec(map.coordPrevX, "prevX", "Entity.rawPrevX", map.coordX);
        fillPrevCodec(map.coordPrevY, "prevY", "Entity.rawPrevY", map.coordY);
        fillPrevCodec(map.coordPrevZ, "prevZ", "Entity.rawPrevZ", map.coordZ);
    }

    // SkeletonDebugRenderer: GL11.glLineWidth(F)V in (SkeletonState, Skeleton)V
    if (map.sdkClasses.count("SkeletonState") && map.sdkClasses.count("Skeleton")) {
        const std::string drawDesc = "(L" + map.sdkClasses["SkeletonState"].className + ";L" +
                                     map.sdkClasses["Skeleton"].className + ";)V";
        for (std::uintptr_t kva : idx.ClassesReferencingMember("org/lwjgl/opengl/GL11", "glLineWidth", "(F)V")) {
            for (const auto& mb : idx.MethodsOf(kva)) {
                if (mb.method.IsStatic() && mb.method.descriptor == drawDesc) {
                    const std::string kn = idx.Jvm().ReadKlassName(kva);
                    map.PutSdkClass("SkeletonDebugRenderer", kn, kva, 96, "static", "GL11.glLineWidth(SkeletonState, Skeleton)");
                    map.PutSdkMethod("SkeletonDebugRenderer.draw", "SkeletonDebugRenderer", kn, mb.method.name, mb.method.descriptor,
                                     mb.method.flags, mb.method.methodVa, mb.method.nmethodVa, mb.method.codeSpan, 96, "static", "draw skeleton lines");
                    const std::string boneTransDesc = "(L" + map.sdkClasses["SkeletonState"].className + ";I)V";
                    if (const auto* bt = [&]() -> const MethodBody* {
                        for (const auto& m2 : idx.MethodsOf(kva)) {
                            if (m2.method.IsStatic() && m2.method.descriptor == boneTransDesc) return &m2;
                        }
                        return nullptr;
                    }()) {
                        map.PutSdkMethod("SkeletonDebugRenderer.applyBoneTransform", "SkeletonDebugRenderer", kn,
                                         bt->method.name, bt->method.descriptor, bt->method.flags, bt->method.methodVa,
                                         bt->method.nmethodVa, bt->method.codeSpan, 95, "static", "bone transform helper");
                    }
                    break;
                }
            }
        }
    }
}

void ResolveInventoryItemsAndDetectorsStatic(StaticIndex& idx, StalzoneResolvedMap& map) {
    // 1. InventoryPlayer, ItemStack, Item (supports both List/holder pattern in STALZONE and legacy ItemStack[] arrays)
    if (map.entityPlayerKlass != 0) {
        std::uintptr_t invKlass = 0;
        std::string invName;
        ResolvedFieldRef playerInvField{};
        FieldChainResult playerInvChain{};
        std::string stackName;
        std::uintptr_t stackKlass = 0;
        const MethodBody* playerInvGetter = nullptr;

        // Pattern A (STALZONE / Kotlin holder): EntityPlayer zero-arg method returning L<Inv>; where Inv owns:
        //   - field L<EntityPlayer>;
        //   - field I (currentItem)
        //   - field Ljava/util/List; (mainInventory)
        //   - zero-arg getter ()L<ItemStack>; calling List.get(currentItem)
        const std::string epDesc = "L" + map.entityPlayerName + ";";
        for (const auto& mb : idx.MethodsOf(map.entityPlayerKlass)) {
            if (mb.method.IsStatic() || !ArgDescriptorsOf(mb.method.descriptor).empty()) continue;
            const std::string retCls = DescriptorInternalName(ReturnDescriptorOf(mb.method.descriptor));
            if (retCls.empty() || retCls == map.entityPlayerName || retCls.rfind("java/", 0) == 0) continue;
            const auto* ic = idx.PrimaryClass(retCls);
            if (ic == nullptr) continue;

            bool hasPlayerBackref = false;
            std::vector<JavaField> intFields, listFields;
            for (const auto& f : idx.FieldsOf(ic->klassVa)) {
                if (f.IsStatic()) continue;
                if (f.descriptor == epDesc) hasPlayerBackref = true;
                else if (f.descriptor == "I") intFields.push_back(f);
                else if (f.descriptor == "Ljava/util/List;") listFields.push_back(f);
            }
            if (!hasPlayerBackref || intFields.empty() || listFields.empty()) continue;

            for (const auto& im : idx.MethodsOf(ic->klassVa)) {
                if (im.method.IsStatic() || !ArgDescriptorsOf(im.method.descriptor).empty()) continue;
                const std::string stCls = DescriptorInternalName(ReturnDescriptorOf(im.method.descriptor));
                if (stCls.empty() || stCls == map.entityPlayerName || stCls.rfind("java/", 0) == 0) continue;
                bool readsList = false, readsInt = false, callsListGet = false;
                for (const auto& ins : im.insns) {
                    if (ins.stdOp == 0xB4 && ins.memberRef.owner == retCls && ins.memberRef.descriptor == "Ljava/util/List;") readsList = true;
                    if (ins.stdOp == 0xB4 && ins.memberRef.owner == retCls && ins.memberRef.descriptor == "I") readsInt = true;
                    if (ins.stdOp == 0xB9 && ins.memberRef.owner == "java/util/List" && ins.memberRef.name == "get") callsListGet = true;
                }
                if (readsList && readsInt && callsListGet) {
                    if (const auto* sc = idx.PrimaryClass(stCls)) {
                        invKlass = ic->klassVa;
                        invName = retCls;
                        stackKlass = sc->klassVa;
                        stackName = stCls;
                        playerInvGetter = &mb;
                        playerInvChain = ResolveFieldReturnedByMethod(idx, map.entityPlayerKlass, mb.method.name, mb.method.descriptor);
                        break;
                    }
                }
            }
            if (invKlass != 0) break;
        }

        // Pattern B (legacy): EntityPlayer field owning >= 2 [L<ItemStack>; arrays
        if (invKlass == 0) {
            for (const auto& pf : idx.FieldsOf(map.entityPlayerKlass)) {
                if (pf.IsStatic() || pf.descriptor.front() != 'L') continue;
                const std::string cname = DescriptorInternalName(pf.descriptor);
                const auto* ic = idx.PrimaryClass(cname);
                if (ic == nullptr) continue;
                std::unordered_map<std::string, int> arrCounts;
                for (const auto& f : idx.FieldsOf(ic->klassVa)) {
                    if (!f.IsStatic() && f.descriptor.rfind("[L", 0) == 0 && f.descriptor.back() == ';') {
                        ++arrCounts[f.descriptor.substr(2, f.descriptor.size() - 3)];
                    }
                }
                for (const auto& [elem, cnt] : arrCounts) {
                    if (cnt >= 2) {
                        const auto* sc = idx.PrimaryClass(elem);
                        if (sc != nullptr) {
                            bool hasStackFields = false;
                            for (const auto& sf : idx.FieldsOf(sc->klassVa)) {
                                if (!sf.IsStatic() && sf.descriptor == "I") { hasStackFields = true; break; }
                            }
                            if (hasStackFields) {
                                invKlass = ic->klassVa;
                                invName = cname;
                                playerInvField = ResolvedFieldRef{ pf.name, pf.descriptor, pf.offset, false, 0 };
                                stackKlass = sc->klassVa;
                                stackName = elem;
                                break;
                            }
                        }
                    }
                }
                if (invKlass != 0) break;
            }
        }

        if (invKlass != 0) {
            map.PutSdkClass("InventoryPlayer", invName, invKlass, 95, "static", "Inventory class owned by EntityPlayer");
            if (playerInvGetter != nullptr) {
                map.PutSdkMethod("EntityPlayer.getInventory", "EntityPlayer", map.entityPlayerName,
                                 playerInvGetter->method.name, playerInvGetter->method.descriptor,
                                 playerInvGetter->method.flags, playerInvGetter->method.methodVa,
                                 playerInvGetter->method.nmethodVa, playerInvGetter->method.codeSpan,
                                 95, "static", "()InventoryPlayer on EntityPlayer");
            }
            if (playerInvChain.ok) {
                RecordSdkFieldChain(map, "EntityPlayer.inventory", "EntityPlayer", map.entityPlayerName, playerInvChain,
                                    94, "static", "InventoryPlayer chain on EntityPlayer");
            } else if (!playerInvField.name.empty()) {
                map.PutSdkField("EntityPlayer.inventory", "EntityPlayer", map.entityPlayerName,
                                playerInvField.name, playerInvField.descriptor, playerInvField.offset, false,
                                92, "static", "InventoryPlayer field on EntityPlayer");
            }

            if (stackKlass != 0) {
                map.PutSdkClass("ItemStack", stackName, stackKlass, 95, "static", "ItemStack element of InventoryPlayer");

                // InventoryPlayer mainInventory / armorMap / arrays
                for (const auto& inf : idx.FieldsOf(invKlass)) {
                    if (inf.IsStatic()) continue;
                    if (inf.descriptor == "Ljava/util/List;" && !map.sdkFields.count("InventoryPlayer.mainInventory")) {
                        map.PutSdkField("InventoryPlayer.mainInventory", "InventoryPlayer", invName,
                                        inf.name, inf.descriptor, inf.offset, false, 94, "static", "List<ItemStack> inventory slots");
                    } else if (inf.descriptor == "Ljava/util/Map;" && !map.sdkFields.count("InventoryPlayer.armorMap")) {
                        map.PutSdkField("InventoryPlayer.armorMap", "InventoryPlayer", invName,
                                        inf.name, inf.descriptor, inf.offset, false, 90, "static", "Map<Integer, List<ItemStack>> equipment");
                    } else if (inf.descriptor == "[L" + stackName + ";") {
                        if (!map.sdkFields.count("InventoryPlayer.mainInventory")) {
                            map.PutSdkField("InventoryPlayer.mainInventory", "InventoryPlayer", invName,
                                            inf.name, inf.descriptor, inf.offset, false, 86, "static", "ItemStack[] inventory array");
                        } else if (!map.sdkFields.count("InventoryPlayer.armorInventory")) {
                            map.PutSdkField("InventoryPlayer.armorInventory", "InventoryPlayer", invName,
                                            inf.name, inf.descriptor, inf.offset, false, 86, "static", "ItemStack[] armor array");
                        }
                    }
                }

                // InventoryPlayer.getCurrentItem / getStackInSlot / currentItem
                for (const auto& im : idx.MethodsOf(invKlass)) {
                    if (im.method.IsStatic()) continue;
                    if (im.method.descriptor == "()L" + stackName + ";" && !map.sdkMethods.count("InventoryPlayer.getCurrentItem")) {
                        map.PutSdkMethod("InventoryPlayer.getCurrentItem", "InventoryPlayer", invName,
                                         im.method.name, im.method.descriptor, im.method.flags, im.method.methodVa,
                                         im.method.nmethodVa, im.method.codeSpan, 95, "static", "()ItemStack using currentItem slot");
                        for (const auto& ins : im.insns) {
                            if (ins.stdOp == 0xB4 && ins.memberRef.owner == invName && ins.memberRef.descriptor == "I") {
                                if (const auto* cf = LookupDeclaredField(idx, invKlass, ins.memberRef.name, "I")) {
                                    map.PutSdkField("InventoryPlayer.currentItem", "InventoryPlayer", invName,
                                                    cf->name, "I", cf->offset, false, 95, "static", "selected hotbar slot index read by getCurrentItem");
                                }
                            }
                        }
                    } else if (im.method.descriptor == "(I)L" + stackName + ";" && !map.sdkMethods.count("InventoryPlayer.getStackInSlot")) {
                        map.PutSdkMethod("InventoryPlayer.getStackInSlot", "InventoryPlayer", invName,
                                         im.method.name, im.method.descriptor, im.method.flags, im.method.methodVa,
                                         im.method.nmethodVa, im.method.codeSpan, 92, "static", "(I)ItemStack slot accessor");
                    }
                }

                // ItemStack.getDisplayName (prefer method referencing traits/getItem or longest non-trivial ()String)
                const MethodBody* bestDisplayName = nullptr;
                for (const auto& sm : idx.MethodsOf(stackKlass)) {
                    if (sm.method.IsStatic() || sm.method.descriptor != "()Ljava/lang/String;" || sm.method.name == "toString") continue;
                    if (bestDisplayName == nullptr || sm.insns.size() > bestDisplayName->insns.size()) {
                        bestDisplayName = &sm;
                    }
                }
                if (bestDisplayName != nullptr) {
                    map.PutSdkMethod("ItemStack.getDisplayName", "ItemStack", stackName, bestDisplayName->method.name,
                                     bestDisplayName->method.descriptor, bestDisplayName->method.flags,
                                     bestDisplayName->method.methodVa, bestDisplayName->method.nmethodVa,
                                     bestDisplayName->method.codeSpan, 88, "static", "ItemStack ()String display name");
                }

                // ItemStack.getItem -> Item class (owning static [LItem; registry table)
                for (const auto& sm : idx.MethodsOf(stackKlass)) {
                    if (sm.method.IsStatic() || !ArgDescriptorsOf(sm.method.descriptor).empty()) continue;
                    const std::string itCls = DescriptorInternalName(ReturnDescriptorOf(sm.method.descriptor));
                    if (itCls.empty() || itCls == stackName || itCls.rfind("java/", 0) == 0) continue;
                    const auto* ic = idx.PrimaryClass(itCls);
                    if (ic == nullptr) continue;
                    const JavaField* regArr = nullptr;
                    for (const auto& itf : idx.FieldsOf(ic->klassVa)) {
                        if (itf.IsStatic() && itf.descriptor == "[L" + itCls + ";") {
                            regArr = &itf;
                            break;
                        }
                    }
                    if (regArr != nullptr) {
                        map.PutSdkClass("Item", itCls, ic->klassVa, 95, "static", "Item base class returned by ItemStack.getItem");
                        map.PutSdkMethod("ItemStack.getItem", "ItemStack", stackName, sm.method.name, sm.method.descriptor,
                                         sm.method.flags, sm.method.methodVa, sm.method.nmethodVa, sm.method.codeSpan,
                                         95, "static", "()Item via static Item[] registry");
                        map.PutSdkField("Item.registryArray", "Item", itCls, regArr->name, regArr->descriptor, regArr->offset,
                                        true, 95, "static", "static Item[] table indexed by itemId");
                        for (const auto& itf : idx.FieldsOf(ic->klassVa)) {
                            if (!itf.IsStatic() && itf.descriptor == "I") {
                                // Check getter referencing Item.<init>(I)V pattern
                                if (const auto* idGet = [&]() -> const MethodBody* {
                                    for (const auto& m2 : idx.MethodsOf(ic->klassVa)) {
                                        if (!m2.method.IsStatic() && m2.method.descriptor == "()I") {
                                            for (const auto& ins : m2.insns) {
                                                if (ins.stdOp == 0xB4 && ins.memberRef.owner == itCls &&
                                                    ins.memberRef.name == itf.name && ins.memberRef.descriptor == "I") {
                                                    return &m2;
                                                }
                                            }
                                        }
                                    }
                                    return nullptr;
                                }()) {
                                    map.PutSdkField("Item.id", "Item", itCls, itf.name, "I", itf.offset, false,
                                                    90, "static", "numeric item id read by ()I getter");
                                    map.PutSdkMethod("Item.getId", "Item", itCls, idGet->method.name, idGet->method.descriptor,
                                                     idGet->method.flags, idGet->method.methodVa, idGet->method.nmethodVa,
                                                     idGet->method.codeSpan, 90, "static", "()I item id getter");
                                    break;
                                }
                            }
                        }
                        break;
                    }
                }
                // ItemStack.damageOrMeta (S) / ItemStack.stackSize (I)
                for (const auto& sm : idx.MethodsOf(stackKlass)) {
                    if (!sm.method.IsStatic() && sm.method.descriptor == "()I" && sm.insns.size() <= 6) {
                        for (const auto& ins : sm.insns) {
                            if (ins.stdOp == 0xB4 && ins.memberRef.owner == stackName && ins.memberRef.descriptor == "S") {
                                if (const auto* sf = LookupDeclaredField(idx, stackKlass, ins.memberRef.name, "S")) {
                                    map.PutSdkField("ItemStack.damageOrMeta", "ItemStack", stackName, sf->name, "S", sf->offset,
                                                    false, 88, "static", "short metadata/damage read by ()I");
                                }
                            } else if (ins.stdOp == 0xB4 && ins.memberRef.owner == stackName && ins.memberRef.descriptor == "I" &&
                                       !map.sdkFields.count("ItemStack.stackSize")) {
                                if (const auto* sf = LookupDeclaredField(idx, stackKlass, ins.memberRef.name, "I")) {
                                    map.PutSdkField("ItemStack.stackSize", "ItemStack", stackName, sf->name, "I", sf->offset,
                                                    false, 85, "static", "stack count read by ()I");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. EntityItem (dropped items/artifacts within tracking range)
    if (!map.entityName.empty()) {
        std::uintptr_t entityItemVa = 0;
        std::string entityItemReason;
        for (const char* anchor : { "PickupDelay", "EntityItem_Item" }) {
            for (std::uintptr_t kva : idx.ClassesWithString(anchor)) {
                if (idx.InheritsFrom(kva, map.entityName)) {
                    entityItemVa = kva;
                    entityItemReason = std::string("Entity subclass with \"") + anchor + "\" string";
                    break;
                }
            }
            if (entityItemVa != 0) break;
        }
        if (entityItemVa == 0 && map.sdkClasses.count("ItemStack")) {
            const std::string stDesc = "L" + map.sdkClasses["ItemStack"].className + ";";
            const std::string stRetDesc = "()" + stDesc;
            for (std::uintptr_t sub : idx.SubclassesRecursive(map.entityName)) {
                if (idx.InheritsFrom(sub, map.livingBaseName)) continue; // dropped item is direct Entity, not Living
                bool hasStackGetter = false;
                for (const auto& em : idx.MethodsOf(sub)) {
                    if (!em.method.IsStatic() && em.method.descriptor == stRetDesc) { hasStackGetter = true; break; }
                }
                if (!hasStackGetter) {
                    for (const auto& ef : idx.FieldsOf(sub)) {
                        if (!ef.IsStatic() && ef.descriptor == stDesc) { hasStackGetter = true; break; }
                    }
                }
                if (hasStackGetter) {
                    entityItemVa = sub;
                    entityItemReason = "non-living Entity subclass owning/returning ItemStack";
                    break;
                }
            }
        }
        if (entityItemVa != 0) {
            const std::string kn = idx.Jvm().ReadKlassName(entityItemVa);
            map.PutSdkClass("EntityItem", kn, entityItemVa, 95, "static", entityItemReason);
            if (map.sdkClasses.count("ItemStack")) {
                const std::string stDesc = "()L" + map.sdkClasses["ItemStack"].className + ";";
                for (const auto& em : idx.MethodsOf(entityItemVa)) {
                    if (!em.method.IsStatic() && em.method.descriptor == stDesc) {
                        map.PutSdkMethod("EntityItem.getEntityItem", "EntityItem", kn, em.method.name, em.method.descriptor,
                                         em.method.flags, em.method.methodVa, em.method.nmethodVa, em.method.codeSpan,
                                         92, "static", "()ItemStack on EntityItem");
                        break;
                    }
                }
            }
        }
    }

    // 3. Artifact / Signal Detector classes
    for (std::uintptr_t kva : idx.ClassesWithString("tickDetectors")) {
        map.PutSdkClass("DetectorManager", idx.Jvm().ReadKlassName(kva), kva, 93, "static", "\"tickDetectors\" string anchor");
        break;
    }
    const std::string itemClsName = map.sdkClasses.count("Item") ? map.sdkClasses["Item"].className : "";
    for (std::uintptr_t kva : idx.ClassesWithString("ItemTraitSignalDetector")) {
        map.PutSdkClass("SignalDetectorItem", idx.Jvm().ReadKlassName(kva), kva, 94, "static", "\"ItemTraitSignalDetector\" trait anchor");
        break;
    }
    if (!map.sdkClasses.count("SignalDetectorItem") && !itemClsName.empty()) {
        for (std::uintptr_t kva : idx.ClassesWithStringContaining("SignalDetector")) {
            if (idx.InheritsFrom(kva, itemClsName)) {
                map.PutSdkClass("SignalDetectorItem", idx.Jvm().ReadKlassName(kva), kva, 93, "static", "Item subclass with \"SignalDetector\" anchor");
                break;
            }
        }
    }
    for (std::uintptr_t kva : idx.ClassesWithStringContaining("metal_detector.info.active_scan_angle")) {
        map.PutSdkClass("MetalDetectorInfo", idx.Jvm().ReadKlassName(kva), kva, 92, "static", "\"metal_detector.info.active_scan_angle\" string");
        break;
    }
}

} // namespace

void SdkResolvers::RunAll(
    JvmRuntime& jvm,
    StaticIndex& idx,
    StalzoneResolvedMap& map,
    bool verbose
) {
    SyncRuntimeFindingsToSdk(jvm, map);
    ResolveCoreAndStaticCoords(idx, map);
    ResolveMatricesStatic(idx, map);
    ResolveCameraRotationStatic(idx, map);
    ResolveVisibilityStatic(idx, map);
    ResolveAffiliationStatic(idx, map);
    ResolveSkeletonAndBonesStatic(idx, map);
    ResolveEntityBoneAndInterpolationStatic(idx, map);
    ResolveInventoryItemsAndDetectorsStatic(idx, map);

    if (verbose) {
        std::printf("[sdk] Hybrid resolvers finished: %zu classes, %zu methods, %zu fields (%zu dynamic/child-loader classes)\n",
            map.sdkClasses.size(), map.sdkMethods.size(), map.sdkFields.size(), map.dynamicClasses.size());
    }
}

} // namespace szd
