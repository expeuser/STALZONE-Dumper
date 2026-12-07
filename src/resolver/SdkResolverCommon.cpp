#include "resolver/SdkResolverCommon.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <set>
#include <unordered_set>

namespace szd::detail {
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
    int depth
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
        syncCoord("Entity.rawPrevX", map.coordPrevX);
        syncCoord("Entity.rawPrevY", map.coordPrevY);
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
} // namespace szd::detail
