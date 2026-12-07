#include "resolver/SdkResolverCommon.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <set>
#include <unordered_set>

namespace szd::detail {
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
                struct LerpCallInfo {
                    CpMemberRef ref;
                    std::vector<AluOp> postOps;
                    CodecProgram postProgram;
                };
                std::vector<LerpCallInfo> coordCalls;
                const auto& ins = mb.insns;
                for (std::size_t i = 0; i < ins.size(); ++i) {
                    if (ins[i].stdOp == 0x67) ++dsub;
                    else if (ins[i].stdOp == 0x6B) ++dmul;
                    else if (ins[i].stdOp == 0x63) ++dadd;
                    else if (ins[i].stdOp == 0x8D) ++f2d;
                    else if ((ins[i].stdOp == 0xB6 || ins[i].stdOp == 0xB7) &&
                             ins[i].memberRef.owner == map.entityName && ins[i].memberRef.descriptor == "()D") {
                        LerpCallInfo info{};
                        info.ref = ins[i].memberRef;
                        if (i + 2 < ins.size() && ins[i + 1].stdOp == 0xB8 &&
                            ins[i + 1].memberRef.owner == "java/lang/Double" &&
                            ins[i + 1].memberRef.name == "doubleToRawLongBits") {
                            std::size_t endIdx = 0;
                            for (std::size_t j = i + 2; j < ins.size(); ++j) {
                                if (ins[j].stdOp == 0xB8 && ins[j].memberRef.owner == "java/lang/Double" &&
                                    ins[j].memberRef.name == "longBitsToDouble") {
                                    endIdx = j;
                                    break;
                                }
                            }
                            if (endIdx != 0) {
                                std::vector<CodecAluStep> steps;
                                (void)BytecodeDecoder::ExtractCoordCodecSteps(ins, i + 1, endIdx, steps);
                                (void)BytecodeDecoder::CompileCodecProgram(ins, 'D', 0, false, info.postProgram, i + 1, endIdx);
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
                                    info.postOps.push_back(ao);
                                }
                            }
                        }
                        coordCalls.push_back(std::move(info));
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

                    // Match Entity ()D getters used in lerp in axis order: prev + (cur - prev) * t
                    auto sameFieldLoc = [&](const FieldChainResult& fc, std::string_view key) -> bool {
                        const auto it = map.sdkFields.find(std::string(key));
                        if (it == map.sdkFields.end()) return false;
                        if (fc.viaHolder != it->second.viaHolder) return false;
                        if (!fc.viaHolder) return fc.offset == it->second.offset;
                        return fc.holderFieldOffset == it->second.holderFieldOffset && fc.offset == it->second.innerFieldOffset;
                    };
                    auto applyPrevFromCall = [&](int axis, const LerpCallInfo& lci, const FieldChainResult& fc) {
                        const char* prevGetNames[3] = { "Entity.getPrevX", "Entity.getPrevY", "Entity.getPrevZ" };
                        const char* prevRawNames[3] = { "Entity.rawPrevX", "Entity.rawPrevY", "Entity.rawPrevZ" };
                        const char* prevAxisNames[3] = { "prevX", "prevY", "prevZ" };
                        CoordAxisCodec* prevCodecs[3] = { &map.coordPrevX, &map.coordPrevY, &map.coordPrevZ };
                        const CoordAxisCodec* curCodecs[3] = { &map.coordX, &map.coordY, &map.coordZ };

                        const auto* gm = idx.FindMethod(map.entityKlass, lci.ref.name, "()D");
                        map.PutSdkMethod(prevGetNames[axis], "Entity", map.entityName, lci.ref.name, lci.ref.descriptor,
                                         gm ? gm->method.flags : 0, gm ? gm->method.methodVa : 0,
                                         gm ? gm->method.nmethodVa : 0, gm ? gm->method.codeSpan : 0,
                                         95, "static", "prev coordinate getter from Entity.getInterpolatedPosition");
                        if (fc.ok) {
                            RecordSdkFieldChain(map, prevRawNames[axis], "Entity", map.entityName, fc, 95, "static",
                                                "prev coordinate field returned by Entity lerp getter");
                        }
                        CoordAxisCodec& dst = *prevCodecs[axis];
                        dst.valid = fc.ok || !lci.postOps.empty() || lci.postProgram.valid;
                        dst.axisName = prevAxisNames[axis];
                        if (fc.ok) {
                            dst.viaHolder = fc.viaHolder;
                            dst.entityFieldOff = fc.viaHolder ? fc.holderFieldOffset : fc.offset;
                            dst.entityFieldName = fc.viaHolder ? fc.holderFieldName : fc.fieldName;
                            dst.holderInnerOff = fc.viaHolder ? fc.offset : 0U;
                            dst.holderInnerName = fc.viaHolder ? fc.fieldName : "";
                            dst.holderClassName = fc.holderClass;
                        }
                        if (gm != nullptr && gm->method.IsCompiled() && gm->method.fromCompiledEntry != 0) {
                            dst.getterMethodEntry = gm->method.fromCompiledEntry;
                        }
                        dst.decodeOps = lci.postOps;
                        dst.program = lci.postProgram;
                        dst.sampleValue = 0.0;
                        const CoordAxisCodec& cur = *curCodecs[axis];
                        dst.usesPositionKey = cur.usesPositionKey || (map.positionKeyField.offset != 0);
                        dst.positionKeyOff = cur.positionKeyOff != 0 ? cur.positionKeyOff : map.positionKeyField.offset;
                    };
                    auto applyCurFromCallIfMissing = [&](int axis, const LerpCallInfo& lci, const FieldChainResult& fc) {
                        const char* curGetNames[3] = { "Entity.getX", "Entity.getY", "Entity.getZ" };
                        const char* curRawNames[3] = { "Entity.rawX", "Entity.rawY", "Entity.rawZ" };
                        const auto* gm = idx.FindMethod(map.entityKlass, lci.ref.name, "()D");
                        if (!map.sdkMethods.count(curGetNames[axis])) {
                            map.PutSdkMethod(curGetNames[axis], "Entity", map.entityName, lci.ref.name, lci.ref.descriptor,
                                             gm ? gm->method.flags : 0, gm ? gm->method.methodVa : 0,
                                             gm ? gm->method.nmethodVa : 0, gm ? gm->method.codeSpan : 0,
                                             94, "static", "coordinate getter from Entity.getInterpolatedPosition");
                        }
                        if (fc.ok && !map.sdkFields.count(curRawNames[axis])) {
                            RecordSdkFieldChain(map, curRawNames[axis], "Entity", map.entityName, fc, 94, "static",
                                                "raw coordinate field from Entity.getInterpolatedPosition");
                        }
                    };

                    if (coordCalls.size() == 9) {
                        for (int axis = 0; axis < 3; ++axis) {
                            const auto& prevCall = coordCalls[static_cast<std::size_t>(axis) * 3U];
                            const auto& curCall  = coordCalls[static_cast<std::size_t>(axis) * 3U + 1U];
                            const auto fcPrev = ResolveFieldReturnedByMethod(idx, map.entityKlass, prevCall.ref.name, prevCall.ref.descriptor);
                            const auto fcCur  = ResolveFieldReturnedByMethod(idx, map.entityKlass, curCall.ref.name, curCall.ref.descriptor);
                            applyCurFromCallIfMissing(axis, curCall, fcCur);
                            applyPrevFromCall(axis, prevCall, fcPrev);
                        }
                    } else if (coordCalls.size() == 6) {
                        const char* curGetNames[3] = { "Entity.getX", "Entity.getY", "Entity.getZ" };
                        for (int axis = 0; axis < 3; ++axis) {
                            const auto& c0 = coordCalls[static_cast<std::size_t>(axis) * 2U];
                            const auto& c1 = coordCalls[static_cast<std::size_t>(axis) * 2U + 1U];
                            const auto knownIt = map.sdkMethods.find(curGetNames[axis]);
                            const bool c0IsCur = (knownIt != map.sdkMethods.end() && knownIt->second.name == c0.ref.name);
                            const auto& prevCall = c0IsCur ? c1 : c0;
                            const auto& curCall  = c0IsCur ? c0 : c1;
                            const auto fcPrev = ResolveFieldReturnedByMethod(idx, map.entityKlass, prevCall.ref.name, prevCall.ref.descriptor);
                            const auto fcCur  = ResolveFieldReturnedByMethod(idx, map.entityKlass, curCall.ref.name, curCall.ref.descriptor);
                            applyCurFromCallIfMissing(axis, curCall, fcCur);
                            applyPrevFromCall(axis, prevCall, fcPrev);
                        }
                    } else {
                        std::vector<std::pair<LerpCallInfo, FieldChainResult>> uniqueGetters;
                        for (const auto& cg : coordCalls) {
                            bool dup = false;
                            for (const auto& [prevCg, _] : uniqueGetters) {
                                if (prevCg.ref.name == cg.ref.name && prevCg.ref.descriptor == cg.ref.descriptor) { dup = true; break; }
                            }
                            if (dup) continue;
                            const auto fc = ResolveFieldReturnedByMethod(idx, map.entityKlass, cg.ref.name, cg.ref.descriptor);
                            if (fc.ok) uniqueGetters.emplace_back(cg, fc);
                        }
                        if (uniqueGetters.size() < 4) {
                            for (const auto& em : idx.MethodsOf(map.entityKlass)) {
                                if (em.method.IsStatic() || em.method.descriptor != "()D") continue;
                                bool seen = false;
                                for (const auto& [ug, _] : uniqueGetters) {
                                    if (ug.ref.name == em.method.name) { seen = true; break; }
                                }
                                if (seen) continue;
                                const auto fc = ResolveFieldReturnedByMethod(idx, map.entityKlass, em.method.name, "()D");
                                if (fc.ok && fc.fieldDesc == "D") {
                                    LerpCallInfo lci{};
                                    lci.ref.valid = true;
                                    lci.ref.isMethod = true;
                                    lci.ref.owner = map.entityName;
                                    lci.ref.name = em.method.name;
                                    lci.ref.descriptor = "()D";
                                    uniqueGetters.emplace_back(std::move(lci), fc);
                                }
                            }
                        }
                        const std::uint32_t rawYHolderOff = map.sdkFields.count("Entity.rawY") ? map.sdkFields["Entity.rawY"].holderFieldOffset : 0;
                        const bool rawYViaHolder = map.sdkFields.count("Entity.rawY") && map.sdkFields["Entity.rawY"].viaHolder;
                        for (const auto& [cg, fc] : uniqueGetters) {
                            if (sameFieldLoc(fc, "Entity.rawX") || sameFieldLoc(fc, "Entity.rawY") ||
                                sameFieldLoc(fc, "Entity.rawZ") || sameFieldLoc(fc, "Entity.rawPrevZ")) {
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
        if (!map.sdkFields.count("Entity.rawPrevY") && !map.sdkFields.count("Entity.rawPrevX")) {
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
        }
        // Populate coordPrevX / coordPrevY / coordPrevZ codecs from resolved prev fields only if lerp didn't populate them
        auto fillPrevCodec = [&](CoordAxisCodec& dst, const char* axName, const char* sdkFieldKey, const CoordAxisCodec& curAxis) {
            if (dst.valid && (!dst.decodeOps.empty() || dst.program.valid) && dst.getterMethodEntry != 0) return;
            const auto fit = map.sdkFields.find(sdkFieldKey);
            if (fit == map.sdkFields.end()) return;
            const auto& f = fit->second;
            const std::uint32_t newEntOff = f.viaHolder ? f.holderFieldOffset : f.offset;
            const std::uint32_t newInnOff = f.viaHolder ? f.innerFieldOffset : 0U;
            const bool sameLocation = dst.valid && dst.viaHolder == f.viaHolder &&
                                      dst.entityFieldOff == newEntOff && dst.holderInnerOff == newInnOff;
            dst.valid = true;
            dst.axisName = axName;
            dst.viaHolder = f.viaHolder;
            dst.entityFieldOff = newEntOff;
            dst.entityFieldName = f.viaHolder ? f.holderFieldName : f.name;
            dst.holderInnerOff = newInnOff;
            dst.holderInnerName = f.viaHolder ? f.innerFieldName : "";
            dst.holderClassName = f.holderClass;
            if (!sameLocation) {
                dst.decodeOps.clear();
                dst.program = CodecProgram{};
            }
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

} // namespace szd::detail
