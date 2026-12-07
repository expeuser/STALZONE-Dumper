#include "resolver/SdkResolverCommon.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <set>
#include <unordered_set>

namespace szd::detail {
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
} // namespace szd::detail
