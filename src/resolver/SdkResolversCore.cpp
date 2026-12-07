#include "resolver/SdkResolverCommon.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <set>
#include <unordered_set>

namespace szd::detail {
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

} // namespace szd::detail
