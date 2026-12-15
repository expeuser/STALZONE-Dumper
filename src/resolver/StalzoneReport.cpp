#include "resolver/StalzoneResolver.hpp"
#include "resolver/StalzoneResolverInternal.hpp"

#include <Windows.h>
#include <array>
#include <atomic>
#include <cstdio>

namespace szd {

namespace {

std::atomic<bool> g_watchStopRequested{ false };

BOOL WINAPI WatchConsoleCtrlHandler(DWORD ctrlType) noexcept {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
        g_watchStopRequested.store(true, std::memory_order_relaxed);
        return TRUE;
    }
    return FALSE;
}

} // namespace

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
                cc->getterMethodIdx, cc->keySalt, resolver_detail::FormatAluOps(cc->decodeOps).c_str(), cc->sampleValue);
        } else {
            std::printf("    %-10s    : Entity+0x%X (%s) | m#%zu salt=0x%08X ops=[%s] = %.3f\n",
                cc->axisName.c_str(), cc->entityFieldOff, cc->entityFieldName.c_str(),
                cc->getterMethodIdx, cc->keySalt, resolver_detail::FormatAluOps(cc->decodeOps).c_str(), cc->sampleValue);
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
    g_watchStopRequested.store(false, std::memory_order_relaxed);
    SetConsoleCtrlHandler(WatchConsoleCtrlHandler, TRUE);
    const MatrixCandidate* viewMat = nullptr;
    for (const auto& m : map.staticMatrices) {
        if (m.role == "ViewMatrix") { viewMat = &m; break; }
    }
    if (viewMat == nullptr && !map.staticMatrices.empty()) viewMat = &map.staticMatrices.front();

    while (!g_watchStopRequested.load(std::memory_order_relaxed)) {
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
    SetConsoleCtrlHandler(WatchConsoleCtrlHandler, FALSE);
    std::printf("\n[WATCH] Stopped cleanly.\n");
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

} // namespace szd
