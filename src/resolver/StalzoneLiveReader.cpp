#include "resolver/StalzoneResolver.hpp"
#include "resolver/StalzoneResolverInternal.hpp"
#include "common/StringUtil.hpp"
#include "core/ProcessReader.hpp"
#include "emu/RemoteEmulator.hpp"

#include <cmath>
#include <cstring>

namespace szd {

bool StalzoneResolver::ReadMatrix4fObj(
    std::uintptr_t matObjVa,
    const std::vector<JavaField>& fields,
    std::array<float, 16>& outM
) const {
    if (matObjVa == 0) return false;
    std::size_t i = 0;
    for (const auto& f : fields) {
        if (!f.IsStatic() && f.descriptor == "F" && i < 16) {
            const auto v = rt_.ReadFloatField(matObjVa, f.offset);
            if (!v.has_value()) return false;
            outM[i++] = *v;
        }
    }
    return i == 16;
}

bool StalzoneResolver::ReadMatrix4fByOffsets(
    std::uintptr_t matObjVa,
    const std::array<std::uint32_t, 16>& offsets,
    std::array<float, 16>& outM
) const {
    if (matObjVa == 0) return false;
    for (std::size_t i = 0; i < 16; ++i) {
        if (offsets[i] == 0) return false;
        const auto v = rt_.ReadFloatField(matObjVa, offsets[i]);
        if (!v.has_value()) return false;
        outM[i] = *v;
    }
    return true;
}

bool StalzoneResolver::DecodeAxisValue(
    std::uintptr_t entityObjVa,
    const CoordAxisCodec& codec,
    double& outVal
) const {
    if (entityObjVa == 0 || !codec.valid) return false;
    if (codec.getterMethodEntry != 0) {
        std::uint64_t rax = 0, xmm0 = 0;
        if (rt_.Emu().EmulateJitMethod(codec.getterMethodEntry, entityObjVa, 0, 0, 0, 0, rax, xmm0, nullptr, 3000)) {
            if (codec.program.valid) {
                std::uint64_t outBits = 0;
                if (EvalCodecProgram(codec.program, xmm0, 0, outBits)) {
                    double d = 0.0;
                    std::memcpy(&d, &outBits, sizeof(double));
                    if (std::isfinite(d) && std::fabs(d) <= 500000.0 && (d == 0.0 || std::fabs(d) >= 1e-4)) {
                        outVal = d;
                        return true;
                    }
                }
            }
            if (resolver_detail::DecodeBitsToWorldDouble(xmm0, codec.decodeOps, outVal)) return true;
        }
    }
    if (codec.entityFieldOff != 0 && (!codec.decodeOps.empty() || codec.program.valid)) {
        std::uintptr_t targetObj = entityObjVa;
        std::uint32_t targetOff = codec.entityFieldOff;
        if (codec.viaHolder) {
            const auto hOpt = rt_.ReadOopField(entityObjVa, codec.entityFieldOff);
            if (!hOpt.has_value() || *hOpt == 0 || codec.holderInnerOff == 0) return false;
            targetObj = *hOpt;
            targetOff = codec.holderInnerOff;
        }
        const auto rawBitsOpt = rt_.Proc().Read<std::uint64_t>(targetObj + targetOff, false);
        if (!rawBitsOpt.has_value()) return false;
        std::uint64_t rawBits = *rawBitsOpt;
        if (codec.usesPositionKey && codec.positionKeyOff != 0) {
            const auto keyOpt = rt_.Proc().Read<std::uint64_t>(entityObjVa + codec.positionKeyOff, false);
            if (keyOpt.has_value()) rawBits ^= *keyOpt;
        }
        if (codec.program.valid) {
            std::uint64_t outBits = 0;
            if (EvalCodecProgram(codec.program, rawBits, 0, outBits)) {
                double d = 0.0;
                std::memcpy(&d, &outBits, sizeof(double));
                if (std::isfinite(d) && std::fabs(d) < 1e9) {
                    outVal = d;
                    return true;
                }
            }
        }
        if (!codec.decodeOps.empty()) {
            return resolver_detail::DecodeBitsToWorldDouble(rawBits, codec.decodeOps, outVal);
        }
    }
    return false;
}

bool StalzoneResolver::DecodeEntityPosition(
    std::uintptr_t entityObjVa,
    const StalzoneResolvedMap& map,
    double& outX,
    double& outY,
    double& outZ
) const {
    return DecodeAxisValue(entityObjVa, map.coordX, outX) &&
           DecodeAxisValue(entityObjVa, map.coordY, outY) &&
           DecodeAxisValue(entityObjVa, map.coordZ, outZ);
}

std::optional<float> StalzoneResolver::ReadEntityHealth(
    std::uintptr_t entityObjVa,
    const StalzoneResolvedMap& map
) const {
    if (entityObjVa == 0) return std::nullopt;
    const auto& t = map.telemetry;
    if (t.healthDataField.offset != 0 && t.dataEntryCurValOff != 0 && t.boxedFloatValueOff != 0) {
        if (const auto entryOpt = rt_.ReadOopField(entityObjVa, t.healthDataField.offset); entryOpt.has_value() && *entryOpt != 0) {
            if (const auto floatObj = rt_.ReadOopField(*entryOpt, t.dataEntryCurValOff); floatObj.has_value() && *floatObj != 0) {
                if (auto fv = rt_.ReadFloatField(*floatObj, t.boxedFloatValueOff); fv.has_value() && std::isfinite(*fv)) {
                    return fv;
                }
            }
        }
    }
    if (t.healthFallbackFloatField.offset != 0) {
        if (auto fv = rt_.ReadFloatField(entityObjVa, t.healthFallbackFloatField.offset); fv.has_value() && std::isfinite(*fv)) {
            return fv;
        }
    }
    return std::nullopt;
}

std::string StalzoneResolver::ReadEntityDisplayName(
    std::uintptr_t entityObjVa,
    const StalzoneResolvedMap& map
) const {
    if (entityObjVa == 0) return {};
    const std::uintptr_t ek = rt_.ReadObjectKlass(entityObjVa);
    if (ek == 0) return {};
    if (map.entityPlayerKlass != 0 && rt_.IsSubclassOf(ek, map.entityPlayerKlass) && map.telemetry.playerNameField.offset != 0) {
        if (map.telemetry.playerNameViaHolder && map.telemetry.playerNameHolderOff != 0) {
            if (const auto hOpt = rt_.ReadOopField(entityObjVa, map.telemetry.playerNameHolderOff); hOpt.has_value() && *hOpt != 0) {
                if (const auto so = rt_.ReadOopField(*hOpt, map.telemetry.playerNameField.offset); so.has_value() && *so != 0) {
                    if (auto s = rt_.ReadJavaString(*so); s.has_value() && !s->empty()) return *s;
                }
            }
        } else {
            if (const auto so = rt_.ReadOopField(entityObjVa, map.telemetry.playerNameField.offset); so.has_value() && *so != 0) {
                if (auto s = rt_.ReadJavaString(*so); s.has_value() && !s->empty()) return *s;
            }
        }
    }
    std::string constTag;
    if (map.telemetry.entityConstTagField.offset != 0) {
        if (const auto cso = rt_.ReadOopField(entityObjVa, map.telemetry.entityConstTagField.offset); cso.has_value() && *cso != 0) {
            constTag = rt_.ReadJavaString(*cso).value_or("");
        }
    }
    for (std::uintptr_t kva : rt_.SuperChain(ek)) {
        if (kva == map.entityKlass) break;
        const auto* lc = rt_.FindClassByKlassVa(kva);
        if (lc == nullptr || IsLibraryOrJdkClass(lc->internalName)) continue;
        for (const auto& f : rt_.ReadDeclaredFields(kva)) {
            if (f.IsStatic() || f.descriptor != "Ljava/lang/String;") continue;
            if (const auto so = rt_.ReadOopField(entityObjVa, f.offset); so.has_value() && *so != 0) {
                if (auto s = rt_.ReadJavaString(*so); s.has_value() && !s->empty() && *s != constTag) {
                    return *s;
                }
            }
        }
    }
    return {};
}

bool StalzoneResolver::ReadEntityRotation(
    std::uintptr_t entityObjVa,
    const StalzoneResolvedMap& map,
    float& outYaw,
    float& outPitch
) const {
    if (entityObjVa == 0) return false;
    auto readChannel = [&](const ResolvedFieldRef& ref, const RotChannelInfo& ch, float& outVal) -> bool {
        if (!ch.viaHolder && !ch.hasCipher && ref.offset != 0) {
            const auto v = rt_.ReadFloatField(entityObjVa, ref.offset);
            if (v.has_value() && std::isfinite(*v)) {
                outVal = *v;
                return true;
            }
        }
        if (ch.viaHolder && ch.holderFieldOffset != 0 && ch.innerFieldOffset != 0) {
            if (const auto hOpt = rt_.ReadOopField(entityObjVa, ch.holderFieldOffset); hOpt.has_value() && *hOpt != 0) {
                if (!ch.hasCipher) {
                    const auto v = rt_.ReadFloatField(*hOpt, ch.innerFieldOffset);
                    if (v.has_value() && std::isfinite(*v)) {
                        outVal = *v;
                        return true;
                    }
                } else if (ch.floatCodecVerified) {
                    const auto rawU32 = rt_.Proc().Read<std::uint32_t>(*hOpt + ch.innerFieldOffset, false);
                    float f = 0.0f;
                    if (rawU32.has_value() && resolver_detail::DecodeFloatWithChannel(*rawU32, ch, f)) {
                        outVal = f;
                        return true;
                    }
                }
            }
        }
        if (ch.getterCompiledEntry != 0) {
            std::uint64_t rax = 0, xmm0 = 0;
            if (rt_.Emu().EmulateJitMethod(ch.getterCompiledEntry, entityObjVa, 0, 0, 0, 0, rax, xmm0, nullptr, 3000)) {
                const std::uint32_t bits = static_cast<std::uint32_t>(xmm0 & 0xFFFFFFFFULL);
                float f = 0.0f;
                std::memcpy(&f, &bits, sizeof(float));
                if (std::isfinite(f)) {
                    outVal = f;
                    return true;
                }
            }
        }
        return false;
    };
    return readChannel(map.telemetry.yawField, map.telemetry.yawChan, outYaw) &&
           readChannel(map.telemetry.pitchField, map.telemetry.pitchChan, outPitch);
}

} // namespace szd
