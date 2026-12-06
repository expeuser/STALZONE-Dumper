#pragma once

#include "jvm/JvmRuntime.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace szd {

struct VariantCandidate {
    std::string symbolName;
    std::uintptr_t address = 0;
    std::uint32_t offset = 0;
    int score = 0;
    std::string source;
    std::string evidence;
};

struct SdkClassEntry {
    std::string roleKey;
    std::string className;
    std::uintptr_t klassVa = 0;
    int confidence = 0;
    std::string source;
    std::string evidence;
    std::vector<VariantCandidate> variants;
};

struct SdkMethodEntry {
    std::string roleKey;
    std::string ownerKey;
    std::string ownerClass;
    std::string name;
    std::string descriptor;
    std::uint16_t accessFlags = 0;
    std::uintptr_t methodVa = 0;
    std::uintptr_t nmethodVa = 0;
    std::uint32_t codeSpan = 0;
    int confidence = 0;
    std::string source;
    std::string evidence;
    std::vector<VariantCandidate> variants;
};

struct SdkFieldEntry {
    std::string roleKey;
    std::string ownerKey;
    std::string ownerClass;
    std::string name;
    std::string descriptor;
    std::uint32_t offset = 0;
    bool isStatic = false;
    bool viaHolder = false;
    std::string holderClass;
    std::string holderFieldName;
    std::uint32_t holderFieldOffset = 0;
    std::string innerFieldName;
    std::uint32_t innerFieldOffset = 0;
    int confidence = 0;
    std::string source;
    std::string evidence;
    std::vector<VariantCandidate> variants;
};

struct SdkDynamicClassRecord {
    std::string className;
    std::uintptr_t klassVa = 0;
    std::uintptr_t loaderDataVa = 0;
    bool isSystemLoader = false;
    bool isTemporaryOrChildLoader = false;
    bool collectedLater = false;
};

struct ResolvedFieldRef {
    std::string name;
    std::string descriptor;
    std::uint32_t offset = 0;
    bool isStatic = false;
    std::uintptr_t sampleValue = 0;
};

struct AluOp {
    enum class Kind { AddImm, SubImm, XorImm, RolImm, RorImm };
    Kind kind = Kind::XorImm;
    std::uint64_t imm = 0;
};

// General postfix stack codec VM matching STALZONE obfuscated T m(T, int) transforms.
enum class CodecOp : std::uint8_t {
    Value, Key, IConst, LConst,
    IAdd, ISub, IMul, IAnd, IOr, IXor, IShl, IShr, IUShr, INeg,
    LAdd, LSub, LMul, LAnd, LOr, LXor, LShl, LShr, LUShr, LNeg,
    I2L, L2I, I2B, I2C, I2S
};

struct CodecInsn {
    CodecOp op = CodecOp::Value;
    std::int64_t operand = 0;
};

struct CodecProgram {
    bool valid = false;
    char type = 'I'; // 'I', 'J', 'F', 'D'
    std::int32_t keyArg = 0;
    std::vector<CodecInsn> insns;
};

[[nodiscard]] bool EvalCodecProgram(
    const CodecProgram& prog,
    std::uint64_t rawBits,
    std::int32_t keyVal,
    std::uint64_t& outBits
) noexcept;

struct CoordAxisCodec {
    std::string axisName;
    bool valid = false;
    bool viaHolder = false;
    std::uint32_t entityFieldOff = 0;
    std::string entityFieldName;
    std::uint32_t holderInnerOff = 0;
    std::string holderInnerName;
    std::uintptr_t holderKlassVa = 0;
    std::string holderClassName;
    std::uintptr_t getterMethodEntry = 0;
    std::size_t getterMethodIdx = 0;
    std::uint32_t keySalt = 0;
    std::vector<AluOp> decodeOps;
    CodecProgram program;
    double sampleValue = 0.0;
    bool usesPositionKey = false;
    std::uint32_t positionKeyOff = 0;
};

struct WorldContainerDetail {
    std::string role = "other"; // "players", "entities", or "other"
    std::string worldFieldName;
    std::uint32_t worldFieldOff = 0;
    std::string containerClass;
    std::uintptr_t containerKlassVa = 0;
    std::uint32_t arrayFieldOff = 0;
    std::string arrayFieldName;
    std::uint32_t arrayLength = 0;
    std::uint32_t sizeFieldOff = 0;
    std::string sizeFieldName;
    std::uint32_t keyArrayFieldOff = 0;
    std::string keyArrayFieldName;
    std::size_t liveCount = 0;
};

struct RotChannelInfo {
    bool viaHolder = false;
    std::uint32_t holderFieldOffset = 0;
    std::uint32_t innerFieldOffset = 0;
    bool hasCipher = false;
    std::uintptr_t getterCompiledEntry = 0;
    bool floatCodecVerified = false;
    std::vector<AluOp> floatDecodeOps;
    CodecProgram floatProgram;
    std::vector<std::pair<std::string, CodecProgram>> floatCandidatePrograms;
    std::uint32_t cipherFieldOffset = 0;
    std::string cipherOwnerClass;
    std::string cipherMethodName;
    std::string cipherMethodDesc;
    std::int32_t cipherKeyArg = 0;
    bool hasCipherKeyArg = false;
};

struct LivingTelemetryInfo {
    ResolvedFieldRef yawField;
    ResolvedFieldRef prevYawField;
    ResolvedFieldRef pitchField;
    ResolvedFieldRef prevPitchField;
    RotChannelInfo yawChan;
    RotChannelInfo prevYawChan;
    RotChannelInfo pitchChan;
    RotChannelInfo prevPitchChan;
    ResolvedFieldRef healthDataField;
    std::uintptr_t dataEntryKlass = 0;
    std::string dataEntryClassName;
    std::uint32_t dataEntryTypeClassOff = 0;
    std::uint32_t dataEntryBaseValOff = 0;
    std::uint32_t dataEntryCurValOff = 0;
    std::uint32_t boxedFloatValueOff = 0;
    ResolvedFieldRef healthFallbackFloatField;
    ResolvedFieldRef playerNameField;
    bool playerNameViaHolder = false;
    std::uint32_t playerNameHolderOff = 0;
    std::string localPlayerNameStr;
    ResolvedFieldRef entityConstTagField;
};

struct MatrixCandidate {
    std::string ownerClass;
    std::string fieldName;
    std::string role;
    std::uintptr_t fieldOwnerMirrorVa = 0;
    std::uint32_t staticFieldOff = 0;
    std::uintptr_t matrixKlassVa = 0;
    bool columnMajorResolved = false;
    std::array<std::uint32_t, 16> floatFieldOffsets{};
    std::array<float, 16> liveValues{};
};

struct AnchorMatchInfo {
    std::string decryptorClass;
    std::string decryptorField;
    std::uintptr_t decryptorKlassVa = 0;
    std::uint32_t decryptorFieldOff = 0;
    std::size_t stringTableSize = 0;
    std::uint8_t sipushOpcode = 0;
    std::uint8_t aaloadOpcode = 0;
};

struct StalzoneResolvedMap {
    AnchorMatchInfo anchors;

    std::uintptr_t minecraftKlass = 0;
    std::string minecraftName;
    ResolvedFieldRef mcInstanceField;
    std::uintptr_t mcInstanceObj = 0;

    std::uintptr_t entityPlayerKlass = 0;
    std::string entityPlayerName;

    std::uintptr_t livingEntityKlass = 0;
    std::string livingEntityName;

    std::uintptr_t livingBaseKlass = 0;
    std::string livingBaseName;

    std::uintptr_t entityKlass = 0;
    std::string entityName;
    std::vector<JavaField> entityFields;

    std::uintptr_t localPlayerKlass = 0;
    std::string localPlayerName;
    ResolvedFieldRef mcPlayerField;
    std::uintptr_t localPlayerObj = 0;

    std::uintptr_t worldClientKlass = 0;
    std::string worldClientName;
    std::uintptr_t worldKlass = 0;
    std::string worldName;
    ResolvedFieldRef mcWorldField;
    std::uintptr_t worldObj = 0;
    std::vector<ResolvedFieldRef> worldListFields;
    std::vector<WorldContainerDetail> worldContainerDetails;

    std::vector<std::uintptr_t> matrixStackKlasses;
    std::uintptr_t matrix4fKlass = 0;
    std::string matrix4fName;
    bool matrix4fColMajorOk = false;
    std::array<std::uint32_t, 16> matrix4fColMajorOffsets{};
    std::array<std::string, 16> matrix4fColMajorNames{};
    std::vector<MatrixCandidate> staticMatrices;
    std::vector<std::string> stringTable;

    CoordAxisCodec coordX;
    CoordAxisCodec coordY;
    CoordAxisCodec coordZ;
    CoordAxisCodec coordPrevX;
    CoordAxisCodec coordPrevY;
    CoordAxisCodec coordPrevZ;
    ResolvedFieldRef positionKeyField;
    LivingTelemetryInfo telemetry;
    std::string clientEdition = "unknown"; // "global", "ru", or "unknown"

    // Unified Static + Runtime + Multi-Variant SDK Registries
    std::map<std::string, SdkClassEntry> sdkClasses;
    std::map<std::string, SdkMethodEntry> sdkMethods;
    std::map<std::string, SdkFieldEntry> sdkFields;
    std::vector<SdkDynamicClassRecord> dynamicClasses;

    void PutSdkClass(std::string roleKey, std::string className, std::uintptr_t klassVa,
                     int confidence, std::string source, std::string evidence) {
        auto& dst = sdkClasses[roleKey];
        if (dst.roleKey.empty()) dst.roleKey = roleKey;
        const bool alreadyVariant = std::any_of(dst.variants.begin(), dst.variants.end(), [&](const VariantCandidate& v) {
            return v.symbolName == className && v.address == klassVa;
        });
        if (!alreadyVariant) {
            dst.variants.push_back(VariantCandidate{ className, klassVa, 0, confidence, source, evidence });
        }
        if (dst.className.empty() || confidence >= dst.confidence) {
            if (!dst.source.empty() && dst.source != source && dst.className == className) {
                dst.source = "static+runtime";
                dst.confidence = (std::max)(dst.confidence, confidence);
            } else {
                dst.className = std::move(className);
                dst.klassVa = klassVa;
                dst.confidence = confidence;
                dst.source = std::move(source);
            }
            dst.evidence = std::move(evidence);
        }
    }

    void PutSdkMethod(std::string roleKey, std::string ownerKey, std::string ownerClass,
                      std::string name, std::string descriptor, std::uint16_t accessFlags,
                      std::uintptr_t methodVa, std::uintptr_t nmethodVa, std::uint32_t codeSpan,
                      int confidence, std::string source, std::string evidence) {
        auto& dst = sdkMethods[roleKey];
        if (dst.roleKey.empty()) dst.roleKey = roleKey;
        const std::string sym = ownerClass + "." + name + descriptor;
        const bool alreadyVariant = std::any_of(dst.variants.begin(), dst.variants.end(), [&](const VariantCandidate& v) {
            return v.symbolName == sym && v.address == methodVa;
        });
        if (!alreadyVariant) {
            dst.variants.push_back(VariantCandidate{ sym, methodVa, codeSpan, confidence, source, evidence });
        }
        if (dst.name.empty() || confidence >= dst.confidence) {
            dst.ownerKey = std::move(ownerKey);
            dst.ownerClass = std::move(ownerClass);
            dst.name = std::move(name);
            dst.descriptor = std::move(descriptor);
            dst.accessFlags = accessFlags;
            dst.methodVa = methodVa;
            dst.nmethodVa = nmethodVa;
            dst.codeSpan = codeSpan;
            dst.confidence = confidence;
            dst.source = (!dst.source.empty() && dst.source != source) ? "static+runtime" : std::move(source);
            dst.evidence = std::move(evidence);
        }
    }

    void PutSdkField(std::string roleKey, std::string ownerKey, std::string ownerClass,
                     std::string name, std::string descriptor, std::uint32_t offset, bool isStatic,
                     int confidence, std::string source, std::string evidence) {
        auto& dst = sdkFields[roleKey];
        if (dst.roleKey.empty()) dst.roleKey = roleKey;
        const std::string sym = ownerClass + "." + name + ":" + descriptor;
        const bool alreadyVariant = std::any_of(dst.variants.begin(), dst.variants.end(), [&](const VariantCandidate& v) {
            return v.symbolName == sym && v.offset == offset;
        });
        if (!alreadyVariant) {
            dst.variants.push_back(VariantCandidate{ sym, 0, offset, confidence, source, evidence });
        }
        if (dst.name.empty() || confidence >= dst.confidence) {
            dst.ownerKey = std::move(ownerKey);
            dst.ownerClass = std::move(ownerClass);
            dst.name = std::move(name);
            dst.descriptor = std::move(descriptor);
            dst.offset = offset;
            dst.isStatic = isStatic;
            dst.confidence = confidence;
            dst.source = (!dst.source.empty() && dst.source != source) ? "static+runtime" : std::move(source);
            dst.evidence = std::move(evidence);
        }
    }
};

class StalzoneResolver {
public:
    explicit StalzoneResolver(JvmRuntime& rt) noexcept : rt_(rt) {}

    bool ResolveAll(StalzoneResolvedMap& outMap, bool verbose = true);
    void PrintSummary(const StalzoneResolvedMap& map) const;
    bool WriteJsonReport(const std::string& path, const JvmLayout& layout, const StalzoneResolvedMap& map) const;
    bool WriteTextReport(
        const std::string& path,
        std::uint32_t pid,
        const std::string& processPath,
        const JvmLayout& layout,
        const StalzoneResolvedMap& map
    );
    bool WriteStringTableFile(const std::string& path, const StalzoneResolvedMap& map) const;
    void WatchLiveLoop(const StalzoneResolvedMap& map) const;

    [[nodiscard]] bool DecodeEntityPosition(
        std::uintptr_t entityObjVa,
        const StalzoneResolvedMap& map,
        double& outX,
        double& outY,
        double& outZ
    ) const;
    [[nodiscard]] bool DecodeAxisValue(
        std::uintptr_t entityObjVa,
        const CoordAxisCodec& codec,
        double& outVal
    ) const;
    [[nodiscard]] std::optional<float> ReadEntityHealth(
        std::uintptr_t entityObjVa,
        const StalzoneResolvedMap& map
    ) const;
    [[nodiscard]] std::string ReadEntityDisplayName(
        std::uintptr_t entityObjVa,
        const StalzoneResolvedMap& map
    ) const;
    [[nodiscard]] bool ReadEntityRotation(
        std::uintptr_t entityObjVa,
        const StalzoneResolvedMap& map,
        float& outYaw,
        float& outPitch
    ) const;

private:
    bool ReadMatrix4fObj(std::uintptr_t matObjVa, const std::vector<JavaField>& fields, std::array<float, 16>& outM) const;
    bool ReadMatrix4fByOffsets(std::uintptr_t matObjVa, const std::array<std::uint32_t, 16>& offsets, std::array<float, 16>& outM) const;

    JvmRuntime& rt_;
};

} // namespace szd
