#pragma once

#include "jvm/JvmRuntime.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace szd {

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
    double sampleValue = 0.0;
};

struct WorldContainerDetail {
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

struct LivingTelemetryInfo {
    ResolvedFieldRef yawField;
    ResolvedFieldRef prevYawField;
    ResolvedFieldRef pitchField;
    ResolvedFieldRef prevPitchField;
    ResolvedFieldRef healthDataField;
    std::uintptr_t dataEntryKlass = 0;
    std::string dataEntryClassName;
    std::uint32_t dataEntryTypeClassOff = 0;
    std::uint32_t dataEntryBaseValOff = 0;
    std::uint32_t dataEntryCurValOff = 0;
    std::uint32_t boxedFloatValueOff = 0;
    ResolvedFieldRef healthFallbackFloatField;
    ResolvedFieldRef playerNameField;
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
    CoordAxisCodec coordPrevZ;
    LivingTelemetryInfo telemetry;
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
