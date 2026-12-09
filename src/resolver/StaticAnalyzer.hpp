#pragma once

#include "jvm/JvmRuntime.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace szd {

struct CodecProgram;

// Canonical JVM instruction decoded from live HotSpot ConstMethod bytecodes.
struct DecodedInsn {
    std::uint32_t pc = 0;
    std::uint8_t rawOp = 0;
    std::uint8_t stdOp = 0;
    std::uint8_t length = 1;
    std::int32_t intVal = 0;
    float floatVal = 0.0f;
    double doubleVal = 0.0;
    std::int64_t longVal = 0;
    std::uint16_t cpIdx = 0;
    bool isFusedAload0Getfield = false;
    bool isNumericConst = false;
    bool isLocalLoad = false;
    bool isLocalStore = false;
    CpMemberRef memberRef;
    std::string typeName;
    std::string stringVal;
    std::int32_t switchDefaultPc = -1;
    std::vector<std::pair<std::int32_t, std::int32_t>> switchCases;
};

// Pure arithmetic operation inside a decoded coordinate / field codec pipeline.
struct CodecAluStep {
    enum class Kind { Add, Sub, Xor, Rol, Ror };
    Kind kind = Kind::Xor;
    std::uint64_t imm = 0;
    std::uint32_t rot = 0;
};

struct StaticCoordCodecProgram {
    bool valid = false;
    std::uint64_t postXorConst = 0; // simplified/exact sequential ALU stages
    std::vector<CodecAluStep> steps;
    [[nodiscard]] double Eval(double rawBitsVal, std::uint64_t key) const noexcept;
};

// Decodes live STALZONE HotSpot bytecodes into canonical JVM instructions.
class BytecodeDecoder {
public:
    void LoadStaticDefaults() noexcept;
    void LoadStandardJvmDefaults() noexcept;
    bool Calibrate(JvmRuntime& jvm);
    [[nodiscard]] bool IsCalibrated() const noexcept { return calibrated_; }
    [[nodiscard]] bool IsUsingStandardOpcodes() const noexcept { return usingStandardOpcodes_; }

    void SetStringDecryptor(
        std::string ownerClass,
        std::string fieldName,
        const std::vector<std::string>* table
    );

    // Decodes a method's ConstMethod bytecodes using its ConstantPool & ConstantPoolCache.
    // Fused aload_0+getfield instructions expand into [aload_0, getfield] with sequential PCs.
    // If string decryptor is configured, collapses [getstatic table; intConst; aaload] -> ldc stringVal.
    [[nodiscard]] std::vector<DecodedInsn> Decode(
        const JavaMethod& method,
        const ConstantPoolData* cp
    ) const;

    // Extracts decrypted string table indices referenced by a raw bytecode buffer.
    void ExtractDecryptorStrings(
        const std::vector<std::uint8_t>& rawBytecodes,
        const ConstantPoolData* cp,
        std::vector<std::string>& outStrings
    ) const;

    // Decodes straight-line post-doubleToRawLongBits coordinate ALU pipeline if present.
    [[nodiscard]] static bool ExtractCoordCodecSteps(
        const std::vector<DecodedInsn>& insns,
        std::size_t startIdx,
        std::size_t endIdx,
        std::vector<CodecAluStep>& outSteps
    );

    // Decodes straight-line 32-bit float cipher (floatToRawIntBits + int keyArg -> intBitsToFloat).
    [[nodiscard]] static bool ExtractFloatCipherSteps(
        const std::vector<DecodedInsn>& insns,
        std::int32_t keyArg2,
        std::vector<CodecAluStep>& outSteps
    );

    // Compiles any straight-line JVM number codec `T m(T value, int key)` (or slice) into a postfix CodecProgram.
    [[nodiscard]] static bool CompileCodecProgram(
        const std::vector<DecodedInsn>& insns,
        char valueType,
        std::int32_t keyArg,
        bool isStaticMethod,
        CodecProgram& outProg,
        std::size_t startIdx = 0,
        std::size_t endIdx = SIZE_MAX
    );

private:
    struct OpEntry {
        std::uint8_t width = 0;
        std::uint8_t stdOp = 0;
        bool known = false;
    };

    bool calibrated_ = false;
    bool usingStandardOpcodes_ = false;
    std::string decryptOwner_;
    std::string decryptField_;
    const std::vector<std::string>* decryptTable_ = nullptr;
    std::array<OpEntry, 256> table_{};
    std::array<std::uint8_t, 256> branchMap_{};
    std::array<std::uint8_t, 256> switchMap_{};
    std::array<bool, 256> wideAllowed_{};
};

// Fast two-pass static index over all loaded classes in JvmRuntime.
// Pass 1: Scans superclasses, interfaces, CP UTF-8/String/MemberRef/Class metadata for ALL non-bootstrap classes (~0.3-1s).
// Pass 2: Lazily reads DeclaredFields, DeclaredMethods & DecodedInsns on candidate classes on demand.
class StaticIndex {
public:
    StaticIndex(JvmRuntime& jvm, BytecodeDecoder& decoder) noexcept;

    // Indexes ConstantPool metadata, decrypted string table callers & inheritance graph.
    void BuildMetadataIndex(bool includeBootstrap = false);

    // Ensures a class has full fields, methods and decoded instructions cached.
    void EnsureClassDecoded(std::uintptr_t klassVa);
    void EnsureClassDecodedByName(std::string_view internalName);

    [[nodiscard]] const LoadedClass* PrimaryClass(std::string_view internalName) const;
    [[nodiscard]] std::vector<const LoadedClass*> AllClasses(std::string_view internalName) const;

    [[nodiscard]] std::vector<std::uintptr_t> ClassesWithString(std::string_view exact) const;
    [[nodiscard]] std::vector<std::uintptr_t> ClassesWithStringContaining(std::string_view substr) const;
    [[nodiscard]] std::vector<std::uintptr_t> ClassesReferencingClass(std::string_view internalName) const;
    [[nodiscard]] std::vector<std::uintptr_t> ClassesReferencingMember(
        std::string_view owner,
        std::string_view name,
        std::string_view descriptor
    ) const;
    [[nodiscard]] std::vector<std::uintptr_t> SubclassesOf(std::string_view baseInternalName) const;
    [[nodiscard]] std::vector<std::uintptr_t> SubclassesRecursive(std::string_view baseInternalName) const;
    [[nodiscard]] std::vector<std::uintptr_t> ImplementersOf(std::string_view ifaceInternalName) const;
    [[nodiscard]] std::vector<std::string> SuperChainNames(std::uintptr_t klassVa) const;
    [[nodiscard]] bool InheritsFrom(std::uintptr_t subKlassVa, std::string_view baseInternalName) const;

    struct DecodedMethodBody {
        JavaMethod method;
        std::vector<DecodedInsn> insns;
    };

    [[nodiscard]] const std::vector<JavaField>& FieldsOf(std::uintptr_t klassVa);
    [[nodiscard]] const std::vector<DecodedMethodBody>& MethodsOf(std::uintptr_t klassVa);
    [[nodiscard]] const DecodedMethodBody* FindMethod(
        std::uintptr_t klassVa,
        std::string_view name,
        std::string_view desc
    );

    struct HolderDispatchHit {
        bool ok = false;
        CpMemberRef fieldRef;
        CpMemberRef cipherRef;
        bool hasCipher = false;
        CpMemberRef cipherHolderFieldRef;
        bool hasCipherHolderField = false;
        std::int32_t switchKey = 0;
        bool hasSwitchKey = false;
        std::int32_t cipherCallKey = 0;
        bool hasCipherCallKey = false;
    };
    [[nodiscard]] HolderDispatchHit TraceHolderDispatchField(
        std::uintptr_t implKlassVa,
        std::string_view methodName,
        std::string_view methodDesc,
        std::int32_t c0,
        std::int32_t c1
    );

    [[nodiscard]] std::size_t IndexedClassCount() const noexcept { return indexedKlasses_.size(); }
    [[nodiscard]] const std::vector<std::uintptr_t>& IndexedKlasses() const noexcept { return indexedKlasses_; }
    [[nodiscard]] JvmRuntime& Jvm() noexcept { return jvm_; }
    [[nodiscard]] const JvmRuntime& Jvm() const noexcept { return jvm_; }
    [[nodiscard]] const BytecodeDecoder& Decoder() const noexcept { return decoder_; }
    [[nodiscard]] const std::string& DecryptorOwner() const noexcept { return decryptOwner_; }
    [[nodiscard]] const std::string& DecryptorField() const noexcept { return decryptField_; }
    void SetStringDecryptorInfo(std::string owner, std::string field, const std::vector<std::string>* table);

private:
    JvmRuntime& jvm_;
    BytecodeDecoder& decoder_;
    std::string decryptOwner_;
    std::string decryptField_;
    const std::vector<std::string>* decryptTable_ = nullptr;

    std::vector<std::uintptr_t> indexedKlasses_;
    std::unordered_map<std::string, std::vector<std::uintptr_t>> strExactToKlasses_;
    std::unordered_map<std::string, std::vector<std::uintptr_t>> refClassToKlasses_;
    std::unordered_map<std::string, std::vector<std::uintptr_t>> refMemberToKlasses_;
    std::unordered_map<std::string, std::vector<std::uintptr_t>> subclassesMap_;
    std::unordered_map<std::string, std::vector<std::uintptr_t>> implementersMap_;
    std::unordered_map<std::uintptr_t, std::vector<std::string>> superNamesCache_;

    std::unordered_map<std::uintptr_t, std::vector<JavaField>> decodedFields_;
    std::unordered_map<std::uintptr_t, std::vector<DecodedMethodBody>> decodedMethods_;
    std::unordered_set<std::uintptr_t> decodedClasses_;
};

// Utility functions for JVM descriptors & pure instruction queries.
[[nodiscard]] std::string ReturnDescriptorOf(std::string_view methodDesc);
[[nodiscard]] std::vector<std::string> ArgDescriptorsOf(std::string_view methodDesc);
[[nodiscard]] std::string DescriptorInternalName(std::string_view objDesc);

} // namespace szd
