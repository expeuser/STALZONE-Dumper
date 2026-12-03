#pragma once

#include "jvm/JvmLayout.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace szd {

class ProcessReader;
class RemoteEmulator;

struct LoadedClass {
    std::uintptr_t klassVa = 0;
    std::uintptr_t loaderDataVa = 0;
    std::string internalName; // slash-separated e.g. java/lang/Object
    bool isArray = false;
    bool isSystemLoader = false;
    bool isBootstrap = false;
};

struct JavaField {
    std::uintptr_t ownerKlassVa = 0;
    std::string ownerName;
    std::string name;
    std::string descriptor;
    std::uint16_t flags = 0;
    std::uint32_t offset = 0;

    [[nodiscard]] bool IsStatic() const noexcept { return (flags & 0x0008U) != 0; }
    [[nodiscard]] bool IsFinal() const noexcept { return (flags & 0x0010U) != 0; }
};

struct JavaExceptionHandler {
    std::uint16_t startPc = 0;
    std::uint16_t endPc = 0;
    std::uint16_t handlerPc = 0;
    std::uint16_t catchTypeCpIdx = 0;
};

struct JavaMethod {
    std::uintptr_t ownerKlassVa = 0;
    std::string ownerName;
    std::uintptr_t methodVa = 0;
    std::uintptr_t constMethodVa = 0;
    std::uintptr_t poolVa = 0;
    std::string name;
    std::string descriptor;
    std::uint16_t flags = 0;
    std::uint16_t cmFlags = 0;
    std::uint16_t sizeOfParameters = 0;
    std::uint32_t codeSpan = 0;
    std::uintptr_t nmethodVa = 0;
    std::uintptr_t fromCompiledEntry = 0;
    std::uintptr_t fromInterpretedEntry = 0;
    std::vector<std::uint8_t> bytecodes;
    std::vector<JavaExceptionHandler> handlers;

    [[nodiscard]] bool IsStatic() const noexcept { return (flags & 0x0008U) != 0; }
    [[nodiscard]] bool IsNative() const noexcept { return (flags & 0x0100U) != 0; }
    [[nodiscard]] bool IsAbstract() const noexcept { return (flags & 0x0400U) != 0; }
    [[nodiscard]] bool IsCompiled() const noexcept { return nmethodVa != 0; }
};

struct CpMemberRef {
    bool valid = false;
    bool isMethod = false;
    bool isInterfaceMethod = false;
    std::string owner;
    std::string name;
    std::string descriptor;
};

struct CpCacheEntry {
    std::uint16_t cpIndex = 0;
    std::uint8_t bytecode1 = 0;
    std::uint8_t bytecode2 = 0;
    std::uintptr_t f1 = 0;
    std::uintptr_t f2 = 0;
    std::uint64_t flags = 0;
};

struct ConstantPoolData {
    std::uintptr_t poolVa = 0;
    std::uintptr_t klassVa = 0;
    std::uint32_t length = 0;
    std::vector<std::uint8_t> tags;
    std::vector<std::uint64_t> slots;

    std::unordered_map<std::uint16_t, std::string> utf8;
    std::unordered_map<std::uint16_t, std::string> classes;
    std::unordered_map<std::uint16_t, std::string> strings;
    std::unordered_map<std::uint16_t, std::pair<std::string, std::string>> nameAndTypes;
    std::unordered_map<std::uint16_t, CpMemberRef> memberRefs;
    std::unordered_map<std::uint16_t, std::int32_t> ints;
    std::unordered_map<std::uint16_t, float> floats;
    std::unordered_map<std::uint16_t, std::int64_t> longs;
    std::unordered_map<std::uint16_t, double> doubles;

    bool hasCache = false;
    std::vector<CpCacheEntry> cache;
    std::vector<std::uint16_t> referenceMap; // resolved_references idx -> original CP idx
};

class JvmRuntime {
public:
    JvmRuntime(const ProcessReader& proc, RemoteEmulator& emu, const JvmLayout& layout) noexcept;

    bool Initialize(std::string& outError);
    std::size_t RefreshClasses(std::vector<LoadedClass>* outNewlyAdded = nullptr);

    [[nodiscard]] const std::vector<LoadedClass>& Classes() const noexcept { return classes_; }
    [[nodiscard]] const LoadedClass* FindClass(std::string_view name) const noexcept;
    [[nodiscard]] std::vector<const LoadedClass*> FindAllClasses(std::string_view name) const;
    [[nodiscard]] const LoadedClass* FindClassByKlassVa(std::uintptr_t klassVa) const noexcept;

    [[nodiscard]] std::uintptr_t ReadMirrorVa(std::uintptr_t klassVa) const noexcept;
    [[nodiscard]] std::uintptr_t ReadSuperKlass(std::uintptr_t klassVa) const noexcept;
    [[nodiscard]] std::vector<std::uintptr_t> SuperChain(std::uintptr_t klassVa) const;
    [[nodiscard]] bool IsSubclassOf(std::uintptr_t subKlass, std::uintptr_t baseKlass) const;
    [[nodiscard]] std::string ReadKlassName(std::uintptr_t klassVa);

    [[nodiscard]] std::optional<std::uintptr_t> GetConstantPool(std::uintptr_t klassVa);
    [[nodiscard]] std::optional<std::string> ReadPoolSymbol(std::uintptr_t poolVa, std::uint16_t index) const;
    [[nodiscard]] std::vector<std::string> ReadConstantPoolStrings(std::uintptr_t klassVa);
    [[nodiscard]] const ConstantPoolData* ReadConstantPoolData(std::uintptr_t klassVa);
    [[nodiscard]] std::vector<JavaField> ReadDeclaredFields(std::uintptr_t klassVa);
    [[nodiscard]] std::vector<JavaMethod> ReadDeclaredMethods(std::uintptr_t klassVa, bool includeBytecode = true);

    // Live heap object reading (returns VA or scalar)
    [[nodiscard]] std::uintptr_t ReadObjectKlass(std::uintptr_t objVa) const noexcept;
    [[nodiscard]] std::optional<std::uintptr_t> ReadOopField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept;
    [[nodiscard]] std::optional<std::int32_t> ReadIntField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept;
    [[nodiscard]] std::optional<std::int64_t> ReadLongField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept;
    [[nodiscard]] std::optional<float> ReadFloatField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept;
    [[nodiscard]] std::optional<double> ReadDoubleField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept;
    [[nodiscard]] std::optional<std::string> ReadJavaString(std::uintptr_t strObjVa) const;
    [[nodiscard]] std::vector<std::uintptr_t> ReadArrayObjects(std::uintptr_t arrObjVa, std::size_t maxCount = 2048) const;
    [[nodiscard]] std::optional<std::vector<std::uintptr_t>> ReadArraySlots(std::uintptr_t arrObjVa, std::size_t maxCount = 65536) const;
    [[nodiscard]] std::vector<std::uintptr_t> ReadListObjects(std::uintptr_t listObjVa, std::size_t maxCount = 2048);

    [[nodiscard]] const ProcessReader& Proc() const noexcept { return proc_; }
    [[nodiscard]] RemoteEmulator& Emu() noexcept { return emu_; }
    [[nodiscard]] const JvmLayout& Layout() const noexcept { return L_; }

    // Bytecode & ConstantPoolCache helpers for live encrypted-string / behavioral matching
    [[nodiscard]] std::vector<std::uintptr_t> ReadClassMethodPtrs(std::uintptr_t klassVa);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> ReadClassMethodBytecodes(std::uintptr_t klassVa);
    [[nodiscard]] bool FindCpCacheStaticField(
        std::uintptr_t klassVa,
        std::uintptr_t targetKlassVa,
        std::string_view targetClassName,
        std::string_view targetFieldName,
        std::string_view targetFieldDesc,
        std::uint32_t targetFieldOff,
        std::uint16_t& outOperandIndex,
        bool& outIsLinkedCache,
        std::uint8_t& outGetOpcode
    );
    [[nodiscard]] bool HasConstantPoolInt(std::uintptr_t klassVa, std::int32_t value);

private:
    [[nodiscard]] std::optional<std::string> ReadMirrorName(std::uintptr_t mirrorVa) const;
    void IndexLoadedClass(LoadedClass cls);

    const ProcessReader& proc_;
    RemoteEmulator& emu_;
    JvmLayout L_;

    std::uintptr_t jvmBase_ = 0;
    std::uintptr_t jvmEnd_ = 0;
    std::uintptr_t jvmRdataStart_ = 0;
    std::uintptr_t jvmRdataEnd_ = 0;
    std::uintptr_t sysCld_ = 0;
    std::uintptr_t bootCld_ = 0;

    std::vector<LoadedClass> classes_;
    std::unordered_map<std::string, std::size_t> byName_;
    std::unordered_map<std::string, std::vector<std::size_t>> byNameAll_;
    std::unordered_map<std::uintptr_t, std::size_t> byKlassVa_;
    std::unordered_map<std::uintptr_t, std::uintptr_t> cpCache_;
    std::unordered_map<std::uintptr_t, ConstantPoolData> cpDataCache_;
    std::unordered_map<std::uintptr_t, std::vector<JavaField>> fieldsCache_;
    std::unordered_map<std::uintptr_t, std::vector<std::uintptr_t>> methodPtrsCache_;
    std::unordered_map<std::uintptr_t, std::vector<JavaMethod>> methodsCache_;
    std::unordered_map<std::uintptr_t, bool> methodsHaveBytecode_;
    std::unordered_map<std::uintptr_t, std::string> extraKlassNames_;
    std::optional<std::uint32_t> highOffsetWord_;
};

} // namespace szd
