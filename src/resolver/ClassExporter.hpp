#pragma once

#include "jvm/JvmLayout.hpp"
#include "jvm/JvmRuntime.hpp"
#include "resolver/StalzoneResolver.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace szd {

struct ClassDumpOptions {
    std::string outputDir = "sz_classes";
    std::string filterSubstr;
    bool includeLibraries = false;
    bool decodeMethods = true;
    bool writeStubs = true;
    bool writeJson = true;
    bool writeInternalHeader = true;
    bool writeIndex = true;
};

struct DumpedMethodRecord {
    JavaMethod method;
    std::vector<std::string> decryptedStrings;
    std::vector<std::string> memberRefs;
};

struct DumpedClassRecord {
    std::string internalName;
    std::string superName;
    std::string sdkRole;
    std::uintptr_t klassVa = 0;
    std::uintptr_t loaderDataVa = 0;
    bool isSystemLoader = false;
    bool isBootstrap = false;
    std::vector<std::string> decryptedStrings;
    std::vector<JavaField> fields;
    std::vector<DumpedMethodRecord> methods;
};

struct ClassDumpSummary {
    std::size_t totalLoaded = 0;
    std::size_t dumpedClasses = 0;
    std::size_t totalFields = 0;
    std::size_t totalMethods = 0;
    std::size_t totalDecryptedStrings = 0;
    std::size_t stubsWritten = 0;
    std::string outputDir;
};

class ClassExporter {
public:
    // Returns true for JDK / standard third-party library classes rather than game classes.
    [[nodiscard]] static bool IsLibraryClass(std::string_view internalName) noexcept;

    // Converts a JVM type descriptor (e.g. "L1187527270;", "[I", "Z") into Java source syntax.
    [[nodiscard]] static std::string JvmDescriptorToJavaType(std::string_view desc);

    // Formats JVM access flags into Java modifier keywords.
    [[nodiscard]] static std::string FormatJavaModifiers(std::uint16_t flags, bool isMethod);

    // Formats a Java-style method signature line using JvmDescriptorToJavaType.
    [[nodiscard]] static std::string FormatMethodJavaSignature(
        std::string_view methodName,
        std::string_view descriptor,
        std::uint16_t flags
    );

    // Converts an internal JVM class name ("a/b/Foo$1") into a safe relative ".java" path.
    [[nodiscard]] static std::string SanitizeStubRelPath(std::string_view internalName);

    // Collects all matching loaded classes with fields, methods, and decoded/decrypted string & call metadata.
    [[nodiscard]] static std::vector<DumpedClassRecord> CollectClasses(
        JvmRuntime& rt,
        const StalzoneResolvedMap* resolvedMap,
        const ClassDumpOptions& opts
    );

    // Writes index.txt, classes.json, sz_internal_sdk.hpp, and per-class .java stubs.
    static bool ExportAll(
        JvmRuntime& rt,
        const JvmLayout& layout,
        const StalzoneResolvedMap* resolvedMap,
        const ClassDumpOptions& opts,
        ClassDumpSummary& outSummary,
        bool verbose = true
    );
};

} // namespace szd
