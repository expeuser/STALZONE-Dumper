#pragma once

#include "core/RenderDetector.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace szd {

class ProcessReader;

struct NativeSectionInfo {
    std::string name;
    std::uint32_t virtualAddress = 0;
    std::uint32_t virtualSize = 0;
    std::uint32_t pointerToRawData = 0;
    std::uint32_t sizeOfRawData = 0;
    std::uint32_t characteristics = 0;
};

struct NativePdataFunction {
    std::uint32_t beginRva = 0;
    std::uint32_t endRva = 0;
    std::uint32_t unwindRva = 0;
};

struct NativeWgslUniform {
    std::string structName;
    std::string body;
    std::string groupBinding;
    std::uint32_t rdataRva = 0;
};

struct NativeXrefAnchor {
    std::string roleKey;
    std::string anchorText;
    std::uint32_t rdataRva = 0;
    std::uint32_t funcBeginRva = 0;
    std::uint32_t funcEndRva = 0;
    std::uint32_t insnRva = 0;
    bool viaSliceTable = false;
    std::string evidence;
};

struct NativeCrateSummary {
    std::string crateName;
    std::size_t fileCount = 0;
    std::vector<std::string> sampleFiles;
};

struct NativeAnalysisReport {
    bool ok = false;
    std::string sourceMode; // "live-memory" or "offline-pe"
    std::string targetPath;

    std::uintptr_t imageBase = 0;
    std::size_t sizeOfImage = 0;
    std::uint32_t timeDateStamp = 0;
    std::uint32_t entryPointRva = 0;
    std::string peSha256;
    std::string peFingerprint;

    std::string pdbName;
    std::string pdbGuid;
    std::uint32_t pdbAge = 0;
    std::string buildVersion;

    RenderDetectionResult render;
    std::vector<NativeSectionInfo> sections;
    std::size_t pdataFunctionCount = 0;
    std::vector<NativePdataFunction> pdataFunctions;

    std::vector<std::string> importedDlls;
    std::vector<std::string> compiledBackends;
    std::vector<NativeWgslUniform> wgslUniforms;
    std::vector<std::string> protosPackets;
    std::vector<std::string> protosStats;
    std::vector<NativeCrateSummary> crates;
    std::vector<std::string> allCrateFiles;
    std::vector<NativeXrefAnchor> anchors;
    std::vector<std::string> interestingStrings;
};

class NativeAnalyzer {
public:
    static bool AnalyzeLiveProcess(
        const ProcessReader& proc,
        NativeAnalysisReport& out,
        std::string& outError,
        bool scanTextXrefs = true
    );

    static bool AnalyzeOfflineFile(
        const std::string& filePath,
        NativeAnalysisReport& out,
        std::string& outError,
        bool scanTextXrefs = true
    );

    static bool AnalyzeDiskPeWithLiveRender(
        const std::string& filePath,
        const RenderDetectionResult& liveRender,
        NativeAnalysisReport& out,
        std::string& outError,
        bool scanTextXrefs = true
    );

    static void PrintSummary(const NativeAnalysisReport& rep);

    static bool WriteJsonReport(const std::string& path, const NativeAnalysisReport& rep);
    static bool WriteTextReport(const std::string& path, std::uint32_t pid, const NativeAnalysisReport& rep);
    static bool WriteCppSdkHeader(const std::string& path, const NativeAnalysisReport& rep);
    static bool WriteStringsFile(const std::string& path, const NativeAnalysisReport& rep);

    static std::size_t RunGrep(const NativeAnalysisReport& rep, std::string_view needle, std::size_t maxHits = 120);
    static bool RunVerify(const NativeAnalysisReport& rep);

    // Pure helper exposed for unit testing.
    [[nodiscard]] static const NativePdataFunction* FindPdataFunction(
        const std::vector<NativePdataFunction>& funcs,
        std::uint32_t rva
    ) noexcept;
};

// Locates local installed stalzoner.exe if present on disk (returns empty string if not found).
[[nodiscard]] std::string FindDefaultNativeBinaryOnDisk();

} // namespace szd
