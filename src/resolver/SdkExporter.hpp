#pragma once

#include "jvm/JvmLayout.hpp"
#include "jvm/JvmRuntime.hpp"
#include "resolver/StalzoneResolver.hpp"

#include <cstdint>
#include <iosfwd>
#include <string>

namespace szd {

class SdkExporter {
public:
    static void PrintSdkSummary(const StalzoneResolvedMap& map);

    static bool WriteFullJsonReport(
        const std::string& path,
        const JvmLayout& layout,
        const StalzoneResolvedMap& map
    );

    static bool WriteFullTextReport(
        const std::string& path,
        std::uint32_t pid,
        const std::string& processPath,
        const JvmLayout& layout,
        const StalzoneResolvedMap& map,
        const JvmRuntime& rt
    );

    static bool WriteCppSdkHeader(
        const std::string& path,
        const JvmLayout& layout,
        const StalzoneResolvedMap& map
    );

    static void WriteSharedSdkBody(
        std::ostream& out,
        const JvmLayout& layout,
        const StalzoneResolvedMap& map
    );

    // Accumulative dynamic/variant class collector
    static std::size_t RunLiveCollector(
        JvmRuntime& rt,
        std::uint32_t durationSeconds,
        const std::string& collectCachePath,
        StalzoneResolvedMap& ioMap,
        bool verbose = true
    );

    // Live validation pass checking resolved offsets & codecs on running process
    static bool RunLiveVerification(
        JvmRuntime& rt,
        const StalzoneResolver& resolver,
        const StalzoneResolvedMap& map
    );
};

} // namespace szd
