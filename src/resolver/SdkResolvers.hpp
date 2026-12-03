#pragma once

#include "resolver/StalzoneResolver.hpp"
#include "resolver/StaticAnalyzer.hpp"

namespace szd {

// Hybrid Static + Runtime Behavioral SDK Resolvers covering all STALZONE class families.
class SdkResolvers {
public:
    static void RunAll(
        JvmRuntime& jvm,
        StaticIndex& idx,
        StalzoneResolvedMap& map,
        bool verbose = true
    );
};

} // namespace szd
