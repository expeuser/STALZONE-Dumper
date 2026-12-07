#include "resolver/SdkResolvers.hpp"
#include "resolver/SdkResolverCommon.hpp"

#include <cstdio>

namespace szd {

void SdkResolvers::RunAll(
    JvmRuntime& jvm,
    StaticIndex& idx,
    StalzoneResolvedMap& map,
    bool verbose
) {
    detail::SyncRuntimeFindingsToSdk(jvm, map);
    detail::ResolveCoreAndStaticCoords(idx, map);
    detail::ResolveMatricesStatic(idx, map);
    detail::ResolveCameraRotationStatic(idx, map);
    detail::ResolveVisibilityStatic(idx, map);
    detail::ResolveAffiliationStatic(idx, map);
    detail::ResolveSkeletonAndBonesStatic(idx, map);
    detail::ResolveEntityBoneAndInterpolationStatic(idx, map);
    detail::ResolveInventoryItemsAndDetectorsStatic(idx, map);

    if (verbose) {
        std::printf("[sdk] Hybrid resolvers finished: %zu classes, %zu methods, %zu fields (%zu dynamic/child-loader classes)\n",
            map.sdkClasses.size(), map.sdkMethods.size(), map.sdkFields.size(), map.dynamicClasses.size());
    }
}

} // namespace szd
