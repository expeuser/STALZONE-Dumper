#pragma once

#include "resolver/StalzoneResolver.hpp"
#include "resolver/StaticAnalyzer.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace szd::detail {

using MethodBody = StaticIndex::DecodedMethodBody;

struct FieldChainResult {
    bool ok = false;
    bool viaHolder = false;
    bool isStatic = false;
    std::string ownerClass;
    std::string fieldName;
    std::string fieldDesc;
    std::uint32_t offset = 0;
    std::string holderClass;
    std::string holderFieldName;
    std::uint32_t holderFieldOffset = 0;
    std::string cipherDesc;
    CpMemberRef cipherRef;
    std::uint32_t cipherFieldOffset = 0;
    bool hasSwitchKey = false;
    std::int32_t switchKey = 0;
    bool hasCipherCallKey = false;
    std::int32_t cipherCallKey = 0;
    std::vector<FieldChainResult> variants;
};

[[nodiscard]] const JavaField* LookupDeclaredField(
    StaticIndex& idx,
    std::uintptr_t klassVa,
    std::string_view name,
    std::string_view desc
);

[[nodiscard]] const JavaField* LookupFieldInHierarchy(
    StaticIndex& idx,
    std::uintptr_t klassVa,
    std::string_view ownerHint,
    std::string_view name,
    std::string_view desc
);

[[nodiscard]] bool IsReturnDescCompatible(
    StaticIndex& idx,
    std::string_view wantRet,
    const std::string& fieldDesc
);

[[nodiscard]] FieldChainResult ResolveFieldReturnedByMethod(
    StaticIndex& idx,
    std::uintptr_t klassVa,
    std::string_view methodName,
    std::string_view methodDesc,
    int depth = 0
);

void RecordSdkFieldChain(
    StalzoneResolvedMap& map,
    const std::string& roleKey,
    const std::string& ownerKey,
    const std::string& ownerClass,
    const FieldChainResult& fc,
    int confidence,
    const std::string& source,
    const std::string& evidence
);

void SyncRuntimeFindingsToSdk(JvmRuntime& jvm, StalzoneResolvedMap& map);
void ResolveCoreAndStaticCoords(StaticIndex& idx, StalzoneResolvedMap& map);
void ResolveMatricesStatic(StaticIndex& idx, StalzoneResolvedMap& map);
void ResolveCameraRotationStatic(StaticIndex& idx, StalzoneResolvedMap& map);
void ResolveVisibilityStatic(StaticIndex& idx, StalzoneResolvedMap& map);
void ResolveAffiliationStatic(StaticIndex& idx, StalzoneResolvedMap& map);
void ResolveSkeletonAndBonesStatic(StaticIndex& idx, StalzoneResolvedMap& map);
void ResolveEntityBoneAndInterpolationStatic(StaticIndex& idx, StalzoneResolvedMap& map);
void ResolveInventoryItemsAndDetectorsStatic(StaticIndex& idx, StalzoneResolvedMap& map);

} // namespace szd::detail
