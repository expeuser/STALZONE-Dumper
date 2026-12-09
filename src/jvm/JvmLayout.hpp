#pragma once

#include <cstdint>
#include <string>

namespace szd {

class ProcessReader;
class RemoteEmulator;

// Zero-hardcoded HotSpot runtime layout measured dynamically from live process invariants.
struct JvmLayout {
    std::string jvmSha256;
    std::string jvmPeId;
    std::uint32_t version = 4;

    std::uint32_t narrowShift = 3;
    std::uintptr_t narrowKlassBase = 0;

    std::uint32_t klassNext = 0;
    std::uint32_t klassLoaderData = 0;
    std::uint32_t klassMirror = 0;
    std::uint32_t klassSuper = 0;
    std::uint32_t klassArrayElement = 0;
    std::uint32_t klassFieldCount = 0;
    std::uint32_t klassMethodCount = 0;

    std::uint32_t mirrorKlass = 0;
    std::uint32_t mirrorName = 0;
    std::uint32_t mirrorClassLoader = 0;

    std::uint32_t stringValue = 0;
    std::uint32_t stringCoder = 0;

    std::uint32_t loaderDataClasses = 0;
    std::uint32_t classLoaderData = 0;
    std::uint32_t classLoaderScl = 0;

    std::uint32_t cpTags = 0;
    std::uint32_t cpHolder = 0;
    std::uint32_t cpSymbols = 0;
    std::uint32_t cpCache = 0;
    std::uint32_t cpRefMap = 0;
    std::uint32_t cpUtf8Tag = 0;
    std::uint32_t symbolHeader = 6;

    std::uint32_t slotKlassName = 0;
    std::uint32_t slotConstantPool = 0;
    std::uint32_t slotFieldArray = 0;
    std::uint32_t slotMethodArray = 0;
    std::uint32_t slotMethodPrint = 0;

    std::uint32_t methodNameDecoderRva = 0;
    std::uint32_t methodSigDecoderRva = 0;
    std::uint32_t methodConstMethod = 0;
    std::uint32_t methodFlags = 0;
    std::uint32_t methodI2iEntry = 0;
    std::uint32_t methodInterpretedEntry = 0;
    std::uint32_t methodCompiledEntry = 0;
    std::uint32_t methodCode = 0;

    std::uint32_t cmConstants = 0;
    std::uint32_t cmSizeWords = 0;
    std::uint32_t cmSizeOfParameters = 0;
    std::uint32_t cmFlags = 0;
    std::uint32_t cmCodeOffset = 0;

    std::uint32_t fieldStride = 0;
    std::uint32_t fieldFlags = 0;
    std::uint32_t fieldName = 0;
    std::uint32_t fieldSignature = 0;
    std::uint32_t fieldOffset = 0;
    std::uint32_t fieldInitval = 0;

    std::uintptr_t classSpaceStart = 0;
    std::uintptr_t classSpaceEnd = 0;
    std::uintptr_t classKlassVa = 0;

    [[nodiscard]] std::uintptr_t ClassSpaceEnd() const noexcept {
        if (classSpaceEnd > classSpaceStart) return classSpaceEnd;
        return classSpaceStart != 0 ? (classSpaceStart + (1ULL << 30)) : 0;
    }

    [[nodiscard]] std::uintptr_t DecodeKlass(std::uint32_t narrowVal) const noexcept {
        if (narrowVal == 0) return 0;
        return narrowKlassBase + (static_cast<std::uintptr_t>(narrowVal) << narrowShift);
    }

    [[nodiscard]] bool IsComplete() const noexcept {
        return klassMirror != 0 && mirrorKlass != 0 && klassSuper != 0 &&
               klassLoaderData != 0 && cpTags != 0 && cpSymbols != 0 &&
               fieldStride >= 6 && klassFieldCount != 0 && classLoaderScl != 0 &&
               slotMethodArray != 0 && klassMethodCount != 0 &&
               methodConstMethod != 0 && methodFlags != 0 &&
               methodNameDecoderRva != 0 && methodSigDecoderRva != 0 &&
               cmConstants != 0 && cmSizeWords != 0 && cmSizeOfParameters != 0 &&
               cmCodeOffset != 0;
    }
};

// Measures every layout field live from the external target process (optionally caching by jvm.dll SHA-256).
bool DiscoverJvmLayout(
    const ProcessReader& proc,
    RemoteEmulator& emu,
    JvmLayout& outLayout,
    std::string& outError,
    const std::string& cachePath = "jvm_layout_cache.json",
    bool allowCache = true,
    bool verbose = true
);

bool SaveJvmLayoutCache(const std::string& path, const JvmLayout& layout);
bool TryLoadJvmLayoutCache(
    const std::string& path,
    const std::string& expectedSha,
    const std::string& expectedPeId,
    JvmLayout& outLayout
);

void PrintJvmLayout(const JvmLayout& L);

} // namespace szd
