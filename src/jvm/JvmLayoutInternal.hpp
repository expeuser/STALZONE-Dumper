#pragma once

#include "core/ProcessReader.hpp"
#include "emu/RemoteEmulator.hpp"
#include "jvm/JvmLayout.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace szd::jvm_detail {

inline constexpr std::uintptr_t kMinClassSpaceSize = 0x4000000ULL;   // 64 MB
inline constexpr std::uintptr_t kMaxClassSpaceSize = 0x100000000ULL; // 4 GB
inline constexpr std::uintptr_t kMaxUserPtr = 0x00007FFFFFFFFFFFULL;
inline constexpr std::size_t kKlassScanBytes = 0x400;
inline constexpr std::uint32_t kMaxVtableSlots = 96;

[[nodiscard]] inline bool IsValidTag(std::uint8_t b) noexcept {
    return b <= 20 || (b >= 100 && b <= 106);
}

[[nodiscard]] inline bool IsIdentifierStr(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (unsigned char ch : s) {
        if (ch < 0x20 || ch == '.' || ch == ';' || ch == '[' || ch == '/' || ch == '<' || ch == '>') {
            return false;
        }
    }
    return true;
}

[[nodiscard]] inline bool IsFieldTypeDescriptor(std::string_view s) noexcept {
    if (s.empty()) return false;
    std::size_t i = 0;
    while (i < s.size() && s[i] == '[' && i < 255) {
        ++i;
    }
    if (i >= s.size()) return false;
    if (s[i] != 'L') {
        return i + 1 == s.size() && std::string_view("BCDFIJSZ").find(s[i]) != std::string_view::npos;
    }
    if (s.back() != ';' || s.size() <= i + 2) return false;
    const auto body = s.substr(i + 1, s.size() - i - 2);
    return body.find_first_of(".;[") == std::string_view::npos;
}

[[nodiscard]] inline bool IsMethodName(std::string_view s) noexcept {
    if (s == "<init>" || s == "<clinit>") return true;
    return IsIdentifierStr(s);
}

[[nodiscard]] inline std::size_t FieldTypeEnd(std::string_view s, std::size_t pos) noexcept {
    std::size_t i = pos;
    while (i < s.size() && s[i] == '[' && (i - pos) < 255) {
        ++i;
    }
    if (i >= s.size()) return std::string_view::npos;
    if (s[i] != 'L') {
        return std::string_view("BCDFIJSZ").find(s[i]) != std::string_view::npos
            ? (i + 1) : std::string_view::npos;
    }
    const std::size_t end = s.find(';', i + 1);
    if (end == std::string_view::npos || end == i + 1) return std::string_view::npos;
    const auto body = s.substr(i + 1, end - i - 1);
    if (body.find_first_of(".;[()") != std::string_view::npos) return std::string_view::npos;
    return end + 1;
}

[[nodiscard]] inline std::optional<std::uint32_t> MethodParameterSlots(std::string_view desc) noexcept {
    if (desc.size() < 3 || desc.front() != '(') return std::nullopt;
    std::size_t pos = 1;
    std::uint32_t slots = 0;
    while (pos < desc.size() && desc[pos] != ')') {
        const std::size_t next = FieldTypeEnd(desc, pos);
        if (next == std::string_view::npos) return std::nullopt;
        const bool isWideSingle = (next == pos + 1) && (desc[pos] == 'J' || desc[pos] == 'D');
        slots += isWideSingle ? 2U : 1U;
        pos = next;
    }
    if (pos >= desc.size() || desc[pos] != ')') return std::nullopt;
    ++pos;
    if (pos >= desc.size()) return std::nullopt;
    if (desc[pos] == 'V') {
        return (pos + 1 == desc.size()) ? std::optional<std::uint32_t>(slots) : std::nullopt;
    }
    const std::size_t retEnd = FieldTypeEnd(desc, pos);
    if (retEnd != desc.size()) return std::nullopt;
    return slots;
}

[[nodiscard]] inline std::vector<std::uint32_t> SlotOrder() {
    std::vector<std::uint32_t> order{ 9, 20 };
    for (std::uint32_t s = 0; s < kMaxVtableSlots; ++s) {
        if (s != 9 && s != 20) order.push_back(s);
    }
    return order;
}

struct CpInfo {
    std::uint32_t tagsOff = 0;
    std::uint32_t symbolsOff = 0;
    std::uint32_t symbolHeader = 6;
    std::uint32_t utf8Tag = 0;
};

struct FieldRecordLayout {
    std::uint32_t stride = 0;
    std::uint32_t flags = 0;
    std::uint32_t name = 0;
    std::uint32_t signature = 0;
    std::uint32_t offset = 0;
    std::uint32_t initval = 0;
    std::uint32_t javaFieldCount = 0;
    std::map<std::string, std::uint32_t> knownOffsets;
};

struct KlassSnapshot {
    std::uintptr_t va = 0;
    std::array<std::uint8_t, kKlassScanBytes> bytes{};

    [[nodiscard]] std::uint64_t Ptr(std::uint32_t off) const noexcept {
        std::uint64_t v = 0;
        if (off + 8 <= bytes.size()) std::memcpy(&v, bytes.data() + off, 8);
        return v;
    }
    [[nodiscard]] std::int32_t I32(std::uint32_t off) const noexcept {
        std::int32_t v = 0;
        if (off + 4 <= bytes.size()) std::memcpy(&v, bytes.data() + off, 4);
        return v;
    }
    [[nodiscard]] std::uint16_t U16(std::uint32_t off) const noexcept {
        std::uint16_t v = 0;
        if (off + 2 <= bytes.size()) std::memcpy(&v, bytes.data() + off, 2);
        return v;
    }
};

class LayoutDiscovery {
public:
    LayoutDiscovery(const ProcessReader& proc, RemoteEmulator& emu, const RemoteModuleInfo& jvm, bool verbose)
        : proc_(proc), emu_(emu), jvm_(jvm), verbose_(verbose) {}

    bool Run(JvmLayout& out, std::string& outError);

private:
    bool CollectKlassCandidates(std::string& outError);
    bool DeriveMirrorOffsets(std::string& outError);
    bool DeriveNarrowShift(
        const std::unordered_set<std::uintptr_t>& klasses,
        const std::unordered_map<std::uintptr_t, std::uintptr_t>& mirrorOf,
        std::string& outError
    );
    bool DeriveSuperOffset(const std::unordered_set<std::uintptr_t>& klasses, std::string& outError);
    bool DeriveLoaderLists(const std::unordered_set<std::uintptr_t>& klasses, std::string& outError);
    bool DeriveArrayElementOffset(const std::unordered_set<std::uintptr_t>& klasses, std::string& outError);

    [[nodiscard]] std::optional<std::string> ReadPoolSymbol(std::uintptr_t pool, std::uint16_t index, const CpInfo& cp) const;
    [[nodiscard]] bool CheckCpSymbols(
        std::uintptr_t pool, std::uint32_t symOff, std::uint32_t symHdr, const std::vector<std::uint16_t>& indices) const;
    [[nodiscard]] std::optional<CpInfo> ProbeCpLayout(std::uintptr_t pool) const;

    bool FindConstantPool(
        std::uintptr_t klass,
        std::uint32_t& outSlot,
        std::uintptr_t& outPool,
        std::uint32_t& outHolderOff,
        CpInfo& outCp,
        std::string& outError
    );
    std::optional<std::uintptr_t> FindConstantPoolAt(std::uintptr_t klass, std::uint32_t slot, std::uint32_t holderOff);
    bool FindFieldArray(
        std::uintptr_t klass,
        std::uintptr_t pool,
        const CpInfo& cp,
        const std::vector<std::uint32_t>& slots,
        std::uint32_t& outSlot,
        std::uintptr_t& outArr,
        std::string& outError
    );
    bool DeriveFieldRecord(
        std::uintptr_t arrayVa,
        std::uintptr_t pool,
        const CpInfo& cp,
        FieldRecordLayout& outRec,
        std::string& outError
    );
    [[nodiscard]] std::optional<std::map<std::string, std::pair<std::uint32_t, std::string>>> ReadFieldsOf(
        std::uintptr_t klass,
        std::uint32_t slotCp,
        std::uint32_t holderOff,
        std::uint32_t slotFieldArr,
        const FieldRecordLayout& rec,
        const CpInfo& cp
    );
    bool ConfirmFieldCountOffset(
        const std::unordered_set<std::uintptr_t>& klasses,
        std::uint32_t slotCp,
        std::uint32_t slotFieldArr,
        const FieldRecordLayout& rec,
        const CpInfo& cp,
        std::uint32_t classFieldCountVal,
        std::uint32_t& outOff,
        std::string& outError
    );
    bool DeriveStringFields(
        const std::unordered_set<std::uintptr_t>& klasses,
        const std::unordered_map<std::uintptr_t, std::uintptr_t>& mirrorOf,
        std::uint32_t mirrorNameOff,
        std::uint32_t slotCp,
        std::uint32_t slotFieldArr,
        const FieldRecordLayout& rec,
        const CpInfo& cp,
        std::uint32_t& outValueOff,
        std::uint32_t& outCoderOff,
        std::string& outError
    );
    [[nodiscard]] std::optional<std::string> ReadMirrorNameStr(
        std::uintptr_t mirrorVa,
        std::uint32_t mirrorNameOff,
        std::uint32_t strValOff,
        std::uint32_t strCoderOff
    ) const;
    bool DeriveClassLoaderFields(
        const std::unordered_set<std::uintptr_t>& klasses,
        const std::unordered_map<std::uintptr_t, std::uintptr_t>& mirrorOf,
        std::uint32_t mirrorNameOff,
        std::uint32_t mirrorLoaderOff,
        std::uint32_t slotCp,
        std::uint32_t slotFieldArr,
        const FieldRecordLayout& rec,
        const CpInfo& cp,
        std::uint32_t strValOff,
        std::uint32_t strCoderOff,
        std::uint32_t& outSclOff,
        std::uint32_t& outLoaderDataOff,
        std::string& outError
    );
    [[nodiscard]] bool IsExecutableVa(std::uintptr_t va) const;
    [[nodiscard]] std::uint32_t FindKlassNameSlot(
        const std::unordered_set<std::uintptr_t>& klasses,
        const std::unordered_map<std::uintptr_t, std::uintptr_t>& mirrorOf,
        std::uint32_t mirrorNameOff,
        std::uint32_t strValOff,
        std::uint32_t strCoderOff,
        const CpInfo& cp
    );
    bool DeriveMethodAndPoolCacheOffsets(
        const std::unordered_set<std::uintptr_t>& klasses,
        std::uintptr_t klass,
        std::uintptr_t pool,
        const CpInfo& cp,
        std::uint32_t slotCp,
        std::uint32_t slotFieldArr,
        std::uintptr_t fieldArr,
        std::uint32_t& outCpCacheOff,
        std::uint32_t& outCpRefMapOff,
        std::uint32_t& outSlotMethodArr,
        std::uint32_t& outSlotMethodPrint,
        std::uint32_t& outNameDecRva,
        std::uint32_t& outSigDecRva,
        std::uint32_t& outMethodCmOff,
        std::uint32_t& outMethodFlagsOff,
        std::uint32_t& outMethodI2iOff,
        std::uint32_t& outMethodInterpOff,
        std::uint32_t& outMethodCompOff,
        std::uint32_t& outMethodCodeOff,
        std::uint32_t& outKlassMethodCountOff,
        std::uint32_t& outCmConstOff,
        std::uint32_t& outCmSizeWordsOff,
        std::uint32_t& outCmParamsOff,
        std::uint32_t& outCmFlagsOff,
        std::uint32_t& outCmCodeOff,
        std::string& outError
    );

    [[nodiscard]] bool InClassSpace(std::uint64_t val) const noexcept {
        return classSpace_ != 0 && val >= classSpace_ && val < classSpaceEnd_;
    }

    [[nodiscard]] std::uintptr_t DecodeKlassPtr(std::uint32_t narrowVal) const noexcept {
        if (narrowVal == 0) return 0;
        return narrowKlassBase_ + (static_cast<std::uintptr_t>(narrowVal) << narrowShift_);
    }

    const ProcessReader& proc_;
    RemoteEmulator& emu_;
    RemoteModuleInfo jvm_;
    bool verbose_ = true;

    std::uintptr_t classSpace_ = 0;
    std::uintptr_t classSpaceEnd_ = 0;
    std::uintptr_t narrowKlassBase_ = 0;
    std::unordered_map<std::uintptr_t, KlassSnapshot> rawKlasses_;
    std::uint32_t kMirrorOff_ = 0;
    std::uint32_t mKlassOff_ = 0;
    std::uint32_t narrowShift_ = 3;
    std::uintptr_t classKlass_ = 0;
    std::uint32_t kSuperOff_ = 0;
    std::uint32_t kLoaderOff_ = 0;
    std::uint32_t kNextOff_ = 0;
    std::uint32_t cldClassesOff_ = 0;
    std::uint32_t kElemOff_ = 0;
    std::uint32_t cpHolder_ = 0;
};

} // namespace szd::jvm_detail
