#include "jvm/JvmLayout.hpp"

#include "core/ProcessReader.hpp"
#include "emu/RemoteEmulator.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace szd {

namespace {

constexpr std::uintptr_t kClassSpaceSize = 1ULL << 30;
constexpr std::uintptr_t kNarrowLimit = 1ULL << 35;
constexpr std::size_t kKlassScanBytes = 0x200;
constexpr std::uint32_t kMaxVtableSlots = 64;

[[nodiscard]] bool IsValidTag(std::uint8_t b) noexcept {
    return b <= 20 || (b >= 100 && b <= 106);
}

[[nodiscard]] bool IsIdentifierStr(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (unsigned char ch : s) {
        if (ch < 0x20 || ch == '.' || ch == ';' || ch == '[' || ch == '/' || ch == '<' || ch == '>') {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool IsFieldTypeDescriptor(std::string_view s) noexcept {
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

[[nodiscard]] bool IsMethodName(std::string_view s) noexcept {
    if (s == "<init>" || s == "<clinit>") return true;
    return IsIdentifierStr(s);
}

[[nodiscard]] std::size_t FieldTypeEnd(std::string_view s, std::size_t pos) noexcept {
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

[[nodiscard]] std::optional<std::uint32_t> MethodParameterSlots(std::string_view desc) noexcept {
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

[[nodiscard]] std::vector<std::uint32_t> SlotOrder() {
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

    [[nodiscard]] std::uint64_t Ptr(std::size_t off) const noexcept {
        std::uint64_t v = 0;
        std::memcpy(&v, bytes.data() + off, 8);
        return v;
    }
    [[nodiscard]] std::uint16_t U16(std::size_t off) const noexcept {
        std::uint16_t v = 0;
        std::memcpy(&v, bytes.data() + off, 2);
        return v;
    }
    [[nodiscard]] std::int32_t I32(std::size_t off) const noexcept {
        std::int32_t v = 0;
        std::memcpy(&v, bytes.data() + off, 4);
        return v;
    }
};

class LayoutDiscovery {
public:
    LayoutDiscovery(const ProcessReader& proc, RemoteEmulator& emu, const RemoteModuleInfo& jvm, bool verbose)
        : proc_(proc), emu_(emu), jvm_(jvm), verbose_(verbose) {}

    bool Run(JvmLayout& out, std::string& outError) {
        if (jvm_.rdataStart == 0 || jvm_.rdataEnd <= jvm_.rdataStart) {
            outError = "jvm.dll .rdata section range invalid.";
            return false;
        }

        if (!CollectKlassCandidates(outError)) {
            return false;
        }
        if (verbose_) {
            std::printf("[LAYOUT] ClassSpace=0x%llX | Klass candidates=%zu\n",
                static_cast<unsigned long long>(classSpace_), rawKlasses_.size());
        }

        if (!DeriveMirrorOffsets(outError)) return false;

        // Filter to Klasses whose mirror has a valid reciprocal pointer
        std::unordered_map<std::uintptr_t, std::uintptr_t> mirrorOf;
        for (const auto& [kva, ks] : rawKlasses_) {
            const std::uintptr_t m = static_cast<std::uintptr_t>(ks.Ptr(kMirrorOff_));
            if (m == 0 || (m & 7ULL) != 0 || m >= kNarrowLimit) continue;
            const auto back = proc_.Read<std::uint64_t>(m + mKlassOff_, true);
            if (back.has_value() && *back == kva) {
                mirrorOf.emplace(kva, m);
            }
        }
        if (mirrorOf.size() < 200) {
            outError = "Too few reciprocal Klass<->Mirror pairs: " + std::to_string(mirrorOf.size());
            return false;
        }

        std::unordered_set<std::uintptr_t> klasses;
        for (const auto& [kva, m] : mirrorOf) klasses.insert(kva);

        if (!DeriveNarrowShift(klasses, mirrorOf, outError)) return false;
        if (!DeriveSuperOffset(klasses, outError)) return false;
        if (!DeriveLoaderLists(klasses, outError)) return false;
        if (!DeriveArrayElementOffset(klasses, outError)) return false;

        if (verbose_) {
            std::printf("[LAYOUT] shift=%u kMirror=0x%X mKlass=0x%X kSuper=0x%X kLoader=0x%X kNext=0x%X cldList=0x%X kElem=0x%X\n",
                narrowShift_, kMirrorOff_, mKlassOff_, kSuperOff_, kLoaderOff_, kNextOff_, cldClassesOff_, kElemOff_);
        }

        // Find ConstantPool & FieldInfo slots on java.lang.Class Klass via Unicorn emulation
        std::uintptr_t pool = 0;
        std::uint32_t cpHolderOff = 0;
        CpInfo cp{};
        std::uint32_t slotCp = 0;
        if (!FindConstantPool(classKlass_, slotCp, pool, cpHolderOff, cp, outError)) {
            return false;
        }

        if (verbose_) {
            std::printf("[LAYOUT] slot_cp=%u pool=0x%llX cpTags=0x%X cpSym=0x%X symHdr=%u utf8Tag=%u\n",
                slotCp, static_cast<unsigned long long>(pool), cp.tagsOff, cp.symbolsOff, cp.symbolHeader, cp.utf8Tag);
        }

        std::vector<std::uint32_t> fieldSlots;
        for (std::uint32_t s : SlotOrder()) {
            if (s != slotCp) fieldSlots.push_back(s);
        }
        std::uint32_t slotFieldArr = 0;
        std::uintptr_t fieldArr = 0;
        if (!FindFieldArray(classKlass_, pool, cp, fieldSlots, slotFieldArr, fieldArr, outError)) {
            return false;
        }

        FieldRecordLayout rec{};
        if (!DeriveFieldRecord(fieldArr, pool, cp, rec, outError)) {
            return false;
        }

        std::uint32_t fieldCountOff = 0;
        if (!ConfirmFieldCountOffset(klasses, slotCp, slotFieldArr, rec, cp, rec.javaFieldCount, fieldCountOff, outError)) {
            return false;
        }

        const auto nameIt = rec.knownOffsets.find("name");
        const auto loaderIt = rec.knownOffsets.find("classLoader");
        if (nameIt == rec.knownOffsets.end() || loaderIt == rec.knownOffsets.end()) {
            outError = "java.lang.Class missing name/classLoader offset.";
            return false;
        }
        const std::uint32_t mirrorNameOff = nameIt->second;
        const std::uint32_t mirrorLoaderOff = loaderIt->second;

        // Discover java.lang.String.value and coder fields from mirror cached name objects
        std::uint32_t strValOff = 0;
        std::uint32_t strCoderOff = 0;
        if (!DeriveStringFields(klasses, mirrorOf, mirrorNameOff, slotCp, slotFieldArr, rec, cp, strValOff, strCoderOff, outError)) {
            return false;
        }

        // Locate java.lang.ClassLoader.scl & loader_data injected field
        std::uint32_t sclOff = 0;
        std::uint32_t loaderDataOff = 0;
        if (!DeriveClassLoaderFields(klasses, mirrorOf, mirrorNameOff, mirrorLoaderOff,
                slotCp, slotFieldArr, rec, cp, strValOff, strCoderOff, sclOff, loaderDataOff, outError)) {
            return false;
        }

        // Locate ConstantPool._cache and Klass method/ConstMethod layout dynamically
        std::uint32_t cpCacheOff = 0;
        std::uint32_t cpRefMapOff = 0;
        std::uint32_t slotMethodArr = 0;
        std::uint32_t slotMethodPrint = 0;
        std::uint32_t methodNameDecRva = 0;
        std::uint32_t methodSigDecRva = 0;
        std::uint32_t methodCmOff = 0;
        std::uint32_t methodFlagsOff = 0;
        std::uint32_t methodI2iOff = 0;
        std::uint32_t methodInterpOff = 0;
        std::uint32_t methodCompOff = 0;
        std::uint32_t methodCodeOff = 0;
        std::uint32_t klassMethodCountOff = 0;
        std::uint32_t cmConstOff = 0;
        std::uint32_t cmSizeWordsOff = 0;
        std::uint32_t cmParamsOff = 0;
        std::uint32_t cmFlagsOff = 0;
        std::uint32_t cmCodeOff = 0;
        if (!DeriveMethodAndPoolCacheOffsets(
                klasses, classKlass_, pool, cp, slotCp, slotFieldArr, fieldArr,
                cpCacheOff, cpRefMapOff, slotMethodArr, slotMethodPrint,
                methodNameDecRva, methodSigDecRva, methodCmOff, methodFlagsOff,
                methodI2iOff, methodInterpOff, methodCompOff, methodCodeOff,
                klassMethodCountOff, cmConstOff, cmSizeWordsOff, cmParamsOff,
                cmFlagsOff, cmCodeOff, outError)) {
            return false;
        }

        const std::uint32_t slotKlassName = FindKlassNameSlot(
            klasses, mirrorOf, mirrorNameOff, strValOff, strCoderOff, cp);

        out = JvmLayout{};
        out.jvmSha256 = proc_.ComputeModuleFileSha256(jvm_);
        out.jvmPeId = proc_.ComputeModulePeFingerprint(jvm_);
        if (out.jvmSha256.empty()) out.jvmSha256 = out.jvmPeId;
        out.version = 4;
        out.narrowShift = narrowShift_;
        out.klassNext = kNextOff_;
        out.klassLoaderData = kLoaderOff_;
        out.klassMirror = kMirrorOff_;
        out.klassSuper = kSuperOff_;
        out.klassArrayElement = kElemOff_;
        out.klassFieldCount = fieldCountOff;
        out.klassMethodCount = klassMethodCountOff;
        out.mirrorKlass = mKlassOff_;
        out.mirrorName = mirrorNameOff;
        out.mirrorClassLoader = mirrorLoaderOff;
        out.stringValue = strValOff;
        out.stringCoder = strCoderOff;
        out.loaderDataClasses = cldClassesOff_;
        out.classLoaderData = loaderDataOff;
        out.classLoaderScl = sclOff;
        out.cpTags = cp.tagsOff;
        out.cpHolder = cpHolderOff;
        out.cpSymbols = cp.symbolsOff;
        out.cpCache = cpCacheOff;
        out.cpRefMap = cpRefMapOff;
        out.cpUtf8Tag = cp.utf8Tag;
        out.symbolHeader = cp.symbolHeader;
        out.slotKlassName = slotKlassName;
        out.slotConstantPool = slotCp;
        out.slotFieldArray = slotFieldArr;
        out.slotMethodArray = slotMethodArr;
        out.slotMethodPrint = slotMethodPrint;
        out.methodNameDecoderRva = methodNameDecRva;
        out.methodSigDecoderRva = methodSigDecRva;
        out.methodConstMethod = methodCmOff;
        out.methodFlags = methodFlagsOff;
        out.methodI2iEntry = methodI2iOff;
        out.methodInterpretedEntry = methodInterpOff;
        out.methodCompiledEntry = methodCompOff;
        out.methodCode = methodCodeOff;
        out.cmConstants = cmConstOff;
        out.cmSizeWords = cmSizeWordsOff;
        out.cmSizeOfParameters = cmParamsOff;
        out.cmFlags = cmFlagsOff;
        out.cmCodeOffset = cmCodeOff;
        out.fieldStride = rec.stride;
        out.fieldFlags = rec.flags;
        out.fieldName = rec.name;
        out.fieldSignature = rec.signature;
        out.fieldOffset = rec.offset;
        out.fieldInitval = rec.initval;
        out.classSpaceStart = classSpace_;
        out.classKlassVa = classKlass_;
        return true;
    }

private:
    bool CollectKlassCandidates(std::string& outError) {
        const auto allRegions = proc_.QueryRegions(0, kNarrowLimit);
        for (std::size_t i = 0; i < allRegions.size(); ++i) {
            const auto& r = allRegions[i];
            if (r.type != MEM_PRIVATE || r.allocBase != r.base) continue;

            // Measure total reservation span for this allocBase
            std::uintptr_t reserveEnd = r.End();
            std::size_t j = i + 1;
            while (j < allRegions.size() && allRegions[j].allocBase == r.allocBase) {
                reserveEnd = allRegions[j].End();
                ++j;
            }
            if ((reserveEnd - r.allocBase) != kClassSpaceSize) {
                i = j - 1;
                continue;
            }

            classSpace_ = r.allocBase;
            for (std::size_t k = i; k < j; ++k) {
                const auto& cr = allRegions[k];
                if (!cr.IsCommittedReadable() || cr.size < kKlassScanBytes) continue;
                std::vector<std::uint8_t> buf(cr.size);
                if (!proc_.ReadRaw(cr.base, buf.data(), cr.size)) continue;
                const std::size_t maxOff = cr.size - kKlassScanBytes;
                for (std::size_t off = 0; off <= maxOff; off += 8) {
                    std::uint64_t vt = 0;
                    std::memcpy(&vt, buf.data() + off, 8);
                    if (vt >= jvm_.rdataStart && vt < jvm_.rdataEnd) {
                        std::int32_t lh = 0;
                        std::memcpy(&lh, buf.data() + off + 8, 4);
                        if (lh != 0 && lh < (1 << 20)) {
                            KlassSnapshot ks{};
                            ks.va = cr.base + off;
                            std::memcpy(ks.bytes.data(), buf.data() + off, kKlassScanBytes);
                            rawKlasses_.emplace(ks.va, std::move(ks));
                        }
                    }
                }
            }
            i = j - 1;
        }

        if (rawKlasses_.empty()) {
            outError = "No Klass objects found in 1GB compressed class space.";
            return false;
        }
        return true;
    }

    bool DeriveMirrorOffsets(std::string& outError) {
        std::map<std::pair<std::uint32_t, std::uint32_t>, std::size_t> votes;
        const std::size_t step = (std::max<std::size_t>)(1, rawKlasses_.size() / 400);
        std::size_t sampled = 0;
        std::size_t idx = 0;
        for (const auto& [kva, ks] : rawKlasses_) {
            if ((idx++ % step) != 0) continue;
            ++sampled;
            for (std::uint32_t ko = 0x10; ko < kKlassScanBytes; ko += 8) {
                const std::uintptr_t m = static_cast<std::uintptr_t>(ks.Ptr(ko));
                if (m == 0 || (m & 7ULL) != 0 || m >= kNarrowLimit ||
                    (m >= classSpace_ && m < classSpace_ + kClassSpaceSize)) {
                    continue;
                }
                std::array<std::uint8_t, 0x100> mirror{};
                if (!proc_.ReadCached(m, mirror.data(), mirror.size())) continue;
                for (std::uint32_t mo = 8; mo < 0x100; mo += 8) {
                    std::uint64_t back = 0;
                    std::memcpy(&back, mirror.data() + mo, 8);
                    if (back == kva) {
                        votes[{ko, mo}] += 1;
                    }
                }
            }
        }
        if (votes.empty()) {
            outError = "Klass <-> Mirror reciprocal pointer pair not found.";
            return false;
        }
        auto best = std::max_element(votes.begin(), votes.end(), [](const auto& a, const auto& b) {
            return a.second < b.second;
        });
        if (best->second * 20 < sampled * 17) {
            outError = "Klass <-> Mirror vote count too low.";
            return false;
        }
        kMirrorOff_ = best->first.first;
        mKlassOff_ = best->first.second;
        return true;
    }

    bool DeriveNarrowShift(
        const std::unordered_set<std::uintptr_t>& klasses,
        const std::unordered_map<std::uintptr_t, std::uintptr_t>& mirrorOf,
        std::string& outError
    ) {
        for (std::uint32_t shift : { 3U, 0U, 4U }) {
            std::map<std::uintptr_t, std::size_t> counts;
            bool allInKlasses = true;
            std::size_t checked = 0;
            for (std::uintptr_t kva : klasses) {
                if (checked >= 200) break;
                const auto u32 = proc_.Read<std::uint32_t>(mirrorOf.at(kva) + 8, true);
                if (!u32.has_value()) { allInKlasses = false; break; }
                const std::uintptr_t decoded = static_cast<std::uintptr_t>(*u32) << shift;
                if (klasses.find(decoded) == klasses.end()) {
                    allInKlasses = false;
                    break;
                }
                counts[decoded] += 1;
                ++checked;
            }
            if (allInKlasses && !counts.empty() && counts.size() <= 4) {
                narrowShift_ = shift;
                classKlass_ = std::max_element(counts.begin(), counts.end(), [](const auto& a, const auto& b) {
                    return a.second < b.second;
                })->first;
                return true;
            }
        }
        outError = "Failed to derive narrow compressed class shift.";
        return false;
    }

    bool DeriveSuperOffset(const std::unordered_set<std::uintptr_t>& klasses, std::string& outError) {
        std::vector<std::uint32_t> found;
        for (std::uint32_t off = 0x10; off < kKlassScanBytes; off += 8) {
            std::unordered_map<std::uintptr_t, std::uintptr_t> nextMap;
            bool bad = false;
            for (std::uintptr_t kva : klasses) {
                const std::uintptr_t s = static_cast<std::uintptr_t>(rawKlasses_.at(kva).Ptr(off));
                if (s == kva || (s != 0 && klasses.find(s) == klasses.end())) {
                    bad = true;
                    break;
                }
                nextMap.emplace(kva, s);
            }
            if (bad) continue;

            std::unordered_map<std::uintptr_t, std::uintptr_t> rootOf;
            std::set<std::uintptr_t> distinctRoots;
            bool cycle = false;
            for (std::uintptr_t start : klasses) {
                std::vector<std::uintptr_t> path;
                std::unordered_set<std::uintptr_t> visiting;
                std::uintptr_t cur = start;
                while (rootOf.find(cur) == rootOf.end()) {
                    if (!visiting.insert(cur).second) { cycle = true; break; }
                    path.push_back(cur);
                    const std::uintptr_t nx = nextMap.at(cur);
                    if (nx == 0) {
                        rootOf[cur] = cur;
                        break;
                    }
                    cur = nx;
                }
                if (cycle) break;
                const std::uintptr_t r = rootOf.at(cur);
                for (std::uintptr_t p : path) rootOf[p] = r;
                distinctRoots.insert(r);
            }
            if (!cycle && distinctRoots.size() == 1) {
                found.push_back(off);
            }
        }
        if (found.size() != 1) {
            outError = "Klass::_super offset ambiguous (" + std::to_string(found.size()) + " matches).";
            return false;
        }
        kSuperOff_ = found.front();
        return true;
    }

    bool DeriveLoaderLists(const std::unordered_set<std::uintptr_t>& klasses, std::string& outError) {
        std::vector<std::uint32_t> loaderOffsets;
        for (std::uint32_t o = 0x10; o < kKlassScanBytes; o += 8) {
            std::unordered_set<std::uintptr_t> uniqueLoaders;
            bool ok = true;
            for (std::uintptr_t kva : klasses) {
                const std::uintptr_t v = static_cast<std::uintptr_t>(rawKlasses_.at(kva).Ptr(o));
                if (v == 0 || (v & 7ULL) != 0 || (v >= classSpace_ && v < classSpace_ + kClassSpaceSize) ||
                    klasses.find(v) != klasses.end()) {
                    ok = false;
                    break;
                }
                uniqueLoaders.insert(v);
            }
            if (ok && uniqueLoaders.size() <= 2000 && uniqueLoaders.size() < klasses.size()) {
                loaderOffsets.push_back(o);
            }
        }

        std::vector<std::uint32_t> linkOffsets;
        for (std::uint32_t o = 0x08; o < kKlassScanBytes; o += 8) {
            std::unordered_set<std::uintptr_t> nonZeroTargets;
            bool ok = true;
            for (std::uintptr_t kva : klasses) {
                const std::uintptr_t v = static_cast<std::uintptr_t>(rawKlasses_.at(kva).Ptr(o));
                if (v == kva || (v != 0 && klasses.find(v) == klasses.end())) {
                    ok = false;
                    break;
                }
                if (v != 0) nonZeroTargets.insert(v);
            }
            if (ok && nonZeroTargets.size() * 10 >= (klasses.size() > 50 ? (klasses.size() - 50) * 9 : 1)) {
                linkOffsets.push_back(o);
            }
        }

        struct Trio { std::uint32_t lo, no, co; };
        std::vector<Trio> results;
        for (std::uint32_t lo : loaderOffsets) {
            std::unordered_map<std::uintptr_t, std::unordered_set<std::uintptr_t>> groups;
            for (std::uintptr_t kva : klasses) {
                groups[static_cast<std::uintptr_t>(rawKlasses_.at(kva).Ptr(lo))].insert(kva);
            }
            auto largest = std::max_element(groups.begin(), groups.end(), [](const auto& a, const auto& b) {
                return a.second.size() < b.second.size();
            });
            std::array<std::uint8_t, 0x100> headArea{};
            if (!proc_.ReadCached(largest->first, headArea.data(), headArea.size())) continue;

            for (std::uint32_t no : linkOffsets) {
                for (std::uint32_t co = 0; co < 0x100; co += 8) {
                    std::uintptr_t head = 0;
                    std::memcpy(&head, headArea.data() + co, 8);
                    if (largest->second.find(head) == largest->second.end()) continue;
                    std::unordered_set<std::uintptr_t> walked;
                    std::uintptr_t cur = head;
                    bool broken = false;
                    while (cur != 0) {
                        if (!walked.insert(cur).second) { broken = true; break; }
                        auto it = rawKlasses_.find(cur);
                        if (it == rawKlasses_.end()) { broken = true; break; }
                        cur = static_cast<std::uintptr_t>(it->second.Ptr(no));
                    }
                    if (!broken && walked == largest->second) {
                        results.push_back(Trio{ lo, no, co });
                    }
                }
            }
        }
        if (results.size() != 1) {
            outError = "ClassLoaderData linked list layout ambiguous (" + std::to_string(results.size()) + ").";
            return false;
        }
        kLoaderOff_ = results.front().lo;
        kNextOff_ = results.front().no;
        cldClassesOff_ = results.front().co;
        return true;
    }

    bool DeriveArrayElementOffset(const std::unordered_set<std::uintptr_t>& klasses, std::string& outError) {
        std::unordered_set<std::uintptr_t> arrays;
        for (std::uintptr_t kva : klasses) {
            const std::uint32_t lh = static_cast<std::uint32_t>(rawKlasses_.at(kva).I32(8));
            if (((lh >> 30) & 3U) == 2U) {
                arrays.insert(kva);
            }
        }
        if (arrays.empty()) {
            outError = "No ObjArrayKlass loaded in process.";
            return false;
        }

        std::vector<std::pair<std::uint32_t, std::size_t>> cands;
        for (std::uint32_t o = 0x10; o < kKlassScanBytes; o += 8) {
            if (o == kSuperOff_ || o == kNextOff_) continue;
            bool ok = true;
            std::size_t nestedCount = 0;
            for (std::uintptr_t kva : arrays) {
                const std::uintptr_t v = static_cast<std::uintptr_t>(rawKlasses_.at(kva).Ptr(o));
                if (v == kva || klasses.find(v) == klasses.end()) {
                    ok = false;
                    break;
                }
                if (arrays.find(v) != arrays.end()) {
                    ++nestedCount;
                }
            }
            if (ok) {
                cands.emplace_back(o, nestedCount);
            }
        }
        std::vector<std::uint32_t> nestedOnly;
        for (const auto& [o, cnt] : cands) {
            if (cnt > 0) nestedOnly.push_back(o);
        }
        if (nestedOnly.size() == 1) {
            kElemOff_ = nestedOnly.front();
            return true;
        }
        if (!cands.empty() && nestedOnly.empty()) {
            kElemOff_ = cands.front().first;
            return true;
        }
        outError = "ObjArrayKlass element offset ambiguous.";
        return false;
    }

    [[nodiscard]] std::optional<std::string> ReadPoolSymbol(std::uintptr_t pool, std::uint16_t index, const CpInfo& cp) const {
        const auto tagBaseOpt = proc_.Read<std::uintptr_t>(pool + cp.tagsOff, true);
        if (!tagBaseOpt.has_value() || *tagBaseOpt == 0) return std::nullopt;
        const auto tagLenOpt = proc_.Read<std::uint32_t>(*tagBaseOpt, true);
        if (!tagLenOpt.has_value() || index == 0 || index >= *tagLenOpt) return std::nullopt;
        const auto tagByte = proc_.Read<std::uint8_t>(*tagBaseOpt + 4 + index, true);
        if (!tagByte.has_value() || *tagByte != cp.utf8Tag) return std::nullopt;

        const auto symRawOpt = proc_.Read<std::uintptr_t>(pool + cp.symbolsOff + 8ULL * index, true);
        if (!symRawOpt.has_value()) return std::nullopt;
        const std::uintptr_t symVa = static_cast<std::uintptr_t>(*symRawOpt & ~1ULL);
        const auto symLenOpt = proc_.Read<std::uint16_t>(symVa, true);
        if (!symLenOpt.has_value()) return std::nullopt;
        if (*symLenOpt == 0) return std::string{};
        std::string text(*symLenOpt, '\0');
        if (!proc_.ReadCached(symVa + cp.symbolHeader, text.data(), *symLenOpt)) return std::nullopt;
        return text;
    }

    [[nodiscard]] bool CheckCpSymbols(std::uintptr_t pool, std::uint32_t symOff, std::uint32_t symHdr, const std::vector<std::uint16_t>& indices) const {
        for (std::uint16_t idx : indices) {
            const auto symRawOpt = proc_.Read<std::uintptr_t>(pool + symOff + 8ULL * idx, true);
            if (!symRawOpt.has_value()) return false;
            const std::uintptr_t symVa = static_cast<std::uintptr_t>(*symRawOpt & ~1ULL);
            const auto lenOpt = proc_.Read<std::uint16_t>(symVa, true);
            if (!lenOpt.has_value()) return false;
            if (*lenOpt > 0x2000) return false;
            if (*lenOpt > 0) {
                std::vector<std::uint8_t> body(*lenOpt);
                if (!proc_.ReadCached(symVa + symHdr, body.data(), *lenOpt)) return false;
                for (std::uint8_t b : body) {
                    if (b < 0x20) return false;
                }
            }
        }
        return true;
    }

    [[nodiscard]] std::optional<CpInfo> ProbeCpLayout(std::uintptr_t pool) const {
        std::array<std::uint8_t, 0x100> data{};
        if (!proc_.ReadCached(pool, data.data(), data.size())) return std::nullopt;
        for (std::uint32_t t = 0; t < 0x100; t += 8) {
            std::uintptr_t tags = 0;
            std::memcpy(&tags, data.data() + t, 8);
            if (tags == 0 || (tags & 7ULL) != 0) continue;
            const auto lenOpt = proc_.Read<std::uint32_t>(tags, true);
            if (!lenOpt.has_value() || *lenOpt < 2 || *lenOpt > 0x10000) continue;
            std::vector<std::uint8_t> body(*lenOpt);
            if (!proc_.ReadCached(tags + 4, body.data(), body.size())) continue;
            if (body[0] != 0) continue;
            bool badTag = false;
            std::array<std::uint32_t, 256> freq{};
            for (std::size_t i = 0; i < body.size(); ++i) {
                if (!IsValidTag(body[i])) { badTag = true; break; }
                if (i > 0) freq[body[i]] += 1;
            }
            if (badTag) continue;

            std::vector<std::pair<std::uint32_t, std::uint8_t>> sortedTags;
            for (std::uint32_t tag = 1; tag < 256; ++tag) {
                if (freq[tag] > 0) sortedTags.emplace_back(freq[tag], static_cast<std::uint8_t>(tag));
            }
            std::sort(sortedTags.rbegin(), sortedTags.rend());
            for (std::size_t ti = 0; ti < sortedTags.size() && ti < 4; ++ti) {
                const std::uint8_t utf8Tag = sortedTags[ti].second;
                std::vector<std::uint16_t> indices;
                for (std::uint32_t bi = 1; bi < body.size() && indices.size() < 16; ++bi) {
                    if (body[bi] == utf8Tag) indices.push_back(static_cast<std::uint16_t>(bi));
                }
                if (indices.empty()) continue;
                for (std::uint32_t s = 0x28; s < 0x100; s += 8) {
                    for (std::uint32_t hs : { 6U, 8U, 4U }) {
                        if (CheckCpSymbols(pool, s, hs, indices)) {
                            return CpInfo{ t, s, hs, utf8Tag };
                        }
                    }
                }
            }
        }
        return std::nullopt;
    }

    bool FindConstantPool(
        std::uintptr_t klass,
        std::uint32_t& outSlot,
        std::uintptr_t& outPool,
        std::uint32_t& outHolderOff,
        CpInfo& outCp,
        std::string& outError
    ) {
        const auto vtableOpt = proc_.Read<std::uintptr_t>(klass, true);
        if (!vtableOpt.has_value()) { outError = "Failed reading Class vtable."; return false; }
        const std::uintptr_t csLo = classSpace_;
        const std::uintptr_t csHi = classSpace_ + kClassSpaceSize;

        std::size_t slotsTested = 0;
        for (std::uint32_t slot : SlotOrder()) {
            const auto entryOpt = proc_.Read<std::uintptr_t>(*vtableOpt + 8ULL * slot, true);
            if (!entryOpt.has_value() || *entryOpt < jvm_.base || *entryOpt >= jvm_.base + jvm_.imageSize) continue;
            ++slotsTested;

            std::uintptr_t foundPool = 0;
            std::uint32_t foundHolder = 0;
            CpInfo foundCp{};

            auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
                for (std::uint64_t val : regs) {
                    if (val == 0 || val == klass || (val & 7ULL) != 0 || val < kNarrowLimit ||
                        (val >= csLo && val < csHi)) {
                        continue;
                    }
                    std::array<std::uint8_t, 0x60> hdr{};
                    if (!proc_.ReadCached(static_cast<std::uintptr_t>(val), hdr.data(), hdr.size())) continue;
                    for (std::uint32_t h = 0; h < 0x60; h += 8) {
                        std::uint64_t k = 0;
                        std::memcpy(&k, hdr.data() + h, 8);
                        if (k == klass) {
                            if (const auto cpOpt = ProbeCpLayout(static_cast<std::uintptr_t>(val)); cpOpt.has_value()) {
                                foundPool = static_cast<std::uintptr_t>(val);
                                foundHolder = h;
                                foundCp = *cpOpt;
                                return foundPool;
                            }
                        }
                    }
                }
                return std::nullopt;
            };

            if (emu_.EmulateUntil(*entryOpt, klass, stop).has_value()) {
                outSlot = slot;
                outPool = foundPool;
                outHolderOff = foundHolder;
                cpHolder_ = foundHolder;
                outCp = foundCp;
                return true;
            }
        }
        char errBuf[192]{};
        std::snprintf(
            errBuf,
            sizeof(errBuf),
            "No Klass virtual method yielded ConstantPool (klass=0x%llX, vt=0x%llX, slots=%zu, tebs=%zu).",
            static_cast<unsigned long long>(klass),
            static_cast<unsigned long long>(*vtableOpt),
            slotsTested,
            emu_.TebCount()
        );
        outError = errBuf;
        return false;
    }

    std::optional<std::uintptr_t> FindConstantPoolAt(std::uintptr_t klass, std::uint32_t slot, std::uint32_t holderOff) {
        const auto vtOpt = proc_.Read<std::uintptr_t>(klass, true);
        if (!vtOpt.has_value()) return std::nullopt;
        const auto entryOpt = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * slot, true);
        if (!entryOpt.has_value() || *entryOpt == 0) return std::nullopt;
        const std::uintptr_t csLo = classSpace_;
        const std::uintptr_t csHi = classSpace_ + kClassSpaceSize;

        auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
            for (std::uint64_t val : regs) {
                if (val >= kNarrowLimit && (val & 7ULL) == 0 && val != klass && !(val >= csLo && val < csHi)) {
                    const auto h = proc_.Read<std::uintptr_t>(static_cast<std::uintptr_t>(val) + holderOff, true);
                    if (h.has_value() && *h == klass) {
                        return static_cast<std::uintptr_t>(val);
                    }
                }
            }
            return std::nullopt;
        };
        return emu_.EmulateUntil(*entryOpt, klass, stop);
    }

    bool FindFieldArray(
        std::uintptr_t klass,
        std::uintptr_t pool,
        const CpInfo& cp,
        const std::vector<std::uint32_t>& slots,
        std::uint32_t& outSlot,
        std::uintptr_t& outArr,
        std::string& outError
    ) {
        const auto vtOpt = proc_.Read<std::uintptr_t>(klass, true);
        if (!vtOpt.has_value()) { outError = "Failed reading Klass vtable."; return false; }
        const std::uintptr_t csLo = classSpace_;
        const std::uintptr_t csHi = classSpace_ + kClassSpaceSize;

        for (std::uint32_t slot : slots) {
            const auto entryOpt = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * slot, true);
            if (!entryOpt.has_value() || *entryOpt < jvm_.base || *entryOpt >= jvm_.base + jvm_.imageSize) continue;

            auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
                for (std::uint64_t val : regs) {
                    if (val == 0 || (val & 1ULL) != 0 || val < 0x10000ULL || (val >= csLo && val < csHi)) {
                        continue;
                    }
                    std::array<std::uint8_t, 28> head{};
                    if (!proc_.ReadCached(static_cast<std::uintptr_t>(val), head.data(), head.size())) continue;
                    std::uint32_t length = 0;
                    std::memcpy(&length, head.data(), 4);
                    if (length < 6 || length > 0x40000) continue;
                    std::uint16_t words[12]{};
                    std::memcpy(words, head.data() + 4, 24);
                    const std::size_t win = (std::min<std::size_t>)(10, length);
                    bool hasName = false, hasType = false, hasOff = false;
                    for (std::size_t i = 0; i < win; ++i) {
                        const std::uint16_t w = words[i];
                        if ((w & 3U) == 1 && (w >> 2) >= 12) hasOff = true;
                        if (w != 0) {
                            if (const auto sym = ReadPoolSymbol(pool, w, cp); sym.has_value()) {
                                if (IsFieldTypeDescriptor(*sym)) hasType = true;
                                else if (IsIdentifierStr(*sym)) hasName = true;
                            }
                        }
                    }
                    if (hasName && hasType && hasOff) {
                        return static_cast<std::uintptr_t>(val);
                    }
                }
                return std::nullopt;
            };

            if (const auto arr = emu_.EmulateUntil(*entryOpt, klass, stop); arr.has_value()) {
                outSlot = slot;
                outArr = *arr;
                return true;
            }
        }
        outError = "No Klass virtual method yielded FieldInfo array.";
        return false;
    }

    bool DeriveFieldRecord(
        std::uintptr_t arrayVa,
        std::uintptr_t pool,
        const CpInfo& cp,
        FieldRecordLayout& outRec,
        std::string& outError
    ) {
        const auto lenOpt = proc_.Read<std::uint32_t>(arrayVa, true);
        if (!lenOpt.has_value() || *lenOpt < 6 || *lenOpt > 0x40000) {
            outError = "Invalid java.lang.Class FieldInfo length.";
            return false;
        }
        const std::uint32_t len = *lenOpt;
        std::vector<std::uint16_t> words(len);
        if (!proc_.ReadCached(arrayVa + 4, words.data(), static_cast<std::size_t>(len) * 2)) {
            outError = "Failed reading java.lang.Class FieldInfo words.";
            return false;
        }

        for (std::uint32_t stride = 6; stride <= 12; ++stride) {
            for (std::uint32_t np = 0; np < stride; ++np) {
                for (std::uint32_t sp = 0; sp < stride; ++sp) {
                    if (sp == np) continue;
                    struct Rec { std::uint32_t start; std::string name; };
                    std::vector<Rec> recs;
                    for (std::uint32_t start = 0; start + stride <= len; start += stride) {
                        const auto nm = ReadPoolSymbol(pool, words[start + np], cp);
                        const auto sg = ReadPoolSymbol(pool, words[start + sp], cp);
                        if (!nm.has_value() || !sg.has_value() ||
                            !IsIdentifierStr(*nm) || !IsFieldTypeDescriptor(*sg)) {
                            break;
                        }
                        recs.push_back(Rec{ start, *nm });
                    }
                    if (recs.size() < 2 || recs.size() * stride > len) continue;

                    const Rec* nameRec = nullptr;
                    const Rec* loaderRec = nullptr;
                    for (const auto& r : recs) {
                        if (r.name == "name") nameRec = &r;
                        else if (r.name == "classLoader") loaderRec = &r;
                    }
                    if (nameRec == nullptr || loaderRec == nullptr) continue;

                    std::vector<std::uint32_t> flagPos;
                    std::vector<std::uint32_t> offPos;
                    for (std::uint32_t p = 0; p < stride; ++p) {
                        if (p == np || p == sp) continue;
                        if (((words[nameRec->start + p] & 0xFFU) == 0x82U) &&
                            ((words[loaderRec->start + p] & 0xFFU) == 0x12U)) {
                            flagPos.push_back(p);
                        }
                        bool allOff = true;
                        for (const auto& r : recs) {
                            const std::uint16_t w = words[r.start + p];
                            if ((w & 3U) != 1 || (w >> 2) < 12) { allOff = false; break; }
                        }
                        if (allOff) offPos.push_back(p);
                    }
                    if (flagPos.size() != 1 || offPos.size() != 1) continue;

                    std::vector<std::uint32_t> initCands;
                    for (std::uint32_t p = 0; p < stride; ++p) {
                        if (p == np || p == sp || p == flagPos[0] || p == offPos[0]) continue;
                        bool anyNonZero = false;
                        bool allValidStaticFinal = true;
                        for (const auto& r : recs) {
                            const std::uint16_t iv = words[r.start + p];
                            const std::uint16_t fl = words[r.start + flagPos[0]];
                            if (iv != 0) {
                                anyNonZero = true;
                                if ((fl & 0x18U) != 0x18U) { allValidStaticFinal = false; break; }
                            }
                        }
                        if (anyNonZero && allValidStaticFinal) initCands.push_back(p);
                    }
                    if (initCands.size() != 1) continue;

                    outRec.stride = stride;
                    outRec.name = np;
                    outRec.signature = sp;
                    outRec.flags = flagPos[0];
                    outRec.offset = offPos[0];
                    outRec.initval = initCands[0];
                    outRec.javaFieldCount = static_cast<std::uint32_t>(recs.size());
                    outRec.knownOffsets.clear();
                    for (const auto& r : recs) {
                        outRec.knownOffsets[r.name] = static_cast<std::uint32_t>(words[r.start + outRec.offset] >> 2);
                    }
                    return true;
                }
            }
        }
        outError = "FieldInfo record layout on java.lang.Class not recognised.";
        return false;
    }

    [[nodiscard]] std::optional<std::map<std::string, std::pair<std::uint32_t, std::string>>> ReadFieldsOf(
        std::uintptr_t klass,
        std::uint32_t slotCp,
        std::uint32_t holderOff,
        std::uint32_t slotFieldArr,
        const FieldRecordLayout& rec,
        const CpInfo& cp
    ) {
        const auto poolOpt = FindConstantPoolAt(klass, slotCp, holderOff);
        if (!poolOpt.has_value()) return std::nullopt;
        std::uint32_t usedSlot = 0;
        std::uintptr_t arr = 0;
        std::string err;
        if (!FindFieldArray(klass, *poolOpt, cp, { slotFieldArr }, usedSlot, arr, err)) return std::nullopt;

        const auto lenOpt = proc_.Read<std::uint32_t>(arr, true);
        if (!lenOpt.has_value() || *lenOpt > 0x40000) return std::nullopt;
        std::vector<std::uint16_t> words(*lenOpt);
        if (*lenOpt > 0 && !proc_.ReadCached(arr + 4, words.data(), static_cast<std::size_t>(*lenOpt) * 2)) {
            return std::nullopt;
        }
        std::map<std::string, std::pair<std::uint32_t, std::string>> fields;
        for (std::uint32_t s = 0; s + rec.stride <= *lenOpt; s += rec.stride) {
            const auto nm = ReadPoolSymbol(*poolOpt, words[s + rec.name], cp);
            const auto sg = ReadPoolSymbol(*poolOpt, words[s + rec.signature], cp);
            if (!nm.has_value() || !sg.has_value() || !IsFieldTypeDescriptor(*sg)) break;
            fields.emplace(*nm, std::make_pair(static_cast<std::uint32_t>(words[s + rec.offset] >> 2), *sg));
        }
        return fields;
    }

    bool ConfirmFieldCountOffset(
        const std::unordered_set<std::uintptr_t>& klasses,
        std::uint32_t slotCp,
        std::uint32_t slotFieldArr,
        const FieldRecordLayout& rec,
        const CpInfo& cp,
        std::uint32_t classFieldCountVal,
        std::uint32_t& outOff,
        std::string& outError
    ) {
        std::vector<std::uint32_t> votes;
        const auto& classKs = rawKlasses_.at(classKlass_);
        for (std::uint32_t o = 0; o < kKlassScanBytes; o += 2) {
            if (classKs.U16(o) == classFieldCountVal) votes.push_back(o);
        }
        if (votes.empty()) {
            outError = "No u16 field in Class Klass matches field count.";
            return false;
        }

        const std::size_t step = (std::max<std::size_t>)(1, klasses.size() / 60);
        std::size_t checked = 0;
        std::size_t idx = 0;
        for (std::uintptr_t kva : klasses) {
            if (votes.size() == 1 && checked >= 4) break;
            if (checked >= 25) break;
            if ((idx++ % step) != 0) continue;
            const auto& ks = rawKlasses_.at(kva);
            if (ks.I32(8) <= 0) continue;

            // cpHolder offset inside pool: discover once per ProbeCp? Assume same holder offset found on class_klass:
            const auto fieldsOpt = ReadFieldsOf(kva, slotCp, cpHolder_, slotFieldArr, rec, cp);
            if (!fieldsOpt.has_value()) continue;
            ++checked;
            std::vector<std::uint32_t> alive;
            for (std::uint32_t o : votes) {
                if (ks.U16(o) == fieldsOpt->size()) alive.push_back(o);
            }
            votes.swap(alive);
            if (votes.empty()) break;
        }
        if (votes.size() != 1) {
            outError = "Field count offset ambiguous (" + std::to_string(votes.size()) + ").";
            return false;
        }
        outOff = votes.front();
        return true;
    }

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
    ) {
        std::unordered_map<std::uintptr_t, std::size_t> votes;
        const std::size_t step = (std::max<std::size_t>)(1, mirrorOf.size() / 300);
        std::size_t idx = 0;
        for (const auto& [kva, mva] : mirrorOf) {
            if ((idx++ % step) != 0) continue;
            const auto refOpt = proc_.Read<std::uint32_t>(mva + mirrorNameOff, true);
            if (!refOpt.has_value() || *refOpt == 0) continue;
            const std::uintptr_t strObj = static_cast<std::uintptr_t>(*refOpt) << narrowShift_;
            const auto skOpt = proc_.Read<std::uint32_t>(strObj + 8, true);
            if (!skOpt.has_value() || *skOpt == 0) continue;
            votes[static_cast<std::uintptr_t>(*skOpt) << narrowShift_] += 1;
        }
        if (votes.empty()) {
            outError = "No cached mirror name String found.";
            return false;
        }
        const std::uintptr_t strKlass = std::max_element(votes.begin(), votes.end(), [](const auto& a, const auto& b) {
            return a.second < b.second;
        })->first;
        if (klasses.find(strKlass) == klasses.end()) {
            outError = "Cached mirror names are not valid Klass objects.";
            return false;
        }
        const auto sf = ReadFieldsOf(strKlass, slotCp, cpHolder_, slotFieldArr, rec, cp);
        if (!sf.has_value() || sf->find("value") == sf->end() || sf->find("coder") == sf->end()) {
            outError = "java.lang.String value/coder fields not found.";
            return false;
        }
        outValueOff = sf->at("value").first;
        outCoderOff = sf->at("coder").first;
        return true;
    }

    [[nodiscard]] std::optional<std::string> ReadMirrorNameStr(
        std::uintptr_t mirrorVa,
        std::uint32_t mirrorNameOff,
        std::uint32_t strValOff,
        std::uint32_t strCoderOff
    ) const {
        const auto refOpt = proc_.Read<std::uint32_t>(mirrorVa + mirrorNameOff, true);
        if (!refOpt.has_value() || *refOpt == 0) return std::nullopt;
        const std::uintptr_t strVa = static_cast<std::uintptr_t>(*refOpt) << narrowShift_;
        const auto arrRefOpt = proc_.Read<std::uint32_t>(strVa + strValOff, true);
        const auto coderOpt = proc_.Read<std::uint8_t>(strVa + strCoderOff, true);
        if (!arrRefOpt.has_value() || !coderOpt.has_value() || *arrRefOpt == 0 || *coderOpt > 1) return std::nullopt;

        const std::uintptr_t arrVa = static_cast<std::uintptr_t>(*arrRefOpt) << narrowShift_;
        const auto lenOpt = proc_.Read<std::uint32_t>(arrVa + 12, true);
        if (!lenOpt.has_value() || *lenOpt == 0 || *lenOpt > 0x1000) return std::nullopt;
        std::vector<std::uint8_t> raw(*lenOpt);
        if (!proc_.ReadCached(arrVa + 16, raw.data(), *lenOpt)) return std::nullopt;

        if (*coderOpt == 0) {
            return std::string(reinterpret_cast<const char*>(raw.data()), raw.size());
        }
        std::string out;
        out.reserve(raw.size() / 2);
        for (std::size_t i = 0; i + 1 < raw.size(); i += 2) {
            const std::uint16_t ch = static_cast<std::uint16_t>(raw[i]) | (static_cast<std::uint16_t>(raw[i + 1]) << 8);
            out.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
        }
        return out;
    }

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
    ) {
        std::uintptr_t loaderKlass = 0;
        for (std::uintptr_t kva : klasses) {
            if (rawKlasses_.at(kva).I32(8) <= 0) continue;
            const auto name = ReadMirrorNameStr(mirrorOf.at(kva), mirrorNameOff, strValOff, strCoderOff);
            if (name.has_value() && *name == "java.lang.ClassLoader") {
                loaderKlass = kva;
                break;
            }
        }
        if (loaderKlass == 0) {
            outError = "java.lang.ClassLoader mirror name not found.";
            return false;
        }
        const auto fields = ReadFieldsOf(loaderKlass, slotCp, cpHolder_, slotFieldArr, rec, cp);
        if (!fields.has_value() || fields->find("scl") == fields->end()) {
            outError = "java.lang.ClassLoader.scl field not found.";
            return false;
        }
        outSclOff = fields->at("scl").first;

        std::unordered_map<std::uint32_t, std::size_t> votes;
        std::size_t idx = 0;
        for (const auto& [kva, mva] : mirrorOf) {
            if ((idx++ % 50) != 0) continue;
            const auto refOpt = proc_.Read<std::uint32_t>(mva + mirrorLoaderOff, true);
            if (!refOpt.has_value() || *refOpt == 0) continue;
            const std::uintptr_t loaderObj = static_cast<std::uintptr_t>(*refOpt) << narrowShift_;
            const std::uintptr_t cld = static_cast<std::uintptr_t>(rawKlasses_.at(kva).Ptr(kLoaderOff_));
            std::array<std::uint8_t, 0x100> objBytes{};
            if (!proc_.ReadCached(loaderObj, objBytes.data(), objBytes.size())) continue;
            for (std::uint32_t o = 8; o < 0x100; o += 8) {
                std::uint64_t val = 0;
                std::memcpy(&val, objBytes.data() + o, 8);
                if (val == cld) votes[o] += 1;
            }
        }
        if (votes.empty()) {
            outError = "ClassLoader injected ClassLoaderData* offset not found.";
            return false;
        }
        outLoaderDataOff = std::max_element(votes.begin(), votes.end(), [](const auto& a, const auto& b) {
            return a.second < b.second;
        })->first;
        return true;
    }

    [[nodiscard]] bool IsExecutableVa(std::uintptr_t va) const {
        if (va < 0x10000ULL) return false;
        const auto reg = proc_.QueryRegionAt(va);
        if (!reg.has_value() || reg->state != MEM_COMMIT || (reg->protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
            return false;
        }
        const DWORD p = reg->protect & 0xFFU;
        return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
    }

    [[nodiscard]] std::uint32_t FindKlassNameSlot(
        const std::unordered_set<std::uintptr_t>& klasses,
        const std::unordered_map<std::uintptr_t, std::uintptr_t>& mirrorOf,
        std::uint32_t mirrorNameOff,
        std::uint32_t strValOff,
        std::uint32_t strCoderOff,
        const CpInfo& cp
    ) {
        struct Sample { std::uintptr_t kva; std::string slashName; };
        std::vector<Sample> samples;
        for (std::uintptr_t kva : klasses) {
            if (rawKlasses_.at(kva).I32(8) <= 0) continue;
            auto nm = ReadMirrorNameStr(mirrorOf.at(kva), mirrorNameOff, strValOff, strCoderOff);
            if (!nm.has_value() || nm->empty()) continue;
            std::string slash = *nm;
            for (char& c : slash) if (c == '.') c = '/';
            samples.push_back(Sample{ kva, std::move(slash) });
            if (samples.size() >= 3) break;
        }
        if (samples.size() < 2) return 0;

        std::vector<std::uint32_t> order{ 6, 8, 32 };
        for (std::uint32_t s = 0; s < kMaxVtableSlots; ++s) {
            if (s != 6 && s != 8 && s != 32) order.push_back(s);
        }

        const std::uintptr_t vt0 = static_cast<std::uintptr_t>(rawKlasses_.at(samples[0].kva).Ptr(0));
        for (std::uint32_t slot : order) {
            const auto entry0 = proc_.Read<std::uintptr_t>(vt0 + 8ULL * slot, true);
            if (!entry0.has_value() || *entry0 < jvm_.base || *entry0 >= jvm_.base + jvm_.imageSize) continue;

            bool allMatch = true;
            for (const auto& samp : samples) {
                const auto vt = proc_.Read<std::uintptr_t>(samp.kva, true);
                const auto ent = vt.has_value() ? proc_.Read<std::uintptr_t>(*vt + 8ULL * slot, true) : std::nullopt;
                if (!ent.has_value() || *ent == 0) { allMatch = false; break; }

                auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
                    for (std::uint64_t v : regs) {
                        if (v < 0x10000ULL || v >= (1ULL << 47) || (v & 1ULL) != 0) continue;
                        const auto lenOpt = proc_.Read<std::uint16_t>(static_cast<std::uintptr_t>(v), true);
                        if (!lenOpt.has_value() || *lenOpt != samp.slashName.size()) continue;
                        std::string txt(*lenOpt, '\0');
                        if (proc_.ReadCached(static_cast<std::uintptr_t>(v) + cp.symbolHeader, txt.data(), *lenOpt) &&
                            txt == samp.slashName) {
                            return static_cast<std::uintptr_t>(v);
                        }
                    }
                    return std::nullopt;
                };
                if (!emu_.EmulateUntil(*ent, samp.kva, stop, true, 12000).has_value()) {
                    allMatch = false;
                    break;
                }
            }
            if (allMatch) return slot;
        }
        return 0;
    }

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
    ) {
        outCpCacheOff = 0;
        outCpRefMapOff = 0;
        const auto tagsBaseOpt = proc_.Read<std::uintptr_t>(pool + cp.tagsOff, true);
        const std::uint32_t cpLen = tagsBaseOpt.has_value()
            ? proc_.Read<std::uint32_t>(*tagsBaseOpt, true).value_or(0)
            : 0;

        for (std::uint32_t off = 0x10; off <= 0x80; off += 8) {
            if (off == cp.tagsOff || off == cpHolder_ || off == cp.symbolsOff) continue;
            const auto pOpt = proc_.Read<std::uintptr_t>(pool + off, true);
            if (!pOpt.has_value() || *pOpt < (1ULL << 30) || (*pOpt & 7ULL) != 0) continue;
            const std::uintptr_t p = *pOpt;
            if (p == klass || p == pool) continue;
            if (outCpCacheOff == 0) {
                const auto back = proc_.Read<std::uintptr_t>(p + 8, true);
                const auto cnt = proc_.Read<std::uint32_t>(p, true);
                if (back.has_value() && *back == pool && cnt.has_value() && *cnt > 0 && *cnt < 0x10000U) {
                    outCpCacheOff = off;
                    continue;
                }
            }
            if (outCpRefMapOff == 0 && cpLen > 0) {
                const auto cntOpt = proc_.Read<std::uint32_t>(p, true);
                if (cntOpt.has_value() && *cntOpt >= 2 && *cntOpt <= cpLen) {
                    bool ok = true;
                    const std::uint32_t chk = (std::min<std::uint32_t>)(*cntOpt, 6U);
                    for (std::uint32_t k = 0; k < chk; ++k) {
                        const auto idxOpt = proc_.Read<std::uint16_t>(p + 4 + k * 2ULL, true);
                        if (!idxOpt.has_value() || *idxOpt == 0 || *idxOpt >= cpLen) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) outCpRefMapOff = off;
                }
            }
        }
        if (outCpCacheOff == 0) {
            outError = "ConstantPool._cache offset not found.";
            return false;
        }

        const auto vtOpt = proc_.Read<std::uintptr_t>(klass, true);
        if (!vtOpt.has_value() || *vtOpt == 0) {
            outError = "Klass vtable unreadable during method layout discovery.";
            return false;
        }

        std::vector<std::uint32_t> slots{ 21, 22, 23, 24, 25, 26, 19, 18, 27, 28, 29, 30 };
        for (std::uint32_t s = 0; s < kMaxVtableSlots; ++s) {
            if (std::find(slots.begin(), slots.end(), s) == slots.end()) slots.push_back(s);
        }

        std::uintptr_t foundMethodArr = 0;
        for (std::uint32_t slot : slots) {
            if (slot == slotCp || slot == slotFieldArr) continue;
            const auto entryOpt = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * slot, true);
            if (!entryOpt.has_value() || *entryOpt == 0) continue;

            std::uint32_t matchedCmOff = 0;
            std::uint32_t matchedConstOff = 0;

            auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
                for (std::uint64_t val : regs) {
                    if (val < (1ULL << 30) || (val & 7ULL) != 0) continue;
                    if (val == klass || val == pool || val == fieldArr) continue;
                    if (val >= classSpace_ && val < classSpace_ + kClassSpaceSize) continue;

                    const std::uintptr_t arr = static_cast<std::uintptr_t>(val);
                    const auto cntOpt = proc_.Read<std::uint32_t>(arr, true);
                    if (!cntOpt.has_value() || *cntOpt < 10 || *cntOpt > 600) continue;

                    std::uintptr_t m[3]{};
                    bool ptrsOk = true;
                    for (int i = 0; i < 3; ++i) {
                        const auto mo = proc_.Read<std::uintptr_t>(arr + 8 + 8ULL * i, true);
                        if (!mo.has_value() || *mo < (1ULL << 30) || (*mo & 7ULL) != 0) {
                            ptrsOk = false;
                            break;
                        }
                        m[i] = *mo;
                    }
                    if (!ptrsOk || m[0] == m[1]) continue;

                    for (std::uint32_t cmOff = 0x10; cmOff <= 0x60; cmOff += 8) {
                        std::uintptr_t cm[3]{};
                        bool cmOk = true;
                        for (int i = 0; i < 3; ++i) {
                            const auto cmo = proc_.Read<std::uintptr_t>(m[i] + cmOff, true);
                            if (!cmo.has_value() || *cmo < (1ULL << 30) || (*cmo & 7ULL) != 0) {
                                cmOk = false;
                                break;
                            }
                            cm[i] = *cmo;
                        }
                        if (!cmOk) continue;

                        for (std::uint32_t co = 0x10; co <= 0x60; co += 8) {
                            bool allPool = true;
                            for (int i = 0; i < 3; ++i) {
                                const auto p = proc_.Read<std::uintptr_t>(cm[i] + co, true);
                                if (!p.has_value() || *p != pool) {
                                    allPool = false;
                                    break;
                                }
                            }
                            if (allPool) {
                                matchedCmOff = cmOff;
                                matchedConstOff = co;
                                return arr;
                            }
                        }
                    }
                }
                return std::nullopt;
            };

            if (const auto hit = emu_.EmulateUntil(*entryOpt, klass, stop); hit.has_value()) {
                outSlotMethodArr = slot;
                outMethodCmOff = matchedCmOff;
                outCmConstOff = matchedConstOff;
                outCmCodeOff = matchedConstOff + 8;
                foundMethodArr = *hit;
                break;
            }
        }

        if (foundMethodArr == 0) {
            outError = "Klass method array slot / Method->ConstMethod layout not found.";
            return false;
        }

        const auto mCount = proc_.Read<std::uint32_t>(foundMethodArr, true).value_or(0);
        if (mCount == 0 || mCount > 0xFFFFU) {
            outError = "Invalid method count on java.lang.Class.";
            return false;
        }
        std::vector<std::uintptr_t> classMethods(mCount);
        if (!proc_.ReadCached(foundMethodArr + 8, classMethods.data(), classMethods.size() * 8ULL)) {
            outError = "Failed reading java.lang.Class Method* pointers.";
            return false;
        }

        // 1. Discover Method name/signature CP-index decoders dynamically from Method::print_value_on call trace
        outSlotMethodPrint = 0;
        outNameDecRva = 0;
        outSigDecRva = 0;
        std::vector<std::string> classMethodNames;
        std::vector<std::string> classMethodSigs;
        {
            const std::uintptr_t m0 = classMethods.front();
            const std::uintptr_t mvt = proc_.Read<std::uintptr_t>(m0, true).value_or(0);
            if (mvt == 0) {
                outError = "Method vtable unreadable.";
                return false;
            }
            const std::uintptr_t jvmLo = jvm_.base;
            const std::uintptr_t jvmHi = jvm_.base + jvm_.imageSize;
            std::unordered_set<std::uintptr_t> mVirtuals;
            for (std::uint32_t s = 0; s < kMaxVtableSlots; ++s) {
                const auto e = proc_.Read<std::uintptr_t>(mvt + 8ULL * s, true).value_or(0);
                if (e < jvmLo || e >= jvmHi) break;
                mVirtuals.insert(e);
            }

            std::unordered_set<std::uintptr_t> testedTargets;
            for (std::uint32_t s = 0; s < kMaxVtableSlots; ++s) {
                const auto entry = proc_.Read<std::uintptr_t>(mvt + 8ULL * s, true).value_or(0);
                if (entry < jvmLo || entry >= jvmHi) break;
                const auto calls = emu_.TraceCalls(entry, m0, true, 25000);
                std::vector<std::uintptr_t> targets;
                for (const auto& c : calls) {
                    if (c.rcx == m0 && c.target >= jvmLo && c.target < jvmHi &&
                        mVirtuals.find(c.target) == mVirtuals.end() &&
                        std::find(targets.begin(), targets.end(), c.target) == targets.end()) {
                        targets.push_back(c.target);
                    }
                }
                if (targets.size() < 2) continue;

                std::uintptr_t foundNameTarget = 0;
                std::uintptr_t foundSigTarget = 0;
                std::vector<std::string> candNames;
                std::vector<std::string> candSigs;

                for (std::uintptr_t target : targets) {
                    if (!testedTargets.insert(target).second && outNameDecRva != 0 && outSigDecRva != 0) continue;

                    std::vector<std::uint16_t> idxs;
                    std::vector<std::string> texts;
                    idxs.reserve(classMethods.size());
                    texts.reserve(classMethods.size());
                    bool okAll = true;
                    for (std::uintptr_t m : classMethods) {
                        const auto rax = emu_.EmulateCall(target, m, 15000);
                        if (!rax.has_value()) { okAll = false; break; }
                        const std::uint16_t idx = static_cast<std::uint16_t>(*rax & 0xFFFFULL);
                        const auto sym = ReadPoolSymbol(pool, idx, cp);
                        if (!sym.has_value()) { okAll = false; break; }
                        idxs.push_back(idx);
                        texts.push_back(*sym);
                    }
                    if (!okAll || texts.size() != classMethods.size()) continue;

                    const bool allSig = std::all_of(texts.begin(), texts.end(), [](const std::string& t) {
                        return MethodParameterSlots(t).has_value();
                    });
                    bool allNames = std::all_of(texts.begin(), texts.end(), [](const std::string& t) {
                        return IsMethodName(t);
                    });
                    if (allNames) {
                        std::uintptr_t prevAddr = 0;
                        for (std::size_t i = 0; i < idxs.size(); ++i) {
                            const std::uintptr_t sa = proc_.Read<std::uintptr_t>(pool + cp.symbolsOff + 8ULL * idxs[i], true).value_or(0) & ~1ULL;
                            if (i > 0 && sa < prevAddr) { allNames = false; break; }
                            prevAddr = sa;
                        }
                    }

                    if (allSig && foundSigTarget == 0) {
                        foundSigTarget = target;
                        candSigs = std::move(texts);
                    } else if (allNames && !allSig && foundNameTarget == 0) {
                        foundNameTarget = target;
                        candNames = std::move(texts);
                    }
                    if (foundNameTarget != 0 && foundSigTarget != 0) break;
                }

                if (foundNameTarget != 0 && foundSigTarget != 0) {
                    outSlotMethodPrint = s;
                    outNameDecRva = static_cast<std::uint32_t>(foundNameTarget - jvm_.base);
                    outSigDecRva = static_cast<std::uint32_t>(foundSigTarget - jvm_.base);
                    classMethodNames = std::move(candNames);
                    classMethodSigs = std::move(candSigs);
                    break;
                }
            }
        }
        if (outNameDecRva == 0 || outSigDecRva == 0) {
            outError = "No Method virtual method yielded name and signature decoders.";
            return false;
        }

        // 2. Derive Method::_access_flags and ConstMethod::_size_of_parameters
        outMethodFlagsOff = 0;
        outCmParamsOff = 0;
        {
            std::vector<std::uintptr_t> classCms(classMethods.size());
            std::vector<std::uint32_t> sigSlots(classMethods.size());
            for (std::size_t i = 0; i < classMethods.size(); ++i) {
                classCms[i] = proc_.Read<std::uintptr_t>(classMethods[i] + outMethodCmOff, true).value_or(0);
                sigSlots[i] = *MethodParameterSlots(classMethodSigs[i]);
            }

            std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs;
            for (std::uint32_t fo = 8; fo < 0x60; fo += 2) {
                bool flagsOk = true;
                for (std::size_t i = 0; i < classMethods.size(); ++i) {
                    const auto f = proc_.Read<std::uint16_t>(classMethods[i] + fo, true);
                    if (!f.has_value() || (*f & ~0x1DFFU) != 0) { flagsOk = false; break; }
                    if (classMethodNames[i] == "<clinit>" && (*f & 8U) == 0) { flagsOk = false; break; }
                    if (classMethodNames[i] == "<init>" && (*f & 8U) != 0) { flagsOk = false; break; }
                }
                if (!flagsOk) continue;

                for (std::uint32_t po = 0; po < outCmCodeOff; po += 2) {
                    bool ok = true;
                    for (std::size_t i = 0; i < classMethods.size(); ++i) {
                        const auto f = proc_.Read<std::uint16_t>(classMethods[i] + fo, true).value_or(0);
                        const auto p = proc_.Read<std::uint16_t>(classCms[i] + po, true);
                        const std::uint32_t expect = sigSlots[i] + ((f & 8U) ? 0U : 1U);
                        if (!p.has_value() || *p != expect) { ok = false; break; }
                    }
                    if (ok) pairs.emplace_back(fo, po);
                }
            }
            if (pairs.size() != 1) {
                outError = "Method flags / ConstMethod size_of_parameters offsets ambiguous (" + std::to_string(pairs.size()) + ").";
                return false;
            }
            outMethodFlagsOff = pairs[0].first;
            outCmParamsOff = pairs[0].second;
        }

        // 3. ConstMethod size_in_words offset
        std::vector<std::uintptr_t> cms;
        const std::uint32_t sample = (std::min<std::uint32_t>)(mCount, 12U);
        for (std::uint32_t i = 0; i < sample; ++i) {
            const auto cm = proc_.Read<std::uintptr_t>(classMethods[i] + outMethodCmOff, true).value_or(0);
            if (cm != 0) cms.push_back(cm);
        }

        outCmSizeWordsOff = 0;
        for (std::uint32_t off : { 0x0Cu, 0x08u, 0x10u, 0x14u }) {
            bool allValid = !cms.empty();
            bool hasDistinct = false;
            std::uint32_t firstVal = 0;
            for (std::size_t i = 0; i < cms.size(); ++i) {
                const auto w = proc_.Read<std::uint32_t>(cms[i] + off, true);
                if (!w.has_value() || *w * 8 < outCmCodeOff + 4 || *w >= 0x4000U) {
                    allValid = false;
                    break;
                }
                if (i == 0) firstVal = *w;
                else if (*w != firstVal) hasDistinct = true;
            }
            if (allValid && hasDistinct) {
                outCmSizeWordsOff = off;
                break;
            }
        }
        if (outCmSizeWordsOff == 0) {
            outError = "ConstMethod size-in-words offset not found.";
            return false;
        }

        // 4. Sample methods across classes for Klass::method_count, ConstMethod::_flags & Method entry offsets
        std::vector<std::uintptr_t> sampleMethods = classMethods;
        std::vector<std::pair<std::uintptr_t, std::uint32_t>> sampledKlassMethodCounts;
        const auto mSlotEntry = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * outSlotMethodArr, true).value_or(0);
        const std::size_t kStep = (std::max<std::size_t>)(1, klasses.size() / 60);
        std::size_t kIdx = 0;
        for (std::uintptr_t kva : klasses) {
            if ((kIdx++ % kStep) != 0) continue;
            if (kva == klass || rawKlasses_.at(kva).I32(8) <= 0) continue;
            const auto kPool = FindConstantPoolAt(kva, slotCp, cpHolder_);
            if (!kPool.has_value()) continue;
            const auto kVt = proc_.Read<std::uintptr_t>(kva, true).value_or(0);
            const auto kEnt = proc_.Read<std::uintptr_t>(kVt + 8ULL * outSlotMethodArr, true).value_or(0);
            if (kEnt == 0) continue;

            std::uintptr_t mArr = 0;
            auto mStop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
                for (std::uint64_t val : regs) {
                    if (val < (1ULL << 30) || (val & 7ULL) != 0 || val == kva || val == *kPool) continue;
                    const auto cnt = proc_.Read<std::uint32_t>(static_cast<std::uintptr_t>(val), true);
                    if (!cnt.has_value() || *cnt == 0 || *cnt > 0xFFFFU) continue;
                    const auto m0 = proc_.Read<std::uintptr_t>(static_cast<std::uintptr_t>(val) + 8, true);
                    if (!m0.has_value() || *m0 < (1ULL << 30) || (*m0 & 7ULL) != 0) continue;
                    const auto cm0 = proc_.Read<std::uintptr_t>(*m0 + outMethodCmOff, true);
                    const auto cp0 = (cm0.has_value() && *cm0 >= (1ULL << 30))
                        ? proc_.Read<std::uintptr_t>(*cm0 + outCmConstOff, true) : std::nullopt;
                    if (cp0.has_value() && *cp0 == *kPool) {
                        return static_cast<std::uintptr_t>(val);
                    }
                }
                return std::nullopt;
            };
            const auto hitArr = emu_.EmulateUntil(kEnt != 0 ? kEnt : mSlotEntry, kva, mStop, false, 15000);
            if (!hitArr.has_value()) continue;
            mArr = *hitArr;
            const auto cnt = proc_.Read<std::uint32_t>(mArr, true).value_or(0);
            if (cnt == 0 || cnt > 0xFFFFU) continue;
            sampledKlassMethodCounts.emplace_back(kva, cnt);
            std::vector<std::uintptr_t> ms(cnt);
            if (proc_.ReadCached(mArr + 8, ms.data(), ms.size() * 8ULL)) {
                sampleMethods.insert(sampleMethods.end(), ms.begin(), ms.end());
            }
        }

        // Klass::method_count
        outKlassMethodCountOff = 0;
        {
            std::vector<std::uint32_t> alive;
            const auto& classKs = rawKlasses_.at(klass);
            for (std::uint32_t o = 0; o < kKlassScanBytes; o += 2) {
                if (classKs.U16(o) == mCount) alive.push_back(o);
            }
            std::size_t checked = 0;
            for (const auto& [kva, cnt] : sampledKlassMethodCounts) {
                if (alive.size() <= 1 && checked >= 4) break;
                if (checked >= 25) break;
                const auto& ks = rawKlasses_.at(kva);
                std::erase_if(alive, [&](std::uint32_t o) { return ks.U16(o) != cnt; });
                ++checked;
            }
            if (alive.size() != 1) {
                outError = "Klass method count offset is ambiguous (" + std::to_string(alive.size()) + ").";
                return false;
            }
            outKlassMethodCountOff = alive.front();
        }

        // ConstMethod::_flags (optional best-effort with strict tail validation)
        outCmFlagsOff = 0;
        for (std::uint32_t fo = 8; fo < outCmCodeOff; fo += 2) {
            if (fo == outCmParamsOff || fo == outCmSizeWordsOff || fo == outCmSizeWordsOff + 2) continue;
            bool okAll = true;
            std::size_t hasExc = 0;
            std::size_t checked = 0;
            for (std::uintptr_t m : sampleMethods) {
                if (++checked > 250) break;
                const auto cm = proc_.Read<std::uintptr_t>(m + outMethodCmOff, true).value_or(0);
                if (cm == 0) continue;
                const auto mf = proc_.Read<std::uint16_t>(cm + fo, true);
                const auto sw = proc_.Read<std::uint32_t>(cm + outCmSizeWordsOff, true);
                if (!mf.has_value() || !sw.has_value() || (*mf & ~0x0FFFU) != 0) { okAll = false; break; }
                if ((*mf & 8U) != 0) {
                    const std::uint32_t bytes = *sw * 8U;
                    std::uint32_t annCount = 0;
                    for (std::uint32_t b = 0x80; b <= 0x400; b <<= 1) if (*mf & b) ++annCount;
                    std::uintptr_t end = cm + bytes - 8ULL * annCount - 2;
                    if (*mf & 0x10U) end -= 2;
                    if (*mf & 0x20U) {
                        const auto pc = proc_.Read<std::uint16_t>(end, true).value_or(0xFFFFU);
                        if (pc > 255) { okAll = false; break; }
                        end -= 4ULL * pc + 2;
                    }
                    if (*mf & 0x02U) {
                        const auto cc = proc_.Read<std::uint16_t>(end, true).value_or(0xFFFFU);
                        if (cc > 255) { okAll = false; break; }
                        end -= 2ULL * cc + 2;
                    }
                    const auto ec = proc_.Read<std::uint16_t>(end, true).value_or(0);
                    const std::uintptr_t start = end - 8ULL * ec;
                    if (ec == 0 || ec > 256 || start < cm + outCmCodeOff) { okAll = false; break; }
                    const std::uint32_t codeSpan = static_cast<std::uint32_t>(start - (cm + outCmCodeOff));
                    const auto mCp = proc_.Read<std::uintptr_t>(cm + outCmConstOff, true).value_or(0);
                    const auto mTags = (mCp != 0) ? proc_.Read<std::uintptr_t>(mCp + cp.tagsOff, true).value_or(0) : 0;
                    const auto mCpLen = (mTags != 0) ? proc_.Read<std::uint32_t>(mTags, true).value_or(0) : 0;
                    for (std::uint16_t ei = 0; ei < ec; ++ei) {
                        std::uint16_t h[4]{};
                        if (!proc_.ReadCached(start + 8ULL * ei, h, sizeof(h)) ||
                            h[0] >= h[1] || h[1] > codeSpan || h[2] >= codeSpan ||
                            (mCpLen > 0 && h[3] >= mCpLen)) {
                            okAll = false;
                            break;
                        }
                    }
                    if (!okAll) break;
                    ++hasExc;
                }
            }
            if (okAll && hasExc > 0) {
                outCmFlagsOff = fo;
                break;
            }
        }

        // Method entry points & nmethod* (deterministic across both cold and long-running JVMs)
        outMethodI2iOff = 0;
        outMethodInterpOff = 0;
        outMethodCompOff = 0;
        outMethodCodeOff = 0;
        {
            std::vector<std::uintptr_t> uncompiled, compiled;
            for (std::uintptr_t m : sampleMethods) {
                std::size_t codeWords = 0;
                for (std::uint32_t o = 8; o < 0x60; o += 8) {
                    if (o == outMethodCmOff || o == (outMethodFlagsOff & ~7U)) continue;
                    const auto v = proc_.Read<std::uintptr_t>(m + o, true).value_or(0);
                    if (IsExecutableVa(v)) ++codeWords;
                }
                if (codeWords == 3 && uncompiled.size() < 120) uncompiled.push_back(m);
                else if (codeWords >= 4 && compiled.size() < 120) compiled.push_back(m);
                if (uncompiled.size() >= 120 && compiled.size() >= 120) break;
            }
            std::vector<std::uintptr_t> linked = uncompiled;
            linked.insert(linked.end(), compiled.begin(), compiled.end());
            if (linked.size() >= 20) {
                std::vector<std::uint32_t> codeOffs;
                std::unordered_map<std::uint32_t, std::size_t> distinctVals;
                for (std::uint32_t o = 8; o < 0x60; o += 8) {
                    if (o == outMethodCmOff || o == (outMethodFlagsOff & ~7U)) continue;
                    std::unordered_set<std::uintptr_t> vals;
                    bool allExec = true;
                    for (std::uintptr_t m : linked) {
                        const auto v = proc_.Read<std::uintptr_t>(m + o, true).value_or(0);
                        if (!IsExecutableVa(v)) { allExec = false; break; }
                        vals.insert(v);
                    }
                    if (allExec) {
                        codeOffs.push_back(o);
                        distinctVals[o] = vals.size();
                    }
                }
                if (codeOffs.size() >= 3) {
                    // Identify _i2i_entry (fewest distinct addresses across compiled+uncompiled), then _from_interpreted_entry
                    auto minIt = std::min_element(codeOffs.begin(), codeOffs.end(), [&](std::uint32_t a, std::uint32_t b) {
                        return distinctVals[a] < distinctVals[b];
                    });
                    if (distinctVals[*minIt] <= 64) {
                        outMethodI2iOff = *minIt;
                        const auto& interpProbe = !uncompiled.empty() ? uncompiled : linked;
                        std::size_t bestSame = 0;
                        for (std::uint32_t o : codeOffs) {
                            if (o == outMethodI2iOff) continue;
                            std::size_t same = 0;
                            for (std::uintptr_t m : interpProbe) {
                                if (proc_.Read<std::uintptr_t>(m + o, true).value_or(0) ==
                                    proc_.Read<std::uintptr_t>(m + outMethodI2iOff, true).value_or(1)) {
                                    ++same;
                                }
                            }
                            if (same > bestSame) {
                                bestSame = same;
                                outMethodInterpOff = o;
                            }
                        }
                        // Fallback if every sampled method was compiled (zero uncompiled methods in entire JVM):
                        // _from_compiled_entry is the slot inside (nmethod, nmethod + 0x10000); the remaining allExec slot is _from_interpreted_entry.
                        for (std::uint32_t oComp : codeOffs) {
                            if (oComp == outMethodI2iOff || oComp == outMethodInterpOff) continue;
                            for (std::uint32_t oCode = 8; oCode < 0x60; oCode += 8) {
                                if (oCode == outMethodCmOff || oCode == (outMethodFlagsOff & ~7U) ||
                                    std::find(codeOffs.begin(), codeOffs.end(), oCode) != codeOffs.end()) {
                                    continue;
                                }
                                std::size_t nonZero = 0;
                                bool ok = true;
                                for (std::uintptr_t m : linked) {
                                    const auto codePtr = proc_.Read<std::uintptr_t>(m + oCode, true).value_or(0);
                                    if (codePtr == 0) continue;
                                    const auto comp = proc_.Read<std::uintptr_t>(m + oComp, true).value_or(0);
                                    if (!(codePtr < comp && comp - codePtr < 0x10000ULL)) {
                                        ok = false;
                                        break;
                                    }
                                    ++nonZero;
                                }
                                if (ok && nonZero > 0) {
                                    outMethodCompOff = oComp;
                                    outMethodCodeOff = oCode;
                                    break;
                                }
                            }
                            if (outMethodCodeOff != 0) break;
                        }
                        if (outMethodInterpOff == 0 && outMethodCompOff != 0) {
                            for (std::uint32_t o : codeOffs) {
                                if (o != outMethodI2iOff && o != outMethodCompOff) {
                                    outMethodInterpOff = o;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        return true;
    }

    const ProcessReader& proc_;
    RemoteEmulator& emu_;
    RemoteModuleInfo jvm_;
    bool verbose_ = true;

    std::uintptr_t classSpace_ = 0;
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

// Simple JSON serializer/deserializer for JvmLayout cache
void SaveLayoutCache(const std::string& path, const JvmLayout& L) {
    if (path.empty() || (L.jvmSha256.empty() && L.jvmPeId.empty())) return;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return;
    out << "{\n"
        << "  \"jvm_sha256\": \"" << L.jvmSha256 << "\",\n"
        << "  \"jvm_pe_id\": \"" << L.jvmPeId << "\",\n"
        << "  \"version\": " << L.version << ",\n"
        << "  \"narrow_shift\": " << L.narrowShift << ",\n"
        << "  \"klass_next\": " << L.klassNext << ",\n"
        << "  \"klass_loader_data\": " << L.klassLoaderData << ",\n"
        << "  \"klass_mirror\": " << L.klassMirror << ",\n"
        << "  \"klass_super\": " << L.klassSuper << ",\n"
        << "  \"klass_array_element\": " << L.klassArrayElement << ",\n"
        << "  \"klass_field_count\": " << L.klassFieldCount << ",\n"
        << "  \"klass_method_count\": " << L.klassMethodCount << ",\n"
        << "  \"mirror_klass\": " << L.mirrorKlass << ",\n"
        << "  \"mirror_name\": " << L.mirrorName << ",\n"
        << "  \"mirror_class_loader\": " << L.mirrorClassLoader << ",\n"
        << "  \"string_value\": " << L.stringValue << ",\n"
        << "  \"string_coder\": " << L.stringCoder << ",\n"
        << "  \"loader_data_classes\": " << L.loaderDataClasses << ",\n"
        << "  \"class_loader_data\": " << L.classLoaderData << ",\n"
        << "  \"class_loader_scl\": " << L.classLoaderScl << ",\n"
        << "  \"cp_tags\": " << L.cpTags << ",\n"
        << "  \"cp_holder\": " << L.cpHolder << ",\n"
        << "  \"cp_symbols\": " << L.cpSymbols << ",\n"
        << "  \"cp_cache\": " << L.cpCache << ",\n"
        << "  \"cp_ref_map\": " << L.cpRefMap << ",\n"
        << "  \"cp_utf8_tag\": " << L.cpUtf8Tag << ",\n"
        << "  \"symbol_header\": " << L.symbolHeader << ",\n"
        << "  \"slot_klass_name\": " << L.slotKlassName << ",\n"
        << "  \"slot_constant_pool\": " << L.slotConstantPool << ",\n"
        << "  \"slot_field_array\": " << L.slotFieldArray << ",\n"
        << "  \"slot_method_array\": " << L.slotMethodArray << ",\n"
        << "  \"slot_method_print\": " << L.slotMethodPrint << ",\n"
        << "  \"method_name_decoder_rva\": " << L.methodNameDecoderRva << ",\n"
        << "  \"method_sig_decoder_rva\": " << L.methodSigDecoderRva << ",\n"
        << "  \"method_const_method\": " << L.methodConstMethod << ",\n"
        << "  \"method_flags\": " << L.methodFlags << ",\n"
        << "  \"method_i2i_entry\": " << L.methodI2iEntry << ",\n"
        << "  \"method_interpreted_entry\": " << L.methodInterpretedEntry << ",\n"
        << "  \"method_compiled_entry\": " << L.methodCompiledEntry << ",\n"
        << "  \"method_code\": " << L.methodCode << ",\n"
        << "  \"cm_constants\": " << L.cmConstants << ",\n"
        << "  \"cm_size_words\": " << L.cmSizeWords << ",\n"
        << "  \"cm_size_of_parameters\": " << L.cmSizeOfParameters << ",\n"
        << "  \"cm_flags\": " << L.cmFlags << ",\n"
        << "  \"cm_code_offset\": " << L.cmCodeOffset << ",\n"
        << "  \"field_stride\": " << L.fieldStride << ",\n"
        << "  \"field_flags\": " << L.fieldFlags << ",\n"
        << "  \"field_name\": " << L.fieldName << ",\n"
        << "  \"field_signature\": " << L.fieldSignature << ",\n"
        << "  \"field_offset\": " << L.fieldOffset << ",\n"
        << "  \"field_initval\": " << L.fieldInitval << ",\n"
        << "  \"class_space_start\": " << L.classSpaceStart << "\n"
        << "}\n";
}

bool TryLoadLayoutCache(
    const std::string& path,
    const std::string& expectedSha,
    const std::string& expectedPeId,
    JvmLayout& out
) {
    if (path.empty() || (expectedSha.empty() && expectedPeId.empty())) return false;
    std::ifstream in(path);
    if (!in) return false;
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    auto getStr = [&](const char* key) -> std::string {
        const std::string pat = std::string("\"") + key + "\": \"";
        const auto pos = content.find(pat);
        if (pos == std::string::npos) return {};
        const auto end = content.find('"', pos + pat.size());
        return end != std::string::npos ? content.substr(pos + pat.size(), end - (pos + pat.size())) : std::string{};
    };
    auto getU32 = [&](const char* key, std::uint32_t& dst) -> bool {
        const std::string pat = std::string("\"") + key + "\": ";
        const auto pos = content.find(pat);
        if (pos == std::string::npos) return false;
        char* endPtr = nullptr;
        const unsigned long val = std::strtoul(content.c_str() + pos + pat.size(), &endPtr, 10);
        if (endPtr == content.c_str() + pos + pat.size()) return false;
        dst = static_cast<std::uint32_t>(val);
        return true;
    };
    auto getU64 = [&](const char* key, std::uint64_t& dst) -> bool {
        const std::string pat = std::string("\"") + key + "\": ";
        const auto pos = content.find(pat);
        if (pos == std::string::npos) return false;
        char* endPtr = nullptr;
        const unsigned long long val = std::strtoull(content.c_str() + pos + pat.size(), &endPtr, 10);
        if (endPtr == content.c_str() + pos + pat.size()) return false;
        dst = static_cast<std::uint64_t>(val);
        return true;
    };
    const std::string cachedSha = getStr("jvm_sha256");
    const std::string cachedPeId = getStr("jvm_pe_id");
    const bool peMatch = !expectedPeId.empty() && !cachedPeId.empty() && (cachedPeId == expectedPeId);
    const bool shaMatch = !expectedSha.empty() && !cachedSha.empty() && (cachedSha == expectedSha);
    const bool crossMatch = !expectedPeId.empty() && !cachedSha.empty() && (cachedSha == expectedPeId);
    if (!peMatch && !shaMatch && !crossMatch) return false;
    out = JvmLayout{};
    out.jvmSha256 = !expectedSha.empty() ? expectedSha : cachedSha;
    out.jvmPeId = !expectedPeId.empty() ? expectedPeId : cachedPeId;
    std::uint64_t csStart = 0;
    bool ok = getU32("version", out.version) && out.version == 4 &&
        getU32("narrow_shift", out.narrowShift) &&
        getU32("klass_next", out.klassNext) &&
        getU32("klass_loader_data", out.klassLoaderData) &&
        getU32("klass_mirror", out.klassMirror) &&
        getU32("klass_super", out.klassSuper) &&
        getU32("klass_array_element", out.klassArrayElement) &&
        getU32("klass_field_count", out.klassFieldCount) &&
        getU32("klass_method_count", out.klassMethodCount) &&
        getU32("mirror_klass", out.mirrorKlass) &&
        getU32("mirror_name", out.mirrorName) &&
        getU32("mirror_class_loader", out.mirrorClassLoader) &&
        getU32("string_value", out.stringValue) &&
        getU32("string_coder", out.stringCoder) &&
        getU32("loader_data_classes", out.loaderDataClasses) &&
        getU32("class_loader_data", out.classLoaderData) &&
        getU32("class_loader_scl", out.classLoaderScl) &&
        getU32("cp_tags", out.cpTags) &&
        getU32("cp_holder", out.cpHolder) &&
        getU32("cp_symbols", out.cpSymbols) &&
        getU32("cp_cache", out.cpCache) &&
        getU32("cp_utf8_tag", out.cpUtf8Tag) &&
        getU32("symbol_header", out.symbolHeader) &&
        getU32("slot_constant_pool", out.slotConstantPool) &&
        getU32("slot_field_array", out.slotFieldArray) &&
        getU32("slot_method_array", out.slotMethodArray) &&
        getU32("method_name_decoder_rva", out.methodNameDecoderRva) &&
        getU32("method_sig_decoder_rva", out.methodSigDecoderRva) &&
        getU32("method_const_method", out.methodConstMethod) &&
        getU32("method_flags", out.methodFlags) &&
        getU32("cm_constants", out.cmConstants) &&
        getU32("cm_size_words", out.cmSizeWords) &&
        getU32("cm_size_of_parameters", out.cmSizeOfParameters) &&
        getU32("cm_code_offset", out.cmCodeOffset) &&
        getU32("field_stride", out.fieldStride) &&
        getU32("field_flags", out.fieldFlags) &&
        getU32("field_name", out.fieldName) &&
        getU32("field_signature", out.fieldSignature) &&
        getU32("field_offset", out.fieldOffset) &&
        getU32("field_initval", out.fieldInitval);
    (void)getU32("cp_ref_map", out.cpRefMap);
    (void)getU32("slot_klass_name", out.slotKlassName);
    (void)getU32("slot_method_print", out.slotMethodPrint);
    (void)getU32("method_i2i_entry", out.methodI2iEntry);
    (void)getU32("method_interpreted_entry", out.methodInterpretedEntry);
    (void)getU32("method_compiled_entry", out.methodCompiledEntry);
    (void)getU32("method_code", out.methodCode);
    (void)getU32("cm_flags", out.cmFlags);
    if (getU64("class_space_start", csStart)) {
        out.classSpaceStart = static_cast<std::uintptr_t>(csStart);
    }
    return ok && out.IsComplete();
}

} // namespace

bool DiscoverJvmLayout(
    const ProcessReader& proc,
    RemoteEmulator& emu,
    JvmLayout& outLayout,
    std::string& outError,
    const std::string& cachePath,
    bool allowCache,
    bool verbose
) {
    const auto jvmOpt = proc.FindModule("jvm.dll");
    if (!jvmOpt.has_value()) {
        outError = "jvm.dll not found in target process.";
        return false;
    }

    const std::string sha = proc.ComputeModuleFileSha256(*jvmOpt);
    const std::string peId = proc.ComputeModulePeFingerprint(*jvmOpt);
    if (allowCache && (!sha.empty() || !peId.empty())) {
        JvmLayout cached{};
        if (TryLoadLayoutCache(cachePath, sha, peId, cached)) {
            if (verbose) {
                std::printf("[LAYOUT] Loaded cached HotSpot layout for jvm.dll SHA-256=%s\n",
                            (!sha.empty() ? sha : peId).c_str());
            }
            if (cached.jvmPeId.empty() && !peId.empty()) {
                cached.jvmPeId = peId;
                SaveLayoutCache(cachePath, cached);
            }
            outLayout = std::move(cached);
            return true;
        }
    }

    if (verbose) {
        std::printf("[LAYOUT] Measuring live HotSpot invariants for jvm.dll (Base=0x%llX Size=0x%zX SHA=%s)...\n",
            static_cast<unsigned long long>(jvmOpt->base),
            jvmOpt->imageSize,
            sha.empty() ? "unknown" : sha.substr(0, 16).c_str());
    }

    LayoutDiscovery disc(proc, emu, *jvmOpt, verbose);
    if (!disc.Run(outLayout, outError)) {
        return false;
    }
    if (allowCache && !outLayout.jvmSha256.empty()) {
        SaveLayoutCache(cachePath, outLayout);
    }
    return true;
}

void PrintJvmLayout(const JvmLayout& L) {
    std::printf(
        "  narrow_shift        = %u\n"
        "  klass_next          = 0x%X\n"
        "  klass_loader_data   = 0x%X\n"
        "  klass_mirror        = 0x%X\n"
        "  klass_super         = 0x%X\n"
        "  klass_array_element = 0x%X\n"
        "  klass_field_count   = 0x%X  klass_method_count=0x%X\n"
        "  mirror_klass        = 0x%X  mirror_name=0x%X  mirror_loader=0x%X\n"
        "  string_value        = 0x%X  string_coder=0x%X\n"
        "  loader_data_classes = 0x%X  class_loader_data=0x%X  class_loader_scl=0x%X\n"
        "  cp_tags             = 0x%X  cp_holder=0x%X  cp_symbols=0x%X  cp_cache=0x%X  cp_ref_map=0x%X  utf8_tag=%u  sym_hdr=%u\n"
        "  slots               = cp:%u  fields:%u  methods:%u  kname:%u  mprint:%u\n"
        "  method_decoders     = name_rva:0x%X  sig_rva:0x%X\n"
        "  method_offsets      = cm:0x%X  flags:0x%X  i2i:0x%X  interp:0x%X  comp:0x%X  code:0x%X\n"
        "  const_method        = const:0x%X  words:0x%X  params:0x%X  flags:0x%X  code:0x%X\n"
        "  field_info          = stride:%u flags:%u name:%u sig:%u offset:%u initval:%u\n",
        L.narrowShift, L.klassNext, L.klassLoaderData, L.klassMirror, L.klassSuper, L.klassArrayElement,
        L.klassFieldCount, L.klassMethodCount,
        L.mirrorKlass, L.mirrorName, L.mirrorClassLoader, L.stringValue, L.stringCoder,
        L.loaderDataClasses, L.classLoaderData, L.classLoaderScl,
        L.cpTags, L.cpHolder, L.cpSymbols, L.cpCache, L.cpRefMap, L.cpUtf8Tag, L.symbolHeader,
        L.slotConstantPool, L.slotFieldArray, L.slotMethodArray, L.slotKlassName, L.slotMethodPrint,
        L.methodNameDecoderRva, L.methodSigDecoderRva,
        L.methodConstMethod, L.methodFlags, L.methodI2iEntry, L.methodInterpretedEntry, L.methodCompiledEntry, L.methodCode,
        L.cmConstants, L.cmSizeWords, L.cmSizeOfParameters, L.cmFlags, L.cmCodeOffset,
        L.fieldStride, L.fieldFlags, L.fieldName, L.fieldSignature, L.fieldOffset, L.fieldInitval
    );
}

} // namespace szd
