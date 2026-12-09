#include "jvm/JvmLayoutInternal.hpp"

#include <algorithm>
#include <cstdio>
#include <set>

namespace szd::jvm_detail {

bool LayoutDiscovery::Run(JvmLayout& out, std::string& outError) {
    if (!CollectKlassCandidates(outError)) {
        return false;
    }
    if (verbose_) {
        std::printf("[LAYOUT] ClassSpace=0x%llX..0x%llX | Klass candidates=%zu\n",
            static_cast<unsigned long long>(classSpace_),
            static_cast<unsigned long long>(classSpaceEnd_),
            rawKlasses_.size());
    }
    if (!DeriveMirrorOffsets(outError)) return false;

    std::unordered_map<std::uintptr_t, std::uintptr_t> mirrorOf;
    for (const auto& [kva, ks] : rawKlasses_) {
        const std::uintptr_t m = static_cast<std::uintptr_t>(ks.Ptr(kMirrorOff_));
        if (m == 0) continue;
        const auto back = proc_.Read<std::uint64_t>(m + mKlassOff_, true);
        if (back.has_value() && *back == kva) {
            mirrorOf.emplace(kva, m);
        }
    }
    if (mirrorOf.size() < 300) {
        outError = "Too few reciprocal Klass<->Mirror pairs: " + std::to_string(mirrorOf.size());
        return false;
    }

    std::unordered_set<std::uintptr_t> klasses;
    klasses.reserve(mirrorOf.size());
    for (const auto& [kva, m] : mirrorOf) klasses.insert(kva);

    if (!DeriveNarrowShift(klasses, mirrorOf, outError)) return false;
    if (!DeriveSuperOffset(klasses, outError)) return false;
    if (!DeriveLoaderLists(klasses, outError)) return false;
    if (!DeriveArrayElementOffset(klasses, outError)) return false;

    if (verbose_) {
        std::printf("[LAYOUT] shift=%u base=0x%llX kMirror=0x%X mKlass=0x%X kSuper=0x%X kLoader=0x%X kNext=0x%X cldList=0x%X kElem=0x%X\n",
            narrowShift_, static_cast<unsigned long long>(narrowKlassBase_),
            kMirrorOff_, mKlassOff_, kSuperOff_, kLoaderOff_, kNextOff_, cldClassesOff_, kElemOff_);
    }

    std::uint32_t slotCp = 0;
    std::uintptr_t pool = 0;
    std::uint32_t cpHolderOff = 0;
    CpInfo cp{};
    if (!FindConstantPool(classKlass_, slotCp, pool, cpHolderOff, cp, outError)) {
        return false;
    }
    if (verbose_) {
        std::printf("[LAYOUT] ConstantPool slot=%u pool=0x%llX tags=0x%X holder=0x%X syms=0x%X utf8_tag=%u sym_hdr=%u\n",
            slotCp, static_cast<unsigned long long>(pool),
            cp.tagsOff, cpHolderOff, cp.symbolsOff, cp.utf8Tag, cp.symbolHeader);
    }

    std::vector<std::uint32_t> fieldSlots{ 20, 19, 21, 22, 18, 23 };
    for (std::uint32_t s = 0; s < kMaxVtableSlots; ++s) {
        if (s != slotCp && std::find(fieldSlots.begin(), fieldSlots.end(), s) == fieldSlots.end()) {
            fieldSlots.push_back(s);
        }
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
    if (!rec.knownOffsets.count("name") || !rec.knownOffsets.count("classLoader")) {
        outError = "Missing java.lang.Class mirror name/classLoader field offsets.";
        return false;
    }
    const std::uint32_t mirrorNameOff = rec.knownOffsets.at("name");
    const std::uint32_t mirrorLoaderOff = rec.knownOffsets.at("classLoader");

    if (verbose_) {
        std::printf("[LAYOUT] FieldArray slot=%u stride=%u fcount=0x%X mirror(name=0x%X, loader=0x%X)\n",
            slotFieldArr, rec.stride, fieldCountOff, mirrorNameOff, mirrorLoaderOff);
    }

    std::uint32_t strValOff = 0;
    std::uint32_t strCoderOff = 0;
    if (!DeriveStringFields(klasses, mirrorOf, mirrorNameOff, slotCp, slotFieldArr, rec, cp, strValOff, strCoderOff, outError)) {
        return false;
    }

    std::uint32_t sclOff = 0;
    std::uint32_t loaderDataOff = 0;
    if (!DeriveClassLoaderFields(klasses, mirrorOf, mirrorNameOff, mirrorLoaderOff, slotCp, slotFieldArr, rec, cp,
                                 strValOff, strCoderOff, sclOff, loaderDataOff, outError)) {
        return false;
    }

    std::uint32_t cpCacheOff = 0, cpRefMapOff = 0, slotMethodArr = 0, slotMethodPrint = 0;
    std::uint32_t methodNameDecRva = 0, methodSigDecRva = 0;
    std::uint32_t methodCmOff = 0, methodFlagsOff = 0;
    std::uint32_t methodI2iOff = 0, methodInterpOff = 0, methodCompOff = 0, methodCodeOff = 0;
    std::uint32_t klassMethodCountOff = 0;
    std::uint32_t cmConstOff = 0, cmSizeWordsOff = 0, cmParamsOff = 0, cmFlagsOff = 0, cmCodeOff = 0;
    if (!DeriveMethodAndPoolCacheOffsets(
            klasses, classKlass_, pool, cp, slotCp, slotFieldArr, fieldArr,
            cpCacheOff, cpRefMapOff, slotMethodArr, slotMethodPrint,
            methodNameDecRva, methodSigDecRva,
            methodCmOff, methodFlagsOff, methodI2iOff, methodInterpOff, methodCompOff, methodCodeOff,
            klassMethodCountOff, cmConstOff, cmSizeWordsOff, cmParamsOff, cmFlagsOff, cmCodeOff, outError)) {
        return false;
    }

    const std::uint32_t slotKlassName = FindKlassNameSlot(
        klasses, mirrorOf, mirrorNameOff, strValOff, strCoderOff, cp);

    out = JvmLayout{};
    out.jvmSha256 = proc_.ComputeModuleFileSha256(jvm_);
    out.jvmPeId = proc_.ComputeModulePeFingerprint(jvm_);
    out.version = 4;
    out.narrowShift = narrowShift_;
    out.narrowKlassBase = narrowKlassBase_;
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
    out.classSpaceEnd = classSpaceEnd_;
    out.classKlassVa = classKlass_;
    return true;
}

bool LayoutDiscovery::CollectKlassCandidates(std::string& outError) {
    const auto allRegions = proc_.QueryRegions(0, kMaxUserPtr);
    struct SpaceHit {
        std::uintptr_t start = 0;
        std::uintptr_t end = 0;
        std::unordered_map<std::uintptr_t, KlassSnapshot> klasses;
    };
    std::vector<SpaceHit> candidates;

    for (std::size_t i = 0; i < allRegions.size(); ++i) {
        const auto& r = allRegions[i];
        if (r.type != MEM_PRIVATE || r.allocBase != r.base) continue;

        std::uintptr_t reserveEnd = r.End();
        std::size_t j = i + 1;
        while (j < allRegions.size() && allRegions[j].allocBase == r.allocBase) {
            reserveEnd = allRegions[j].End();
            ++j;
        }
        const std::uintptr_t span = reserveEnd - r.allocBase;
        if (span < kMinClassSpaceSize || span > kMaxClassSpaceSize) {
            i = j - 1;
            continue;
        }

        SpaceHit hit{};
        hit.start = r.allocBase;
        hit.end = reserveEnd;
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
                        hit.klasses.emplace(ks.va, std::move(ks));
                    }
                }
            }
        }
        if (hit.klasses.size() >= 100) {
            candidates.push_back(std::move(hit));
        }
        i = j - 1;
    }

    if (candidates.empty()) {
        outError = "No Klass objects found in compressed class space (64MB..4GB MEM_PRIVATE).";
        return false;
    }

    auto best = std::max_element(candidates.begin(), candidates.end(), [](const SpaceHit& a, const SpaceHit& b) {
        return a.klasses.size() < b.klasses.size();
    });
    classSpace_ = best->start;
    classSpaceEnd_ = best->end;
    rawKlasses_ = std::move(best->klasses);
    return true;
}

bool LayoutDiscovery::DeriveMirrorOffsets(std::string& outError) {
    std::map<std::pair<std::uint32_t, std::uint32_t>, std::size_t> votes;
    const std::size_t step = (std::max<std::size_t>)(1, rawKlasses_.size() / 400);
    std::size_t sampled = 0;
    std::size_t idx = 0;
    for (const auto& [kva, ks] : rawKlasses_) {
        if ((idx++ % step) != 0) continue;
        ++sampled;
        for (std::uint32_t ko = 0x10; ko < kKlassScanBytes; ko += 8) {
            const std::uintptr_t m = static_cast<std::uintptr_t>(ks.Ptr(ko));
            if (m == 0 || (m & 7ULL) != 0 || m >= kMaxUserPtr || InClassSpace(m)) {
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

bool LayoutDiscovery::DeriveNarrowShift(
    const std::unordered_set<std::uintptr_t>& klasses,
    const std::unordered_map<std::uintptr_t, std::uintptr_t>& mirrorOf,
    std::string& outError
) {
    std::vector<std::uintptr_t> baseCandidates{ 0ULL };
    if (classSpace_ >= (1ULL << 35)) {
        baseCandidates.push_back(classSpace_);
        const std::uintptr_t alignedBase = classSpace_ & ~0xFFFFFFFFULL;
        if (alignedBase != classSpace_) baseCandidates.push_back(alignedBase);
    }

    for (std::uintptr_t baseCand : baseCandidates) {
        for (std::uint32_t shift : { 3U, 0U, 4U }) {
            std::map<std::uintptr_t, std::size_t> counts;
            bool allInKlasses = true;
            std::size_t checked = 0;
            for (std::uintptr_t kva : klasses) {
                if (checked >= 200) break;
                const auto u32 = proc_.Read<std::uint32_t>(mirrorOf.at(kva) + 8, true);
                if (!u32.has_value()) { allInKlasses = false; break; }
                const std::uintptr_t decoded = baseCand + (static_cast<std::uintptr_t>(*u32) << shift);
                if (klasses.find(decoded) == klasses.end()) {
                    allInKlasses = false;
                    break;
                }
                counts[decoded] += 1;
                ++checked;
            }
            if (allInKlasses && !counts.empty() && counts.size() <= 4) {
                narrowShift_ = shift;
                narrowKlassBase_ = baseCand;
                classKlass_ = std::max_element(counts.begin(), counts.end(), [](const auto& a, const auto& b) {
                    return a.second < b.second;
                })->first;
                return true;
            }
        }
    }
    outError = "Failed to derive narrow compressed class shift.";
    return false;
}

bool LayoutDiscovery::DeriveSuperOffset(const std::unordered_set<std::uintptr_t>& klasses, std::string& outError) {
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

bool LayoutDiscovery::DeriveLoaderLists(const std::unordered_set<std::uintptr_t>& klasses, std::string& outError) {
    std::vector<std::uint32_t> loaderOffsets;
    for (std::uint32_t o = 0x10; o < kKlassScanBytes; o += 8) {
        std::unordered_set<std::uintptr_t> uniqueLoaders;
        bool ok = true;
        for (std::uintptr_t kva : klasses) {
            const std::uintptr_t v = static_cast<std::uintptr_t>(rawKlasses_.at(kva).Ptr(o));
            if (v == 0 || (v & 7ULL) != 0 || InClassSpace(v) || klasses.find(v) != klasses.end()) {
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

bool LayoutDiscovery::DeriveArrayElementOffset(const std::unordered_set<std::uintptr_t>& klasses, std::string& outError) {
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

std::optional<std::string> LayoutDiscovery::ReadPoolSymbol(std::uintptr_t pool, std::uint16_t index, const CpInfo& cp) const {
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

bool LayoutDiscovery::CheckCpSymbols(
    std::uintptr_t pool, std::uint32_t symOff, std::uint32_t symHdr, const std::vector<std::uint16_t>& indices
) const {
    for (std::uint16_t idx : indices) {
        const auto symRawOpt = proc_.Read<std::uintptr_t>(pool + symOff + 8ULL * idx, true);
        if (!symRawOpt.has_value()) return false;
        const std::uintptr_t symVa = static_cast<std::uintptr_t>(*symRawOpt & ~1ULL);
        const auto lenOpt = proc_.Read<std::uint16_t>(symVa, true);
        if (!lenOpt.has_value() || *lenOpt > 0x2000) return false;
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

std::optional<CpInfo> LayoutDiscovery::ProbeCpLayout(std::uintptr_t pool) const {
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

bool LayoutDiscovery::FindConstantPool(
    std::uintptr_t klass,
    std::uint32_t& outSlot,
    std::uintptr_t& outPool,
    std::uint32_t& outHolderOff,
    CpInfo& outCp,
    std::string& outError
) {
    const auto vtableOpt = proc_.Read<std::uintptr_t>(klass, true);
    if (!vtableOpt.has_value()) { outError = "Failed reading Class vtable."; return false; }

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
                if (val == 0 || val == klass || (val & 7ULL) != 0 || val < 0x10000ULL || InClassSpace(val)) {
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

std::optional<std::uintptr_t> LayoutDiscovery::FindConstantPoolAt(
    std::uintptr_t klass, std::uint32_t slot, std::uint32_t holderOff
) {
    const auto vtOpt = proc_.Read<std::uintptr_t>(klass, true);
    if (!vtOpt.has_value()) return std::nullopt;
    const auto entryOpt = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * slot, true);
    if (!entryOpt.has_value() || *entryOpt == 0) return std::nullopt;

    auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
        for (std::uint64_t val : regs) {
            if (val >= 0x10000ULL && (val & 7ULL) == 0 && val != klass && !InClassSpace(val)) {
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

bool LayoutDiscovery::FindFieldArray(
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

    for (std::uint32_t slot : slots) {
        const auto entryOpt = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * slot, true);
        if (!entryOpt.has_value() || *entryOpt < jvm_.base || *entryOpt >= jvm_.base + jvm_.imageSize) continue;

        auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
            for (std::uint64_t val : regs) {
                if (val == 0 || (val & 1ULL) != 0 || val < 0x10000ULL || InClassSpace(val)) {
                    continue;
                }
                std::array<std::uint8_t, 36> head{};
                if (!proc_.ReadCached(static_cast<std::uintptr_t>(val), head.data(), head.size())) continue;
                std::uint32_t length = 0;
                std::memcpy(&length, head.data(), 4);
                if (length < 6 || length > 0x40000) continue;
                std::uint16_t words[16]{};
                std::memcpy(words, head.data() + 4, 32);
                const std::size_t win = (std::min<std::size_t>)(16, length);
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
    outError = "No Klass virtual method yielded u2 FieldInfo array (if HotSpot uses JDK 21+ FieldInfoStream u1 encoding, an updated field parser is required).";
    return false;
}

bool LayoutDiscovery::DeriveFieldRecord(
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

    for (std::uint32_t stride = 6; stride <= 16; ++stride) {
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
    outError = "FieldInfo record layout on java.lang.Class not recognised (stride 6..16).";
    return false;
}

std::optional<std::map<std::string, std::pair<std::uint32_t, std::string>>> LayoutDiscovery::ReadFieldsOf(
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

bool LayoutDiscovery::ConfirmFieldCountOffset(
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

bool LayoutDiscovery::DeriveStringFields(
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
        votes[DecodeKlassPtr(*skOpt)] += 1;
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

std::optional<std::string> LayoutDiscovery::ReadMirrorNameStr(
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

bool LayoutDiscovery::DeriveClassLoaderFields(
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

bool LayoutDiscovery::IsExecutableVa(std::uintptr_t va) const {
    if (va < 0x10000ULL) return false;
    const auto reg = proc_.QueryRegionAt(va);
    if (!reg.has_value() || reg->state != MEM_COMMIT || (reg->protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0) {
        return false;
    }
    const DWORD p = reg->protect & 0xFFU;
    return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE || p == PAGE_EXECUTE_WRITECOPY;
}

std::uint32_t LayoutDiscovery::FindKlassNameSlot(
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

} // namespace szd::jvm_detail
