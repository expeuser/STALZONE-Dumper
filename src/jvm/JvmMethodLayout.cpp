#include "jvm/JvmLayoutInternal.hpp"

#include <algorithm>
#include <unordered_set>

namespace szd::jvm_detail {

bool LayoutDiscovery::DeriveMethodAndPoolCacheOffsets(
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
        if (!pOpt.has_value() || *pOpt < (1ULL << 20) || (*pOpt & 7ULL) != 0) continue;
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
                if (val < (1ULL << 20) || (val & 7ULL) != 0) continue;
                if (val == klass || val == pool || val == fieldArr || InClassSpace(val)) continue;

                const std::uintptr_t arr = static_cast<std::uintptr_t>(val);
                const auto cntOpt = proc_.Read<std::uint32_t>(arr, true);
                if (!cntOpt.has_value() || *cntOpt < 10 || *cntOpt > 600) continue;

                std::uintptr_t m[3]{};
                bool ptrsOk = true;
                for (int i = 0; i < 3; ++i) {
                    const auto mo = proc_.Read<std::uintptr_t>(arr + 8 + 8ULL * i, true);
                    if (!mo.has_value() || *mo < (1ULL << 20) || (*mo & 7ULL) != 0) {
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
                        if (!cmo.has_value() || *cmo < (1ULL << 20) || (*cmo & 7ULL) != 0) {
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
    for (std::uint32_t off : { 0x0Cu, 0x08u, 0x10u, 0x14u, 0x18u }) {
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

        auto mStop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
            for (std::uint64_t val : regs) {
                if (val < (1ULL << 20) || (val & 7ULL) != 0 || val == kva || val == *kPool) continue;
                const auto cnt = proc_.Read<std::uint32_t>(static_cast<std::uintptr_t>(val), true);
                if (!cnt.has_value() || *cnt == 0 || *cnt > 0xFFFFU) continue;
                const auto m0 = proc_.Read<std::uintptr_t>(static_cast<std::uintptr_t>(val) + 8, true);
                if (!m0.has_value() || *m0 < (1ULL << 20) || (*m0 & 7ULL) != 0) continue;
                const auto cm0 = proc_.Read<std::uintptr_t>(*m0 + outMethodCmOff, true);
                const auto cp0 = (cm0.has_value() && *cm0 >= (1ULL << 20))
                    ? proc_.Read<std::uintptr_t>(*cm0 + outCmConstOff, true) : std::nullopt;
                if (cp0.has_value() && *cp0 == *kPool) {
                    return static_cast<std::uintptr_t>(val);
                }
            }
            return std::nullopt;
        };
        const auto hitArr = emu_.EmulateUntil(kEnt != 0 ? kEnt : mSlotEntry, kva, mStop, false, 15000);
        if (!hitArr.has_value()) continue;
        const std::uintptr_t mArr = *hitArr;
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

    // Verify/refine ConstMethod::_code_offset (defaults to outCmConstOff + 8, probes up to +32)
    // and ConstMethod::_flags via strict exception-table tail validation.
    outCmFlagsOff = 0;
    for (std::uint32_t codeCand = outCmConstOff + 8; codeCand <= outCmConstOff + 32; codeCand += 8) {
        std::uint32_t foundFlags = 0;
        for (std::uint32_t fo = 8; fo < codeCand; fo += 2) {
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
                    if (ec == 0 || ec > 256 || start < cm + codeCand) { okAll = false; break; }
                    const std::uint32_t codeSpan = static_cast<std::uint32_t>(start - (cm + codeCand));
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
                foundFlags = fo;
                break;
            }
        }
        if (foundFlags != 0) {
            outCmCodeOff = codeCand;
            outCmFlagsOff = foundFlags;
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

} // namespace szd::jvm_detail
