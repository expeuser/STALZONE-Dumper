#include "jvm/JvmRuntime.hpp"

#include "core/ProcessReader.hpp"
#include "emu/RemoteEmulator.hpp"

#include <cstring>
#include <unordered_set>

namespace szd {

std::optional<std::uintptr_t> JvmRuntime::GetConstantPool(std::uintptr_t klassVa) {
    if (const auto it = cpCache_.find(klassVa); it != cpCache_.end()) {
        return it->second;
    }
    const auto vtOpt = proc_.Read<std::uintptr_t>(klassVa, true);
    if (!vtOpt.has_value() || *vtOpt == 0) return std::nullopt;
    const auto entryOpt = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * L_.slotConstantPool, true);
    if (!entryOpt.has_value() || *entryOpt == 0) return std::nullopt;

    const std::uintptr_t csLo = L_.classSpaceStart;
    const std::uintptr_t csHi = L_.ClassSpaceEnd();

    auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
        for (std::uint64_t val : regs) {
            if (val < 0x10000ULL || val >= 0x00007FFFFFFFFFFFULL || (val & 7ULL) != 0 || val == klassVa) {
                continue;
            }
            if (csLo != 0 && val >= csLo && val < csHi) continue;
            const auto holder = proc_.Read<std::uintptr_t>(static_cast<std::uintptr_t>(val) + L_.cpHolder, true);
            if (holder.has_value() && *holder == klassVa) {
                return static_cast<std::uintptr_t>(val);
            }
        }
        return std::nullopt;
    };

    const auto pool = emu_.EmulateUntil(*entryOpt, klassVa, stop);
    if (pool.has_value()) {
        cpCache_[klassVa] = *pool;
    }
    return pool;
}

std::optional<std::string> JvmRuntime::ReadPoolSymbol(std::uintptr_t poolVa, std::uint16_t index) const {
    const auto tagBaseOpt = proc_.Read<std::uintptr_t>(poolVa + L_.cpTags, true);
    if (!tagBaseOpt.has_value() || *tagBaseOpt == 0) return std::nullopt;
    const auto tagLenOpt = proc_.Read<std::uint32_t>(*tagBaseOpt, true);
    if (!tagLenOpt.has_value() || index == 0 || index >= *tagLenOpt) return std::nullopt;
    const auto tagByte = proc_.Read<std::uint8_t>(*tagBaseOpt + 4 + index, true);
    if (!tagByte.has_value() || *tagByte != L_.cpUtf8Tag) return std::nullopt;

    const auto symRawOpt = proc_.Read<std::uintptr_t>(poolVa + L_.cpSymbols + 8ULL * index, true);
    if (!symRawOpt.has_value()) return std::nullopt;
    const std::uintptr_t symVa = static_cast<std::uintptr_t>(*symRawOpt & ~1ULL);
    const auto lenOpt = proc_.Read<std::uint16_t>(symVa, true);
    if (!lenOpt.has_value() || *lenOpt > 0x4000U) return std::nullopt;
    if (*lenOpt == 0) return std::string{};
    std::string text(*lenOpt, '\0');
    if (!proc_.ReadCached(symVa + L_.symbolHeader, text.data(), *lenOpt)) return std::nullopt;
    return text;
}

std::vector<std::string> JvmRuntime::ReadConstantPoolStrings(std::uintptr_t klassVa) {
    std::vector<std::string> out;
    const auto poolOpt = GetConstantPool(klassVa);
    if (!poolOpt.has_value()) return out;
    const auto tagBaseOpt = proc_.Read<std::uintptr_t>(*poolOpt + L_.cpTags, true);
    if (!tagBaseOpt.has_value() || *tagBaseOpt == 0) return out;
    const auto lenOpt = proc_.Read<std::uint32_t>(*tagBaseOpt, true);
    if (!lenOpt.has_value() || *lenOpt < 2 || *lenOpt > 0x10000U) return out;

    std::vector<std::uint8_t> tags(*lenOpt);
    if (!proc_.ReadCached(*tagBaseOpt + 4, tags.data(), tags.size())) return out;
    for (std::uint32_t i = 1; i < *lenOpt; ++i) {
        if (tags[i] != L_.cpUtf8Tag) continue;
        if (const auto sym = ReadPoolSymbol(*poolOpt, static_cast<std::uint16_t>(i)); sym.has_value() && !sym->empty()) {
            out.push_back(*sym);
        }
    }
    return out;
}

bool JvmRuntime::FindCpCacheStaticField(
    std::uintptr_t klassVa,
    std::uintptr_t targetKlassVa,
    std::string_view targetClassName,
    std::string_view targetFieldName,
    std::string_view targetFieldDesc,
    std::uint32_t targetFieldOff,
    std::uint16_t& outOperandIndex,
    bool& outIsLinkedCache,
    std::uint8_t& outGetOpcode
) {
    outOperandIndex = 0;
    outIsLinkedCache = false;
    outGetOpcode = 0;
    if (L_.cpCache == 0) return false;
    const auto poolOpt = GetConstantPool(klassVa);
    if (!poolOpt.has_value()) return false;
    const std::uintptr_t pool = *poolOpt;

    const auto cacheOpt = proc_.Read<std::uintptr_t>(pool + L_.cpCache, true);
    const std::uintptr_t cache = cacheOpt.value_or(0);

    if (cache >= 0x10000ULL) {
        const auto backOpt = proc_.Read<std::uintptr_t>(cache + 8, true);
        const auto cntOpt = proc_.Read<std::uint32_t>(cache, true);
        if (backOpt.has_value() && *backOpt == pool && cntOpt.has_value() && *cntOpt > 0 && *cntOpt <= 0x10000U) {
            struct CacheEntry {
                std::uint64_t q0;
                std::uint64_t q1;
                std::uint64_t q2;
                std::uint64_t q3;
            };
            std::vector<CacheEntry> entries(*cntOpt);
            if (proc_.ReadCached(cache + 0x10, entries.data(), entries.size() * sizeof(CacheEntry))) {
                for (std::uint32_t i = 0; i < *cntOpt; ++i) {
                    if (entries[i].q1 == targetKlassVa && (entries[i].q3 & 0xFFFFULL) == targetFieldOff) {
                        const std::uint8_t op = static_cast<std::uint8_t>((entries[i].q2 >> 16) & 0xFFU);
                        outOperandIndex = static_cast<std::uint16_t>(i);
                        outIsLinkedCache = true;
                        outGetOpcode = op;
                        return true;
                    }
                }
            }
        }
    }

    const auto tagBaseOpt = proc_.Read<std::uintptr_t>(pool + L_.cpTags, true);
    if (!tagBaseOpt.has_value() || *tagBaseOpt == 0) return false;
    const auto lenOpt = proc_.Read<std::uint32_t>(*tagBaseOpt, true);
    if (!lenOpt.has_value() || *lenOpt < 2 || *lenOpt > 0x10000U) return false;

    std::vector<std::uint8_t> tags(*lenOpt);
    std::vector<std::uint64_t> slots(*lenOpt);
    if (!proc_.ReadCached(*tagBaseOpt + 4, tags.data(), tags.size())) return false;
    if (!proc_.ReadCached(pool + L_.cpSymbols, slots.data(), slots.size() * sizeof(std::uint64_t))) return false;

    std::uint16_t idxName = 0, idxField = 0, idxDesc = 0;
    for (std::uint32_t i = 1; i < *lenOpt; ++i) {
        if (tags[i] != L_.cpUtf8Tag) continue;
        const auto s = ReadPoolSymbol(pool, static_cast<std::uint16_t>(i));
        if (!s.has_value()) continue;
        if (*s == targetClassName) idxName = static_cast<std::uint16_t>(i);
        else if (*s == targetFieldName) idxField = static_cast<std::uint16_t>(i);
        else if (*s == targetFieldDesc) idxDesc = static_cast<std::uint16_t>(i);
    }
    if (idxName == 0 || idxField == 0 || idxDesc == 0) return false;

    std::uint16_t natIdx = 0;
    std::vector<std::uint16_t> clsIdxs;
    const std::uint32_t natPacked = static_cast<std::uint32_t>(idxField) | (static_cast<std::uint32_t>(idxDesc) << 16);
    for (std::uint32_t i = 1; i < *lenOpt; ++i) {
        if (tags[i] == 0 || tags[i] == L_.cpUtf8Tag) continue;
        const std::uint64_t raw = slots[i];
        const std::uint32_t low = static_cast<std::uint32_t>(raw & 0xFFFFFFFFULL);
        if (raw == targetKlassVa || low == idxName) {
            clsIdxs.push_back(static_cast<std::uint16_t>(i));
        } else if (low == natPacked) {
            natIdx = static_cast<std::uint16_t>(i);
        } else if (raw >= (1ULL << 20) && raw < (1ULL << 47)) {
            const std::uintptr_t symVa = static_cast<std::uintptr_t>(raw & ~1ULL);
            const auto slen = proc_.Read<std::uint16_t>(symVa, true);
            if (slen.has_value() && *slen == targetClassName.size()) {
                std::string symTxt(*slen, '\0');
                if (proc_.ReadCached(symVa + L_.symbolHeader, symTxt.data(), *slen) && symTxt == targetClassName) {
                    clsIdxs.push_back(static_cast<std::uint16_t>(i));
                }
            }
        }
    }
    if (natIdx == 0 || clsIdxs.empty()) return false;

    std::uint16_t fieldRefCpIdx = 0;
    for (std::uint16_t ci : clsIdxs) {
        const std::uint32_t fPacked = static_cast<std::uint32_t>(ci) | (static_cast<std::uint32_t>(natIdx) << 16);
        for (std::uint32_t i = 1; i < *lenOpt; ++i) {
            if (tags[i] == 0 || tags[i] == L_.cpUtf8Tag) continue;
            if (static_cast<std::uint32_t>(slots[i] & 0xFFFFFFFFULL) == fPacked) {
                fieldRefCpIdx = static_cast<std::uint16_t>(i);
                break;
            }
        }
        if (fieldRefCpIdx != 0) break;
    }
    if (fieldRefCpIdx == 0) return false;

    if (cache >= 0x10000ULL) {
        const auto backOpt = proc_.Read<std::uintptr_t>(cache + 8, true);
        const auto cntOpt = proc_.Read<std::uint32_t>(cache, true);
        if (backOpt.has_value() && *backOpt == pool && cntOpt.has_value() && *cntOpt > 0 && *cntOpt <= 0x10000U) {
            struct CacheEntry { std::uint64_t q0, q1, q2, q3; };
            std::vector<CacheEntry> entries(*cntOpt);
            if (proc_.ReadCached(cache + 0x10, entries.data(), entries.size() * sizeof(CacheEntry))) {
                for (std::uint32_t i = 0; i < *cntOpt; ++i) {
                    if ((entries[i].q2 & 0xFFFFULL) == fieldRefCpIdx) {
                        outOperandIndex = static_cast<std::uint16_t>(i);
                        outIsLinkedCache = true;
                        outGetOpcode = static_cast<std::uint8_t>((entries[i].q2 >> 16) & 0xFFU);
                        return true;
                    }
                }
            }
        }
    }

    outOperandIndex = fieldRefCpIdx;
    outIsLinkedCache = false;
    outGetOpcode = 0;
    return true;
}

bool JvmRuntime::HasConstantPoolInt(std::uintptr_t klassVa, std::int32_t value) {
    const auto poolOpt = GetConstantPool(klassVa);
    if (!poolOpt.has_value()) return false;
    const auto tagBaseOpt = proc_.Read<std::uintptr_t>(*poolOpt + L_.cpTags, true);
    if (!tagBaseOpt.has_value() || *tagBaseOpt == 0) return false;
    const auto lenOpt = proc_.Read<std::uint32_t>(*tagBaseOpt, true);
    if (!lenOpt.has_value() || *lenOpt < 2 || *lenOpt > 0x10000U) return false;

    std::vector<std::uint8_t> tags(*lenOpt);
    std::vector<std::uint64_t> slots(*lenOpt);
    if (!proc_.ReadCached(*tagBaseOpt + 4, tags.data(), tags.size())) return false;
    if (!proc_.ReadCached(*poolOpt + L_.cpSymbols, slots.data(), slots.size() * sizeof(std::uint64_t))) return false;

    const std::uint32_t want = static_cast<std::uint32_t>(value);
    for (std::uint32_t i = 1; i < *lenOpt; ++i) {
        if (tags[i] == 0 || tags[i] == L_.cpUtf8Tag) continue;
        if (static_cast<std::uint32_t>(slots[i] & 0xFFFFFFFFULL) == want) {
            return true;
        }
    }
    return false;
}

const ConstantPoolData* JvmRuntime::ReadConstantPoolData(std::uintptr_t klassVa) {
    if (const auto it = cpDataCache_.find(klassVa); it != cpDataCache_.end()) {
        return &it->second;
    }
    const auto poolOpt = GetConstantPool(klassVa);
    if (!poolOpt.has_value()) return nullptr;
    const std::uintptr_t pool = *poolOpt;

    const auto tagBaseOpt = proc_.Read<std::uintptr_t>(pool + L_.cpTags, true);
    if (!tagBaseOpt.has_value() || *tagBaseOpt == 0) return nullptr;
    const auto lenOpt = proc_.Read<std::uint32_t>(*tagBaseOpt, true);
    if (!lenOpt.has_value() || *lenOpt < 1 || *lenOpt > 0x10000U) return nullptr;

    const std::uint32_t cpLen = *lenOpt;
    ConstantPoolData data{};
    data.poolVa = pool;
    data.klassVa = klassVa;
    data.length = cpLen;
    data.tags.resize(cpLen);
    data.slots.resize(cpLen);
    if (!proc_.ReadCached(*tagBaseOpt + 4, data.tags.data(), data.tags.size()) ||
        !proc_.ReadCached(pool + L_.cpSymbols, data.slots.data(), data.slots.size() * sizeof(std::uint64_t))) {
        return nullptr;
    }

    auto readSymRaw = [&](std::uint64_t rawPtr) -> std::optional<std::string> {
        if (rawPtr < 0x10000ULL || rawPtr >= (1ULL << 47)) return std::nullopt;
        const std::uintptr_t symVa = static_cast<std::uintptr_t>(rawPtr & ~1ULL);
        const auto slenOpt = proc_.Read<std::uint16_t>(symVa, true);
        if (!slenOpt.has_value() || *slenOpt > 0x4000U) return std::nullopt;
        if (*slenOpt == 0) return std::string{};
        std::string text(*slenOpt, '\0');
        if (!proc_.ReadCached(symVa + L_.symbolHeader, text.data(), *slenOpt)) return std::nullopt;
        return text;
    };

    for (std::uint32_t i = 1; i < cpLen; ++i) {
        if (data.tags[i] == L_.cpUtf8Tag) {
            if (auto sym = readSymRaw(data.slots[i]); sym.has_value()) {
                data.utf8.emplace(static_cast<std::uint16_t>(i), std::move(*sym));
            }
        }
    }

    for (std::uint32_t i = 1; i < cpLen; ++i) {
        if (data.tags[i] == 0 || data.tags[i] == L_.cpUtf8Tag) continue;
        const std::uint64_t raw = data.slots[i];
        if ((raw >> 32) != 0) continue;
        const std::uint16_t lo = static_cast<std::uint16_t>(raw & 0xFFFFU);
        const std::uint16_t hi = static_cast<std::uint16_t>((raw >> 16) & 0xFFFFU);
        if (lo == 0 || hi == 0 || lo >= cpLen || hi >= cpLen) continue;
        const auto itName = data.utf8.find(lo);
        const auto itDesc = data.utf8.find(hi);
        if (itName != data.utf8.end() && itDesc != data.utf8.end() && !itDesc->second.empty()) {
            const char first = itDesc->second[0];
            if (first == '(' || first == '[' || first == 'L' ||
                (itDesc->second.size() == 1 && std::string_view("BCDFIJSZ").find(first) != std::string_view::npos)) {
                data.nameAndTypes.emplace(
                    static_cast<std::uint16_t>(i), std::make_pair(itName->second, itDesc->second));
            }
        }
    }

    const std::uintptr_t csLo = L_.classSpaceStart;
    const std::uintptr_t csHi = L_.ClassSpaceEnd();
    std::unordered_set<std::uint8_t> knownClassTags;
    for (std::uint32_t i = 1; i < cpLen; ++i) {
        if (data.tags[i] == 0 || data.tags[i] == L_.cpUtf8Tag) continue;
        const std::uint64_t raw = data.slots[i];
        if (raw != 0 && (raw & 7ULL) == 0 && csLo != 0 && raw >= csLo && raw < csHi) {
            std::string kn = ReadKlassName(static_cast<std::uintptr_t>(raw));
            if (!kn.empty()) {
                data.classes.emplace(static_cast<std::uint16_t>(i), std::move(kn));
                knownClassTags.insert(data.tags[i]);
            }
        }
    }
    if (!knownClassTags.empty()) {
        for (std::uint32_t i = 1; i < cpLen; ++i) {
            const std::uint16_t idx16 = static_cast<std::uint16_t>(i);
            if (data.classes.count(idx16) || !knownClassTags.count(data.tags[i])) continue;
            const std::uint64_t raw = data.slots[i];
            if (raw > 0 && raw < cpLen) {
                if (const auto uit = data.utf8.find(static_cast<std::uint16_t>(raw)); uit != data.utf8.end()) {
                    data.classes.emplace(idx16, uit->second);
                }
            }
        }
    }

    for (std::uint32_t i = 1; i < cpLen; ++i) {
        if (data.tags[i] == 0 || data.tags[i] == L_.cpUtf8Tag) continue;
        const std::uint64_t raw = data.slots[i];
        if ((raw >> 32) != 0) continue;
        const std::uint16_t clsIdx = static_cast<std::uint16_t>(raw & 0xFFFFU);
        const std::uint16_t natIdx = static_cast<std::uint16_t>((raw >> 16) & 0xFFFFU);
        const auto natIt = data.nameAndTypes.find(natIdx);
        if (natIt == data.nameAndTypes.end() || clsIdx == 0 || clsIdx >= cpLen) continue;

        std::string ownerName;
        if (const auto cit = data.classes.find(clsIdx); cit != data.classes.end()) {
            ownerName = cit->second;
        } else {
            const std::uint64_t clsRaw = data.slots[clsIdx];
            if (auto sym = readSymRaw(clsRaw); sym.has_value()) {
                ownerName = *sym;
                data.classes.emplace(clsIdx, ownerName);
            } else if ((clsRaw >> 16) == 0 && clsRaw > 0 && clsRaw < cpLen) {
                if (const auto uit = data.utf8.find(static_cast<std::uint16_t>(clsRaw)); uit != data.utf8.end()) {
                    ownerName = uit->second;
                    data.classes.emplace(clsIdx, ownerName);
                }
            }
        }
        if (ownerName.empty()) continue;

        CpMemberRef ref{};
        ref.valid = true;
        ref.isMethod = !natIt->second.second.empty() && natIt->second.second[0] == '(';
        ref.owner = std::move(ownerName);
        ref.name = natIt->second.first;
        ref.descriptor = natIt->second.second;
        data.memberRefs.emplace(static_cast<std::uint16_t>(i), std::move(ref));
    }

    if (L_.cpRefMap != 0) {
        const auto rmOpt = proc_.Read<std::uintptr_t>(pool + L_.cpRefMap, true);
        if (rmOpt.has_value() && *rmOpt >= 0x10000ULL) {
            const auto rmCnt = proc_.Read<std::uint32_t>(*rmOpt, true).value_or(0);
            if (rmCnt > 0 && rmCnt <= 0x10000U) {
                data.referenceMap.resize(rmCnt);
                if (!proc_.ReadCached(*rmOpt + 4, data.referenceMap.data(), rmCnt * sizeof(std::uint16_t))) {
                    data.referenceMap.clear();
                }
            }
        }
    }

    for (std::uint32_t i = 1; i < cpLen; ++i) {
        if (data.tags[i] == 0 || data.tags[i] == L_.cpUtf8Tag) continue;
        const std::uint16_t idx16 = static_cast<std::uint16_t>(i);
        if (data.classes.count(idx16) || data.nameAndTypes.count(idx16) || data.memberRefs.count(idx16)) continue;
        const std::uint64_t raw = data.slots[i];

        if ((raw >> 32) != 0 && raw < (1ULL << 47) && !(csLo != 0 && raw >= csLo && raw < csHi)) {
            if (auto sym = readSymRaw(raw); sym.has_value()) {
                data.strings.emplace(idx16, *sym);
                continue;
            }
        }
        if (!(csLo != 0 && raw >= csLo && raw < csHi)) {
            const std::uint32_t u32 = static_cast<std::uint32_t>(raw & 0xFFFFFFFFULL);
            data.ints[idx16] = static_cast<std::int32_t>(u32);
            float fVal = 0.0f;
            std::memcpy(&fVal, &u32, sizeof(float));
            data.floats[idx16] = fVal;
        }
        data.longs[idx16] = static_cast<std::int64_t>(raw);
        double dVal = 0.0;
        std::memcpy(&dVal, &raw, sizeof(double));
        data.doubles[idx16] = dVal;
    }

    if (L_.cpCache != 0) {
        const auto cacheOpt = proc_.Read<std::uintptr_t>(pool + L_.cpCache, true);
        if (cacheOpt.has_value() && *cacheOpt >= 0x10000ULL) {
            const auto back = proc_.Read<std::uintptr_t>(*cacheOpt + 8, true);
            const auto cnt = proc_.Read<std::uint32_t>(*cacheOpt, true);
            if (back.has_value() && *back == pool && cnt.has_value() && *cnt > 0 && *cnt <= 0x10000U) {
                struct RawCpCacheEntry {
                    std::uint64_t f1;
                    std::uint64_t f2;
                    std::uint64_t indices;
                    std::uint64_t flags;
                };
                std::vector<RawCpCacheEntry> rawEntries(*cnt);
                if (proc_.ReadCached(*cacheOpt + 0x10, rawEntries.data(), rawEntries.size() * sizeof(RawCpCacheEntry))) {
                    data.hasCache = true;
                    data.cache.resize(*cnt);
                    for (std::uint32_t i = 0; i < *cnt; ++i) {
                        data.cache[i].cpIndex = static_cast<std::uint16_t>(rawEntries[i].indices & 0xFFFFULL);
                        data.cache[i].bytecode1 = static_cast<std::uint8_t>((rawEntries[i].indices >> 16) & 0xFFULL);
                        data.cache[i].bytecode2 = static_cast<std::uint8_t>((rawEntries[i].indices >> 24) & 0xFFULL);
                        data.cache[i].f1 = static_cast<std::uintptr_t>(rawEntries[i].f1);
                        data.cache[i].f2 = static_cast<std::uintptr_t>(rawEntries[i].f2);
                        data.cache[i].flags = rawEntries[i].flags;
                    }
                }
            }
        }
    }

    auto [insIt, _] = cpDataCache_.emplace(klassVa, std::move(data));
    return &insIt->second;
}

} // namespace szd
