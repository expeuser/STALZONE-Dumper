#include "jvm/JvmRuntime.hpp"

#include "core/ProcessReader.hpp"
#include "emu/RemoteEmulator.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <unordered_set>

namespace szd {

namespace {

[[nodiscard]] std::string NormalizeSlashName(std::string_view name) {
    std::string out(name);
    for (char& ch : out) {
        if (ch == '.') ch = '/';
    }
    return out;
}

[[nodiscard]] bool IsIdentifierOrInternalName(std::string_view s) noexcept {
    return !s.empty() && s.find_first_of(" \r\n\t") == std::string_view::npos;
}

[[nodiscard]] bool IsFieldDescriptor(std::string_view s) noexcept {
    if (s.empty()) return false;
    std::size_t i = 0;
    while (i < s.size() && s[i] == '[' && i < 255) ++i;
    if (i >= s.size()) return false;
    if (s[i] != 'L') return i + 1 == s.size() && std::string_view("BCDFIJSZ").find(s[i]) != std::string_view::npos;
    if (s.back() != ';' || s.size() <= i + 2) return false;
    return s.substr(i + 1, s.size() - i - 2).find_first_of(".;[") == std::string_view::npos;
}

[[nodiscard]] const char* PrimitiveArrayDescriptor(std::uint32_t basicType) noexcept {
    switch (basicType) {
    case 4: return "[Z";
    case 5: return "[C";
    case 6: return "[F";
    case 7: return "[D";
    case 8: return "[B";
    case 9: return "[S";
    case 10: return "[I";
    case 11: return "[J";
    default: return nullptr;
    }
}

} // namespace

JvmRuntime::JvmRuntime(const ProcessReader& proc, RemoteEmulator& emu, const JvmLayout& layout) noexcept
    : proc_(proc), emu_(emu), L_(layout) {}

std::optional<std::string> JvmRuntime::ReadMirrorName(std::uintptr_t mirrorVa) const {
    const auto refOpt = proc_.Read<std::uint32_t>(mirrorVa + L_.mirrorName, true);
    if (!refOpt.has_value() || *refOpt == 0) return std::nullopt;
    return ReadJavaString(static_cast<std::uintptr_t>(*refOpt) << L_.narrowShift);
}

std::optional<std::string> JvmRuntime::ReadJavaString(std::uintptr_t strObjVa) const {
    if (strObjVa < 0x10000ULL) return std::nullopt;
    const auto arrRefOpt = proc_.Read<std::uint32_t>(strObjVa + L_.stringValue, true);
    const auto coderOpt = proc_.Read<std::uint8_t>(strObjVa + L_.stringCoder, true);
    if (!arrRefOpt.has_value() || !coderOpt.has_value() || *arrRefOpt == 0 || *coderOpt > 1) return std::nullopt;

    const std::uintptr_t arrVa = static_cast<std::uintptr_t>(*arrRefOpt) << L_.narrowShift;
    const auto lenOpt = proc_.Read<std::uint32_t>(arrVa + 12, true);
    if (!lenOpt.has_value()) return std::nullopt;
    if (*lenOpt == 0) return std::string{};
    if (*lenOpt > 0x20000U) return std::nullopt;

    std::vector<std::uint8_t> raw(*lenOpt);
    if (!proc_.ReadCached(arrVa + 16, raw.data(), raw.size())) return std::nullopt;
    if (*coderOpt == 0) {
        std::string out;
        out.reserve(raw.size());
        for (std::uint8_t b : raw) {
            if (b < 0x80U) {
                out.push_back(static_cast<char>(b));
            } else {
                out.push_back(static_cast<char>(0xC0U | (b >> 6)));
                out.push_back(static_cast<char>(0x80U | (b & 0x3FU)));
            }
        }
        return out;
    }

    auto appendUtf8 = [](std::string& dst, std::uint32_t cp) {
        if (cp < 0x80U) {
            dst.push_back(static_cast<char>(cp));
        } else if (cp < 0x800U) {
            dst.push_back(static_cast<char>(0xC0U | (cp >> 6)));
            dst.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        } else if (cp < 0x10000U) {
            dst.push_back(static_cast<char>(0xE0U | (cp >> 12)));
            dst.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
            dst.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        } else if (cp <= 0x10FFFFU) {
            dst.push_back(static_cast<char>(0xF0U | (cp >> 18)));
            dst.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
            dst.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
            dst.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        }
    };

    std::string out;
    out.reserve(raw.size());
    for (std::size_t i = 0; i + 1 < raw.size(); i += 2) {
        const std::uint32_t w1 = static_cast<std::uint32_t>(raw[i]) | (static_cast<std::uint32_t>(raw[i + 1]) << 8);
        if (w1 >= 0xD800U && w1 <= 0xDBFFU && i + 3 < raw.size()) {
            const std::uint32_t w2 = static_cast<std::uint32_t>(raw[i + 2]) | (static_cast<std::uint32_t>(raw[i + 3]) << 8);
            if (w2 >= 0xDC00U && w2 <= 0xDFFFU) {
                const std::uint32_t cp = 0x10000U + (((w1 - 0xD800U) << 10) | (w2 - 0xDC00U));
                appendUtf8(out, cp);
                i += 2;
                continue;
            }
        }
        appendUtf8(out, w1);
    }
    return out;
}

void JvmRuntime::IndexLoadedClass(LoadedClass cls) {
    const std::size_t idx = classes_.size();
    const std::string name = cls.internalName;
    const std::uintptr_t kva = cls.klassVa;
    const bool isSys = cls.isSystemLoader;
    const bool isBoot = cls.isBootstrap;
    classes_.push_back(std::move(cls));
    byKlassVa_[kva] = idx;
    byNameAll_[name].push_back(idx);

    const auto it = byName_.find(name);
    if (it == byName_.end()) {
        byName_[name] = idx;
    } else {
        const auto& prev = classes_[it->second];
        const int prevRank = prev.isSystemLoader ? 3 : (!prev.isBootstrap ? 2 : 1);
        const int curRank = isSys ? 3 : (!isBoot ? 2 : 1);
        if (curRank > prevRank) {
            it->second = idx;
        }
    }
}

bool JvmRuntime::Initialize(std::string& outError) {
    classes_.clear();
    byName_.clear();
    byNameAll_.clear();
    byKlassVa_.clear();
    cpCache_.clear();
    cpDataCache_.clear();
    fieldsCache_.clear();
    methodPtrsCache_.clear();
    methodsCache_.clear();
    methodsHaveBytecode_.clear();
    extraKlassNames_.clear();

    const auto jvmOpt = proc_.FindModule("jvm.dll");
    if (!jvmOpt.has_value() || jvmOpt->rdataStart == 0) {
        outError = "jvm.dll .rdata unavailable during JvmRuntime init.";
        return false;
    }
    jvmBase_ = jvmOpt->base;
    jvmEnd_ = jvmOpt->base + jvmOpt->imageSize;
    jvmRdataStart_ = jvmOpt->rdataStart;
    jvmRdataEnd_ = jvmOpt->rdataEnd;

    std::uintptr_t clKlass = 0;
    std::uintptr_t objKlass = 0;

    auto scanRegionForBootAnchors = [&](const MemoryRegionInfo& first) {
        if (!first.IsCommittedReadable() || first.size <= L_.klassMirror + 8) return;
        const std::size_t readLen = (std::min<std::size_t>)(first.size, 2ULL << 20);
        std::vector<std::uint8_t> buf(readLen);
        if (!proc_.ReadRaw(first.base, buf.data(), buf.size())) return;
        for (std::size_t off = 0; off + L_.klassMirror + 8 <= buf.size(); off += 8) {
            std::uint64_t vt = 0;
            std::memcpy(&vt, buf.data() + off, 8);
            if (vt < jvmRdataStart_ || vt >= jvmRdataEnd_) continue;
            std::int32_t lh = 0;
            std::memcpy(&lh, buf.data() + off + 8, 4);
            if (lh <= 0) continue;
            std::uint64_t mirror = 0;
            std::memcpy(&mirror, buf.data() + off + L_.klassMirror, 8);
            if (mirror == 0 || (mirror & 7ULL) != 0 || mirror >= 0x00007FFFFFFFFFFFULL) continue;
            const auto back = proc_.Read<std::uint64_t>(mirror + L_.mirrorKlass, true);
            if (!back.has_value() || *back != first.base + off) continue;
            const auto nm = ReadMirrorName(static_cast<std::uintptr_t>(mirror));
            if (nm.has_value()) {
                if (*nm == "java.lang.ClassLoader") clKlass = first.base + off;
                else if (*nm == "java.lang.Object") objKlass = first.base + off;
            }
            if (clKlass != 0 && objKlass != 0) break;
        }
    };

    if (L_.classSpaceStart != 0) {
        const auto knownRegions = proc_.QueryRegions(L_.classSpaceStart, L_.ClassSpaceEnd());
        for (const auto& r : knownRegions) {
            scanRegionForBootAnchors(r);
            if (clKlass != 0 && objKlass != 0) break;
        }
    }

    if (clKlass == 0) {
        const auto regions = proc_.QueryRegions(0, 0x00007FFFFFFFFFFFULL);
        for (std::size_t i = 0; i < regions.size(); ++i) {
            const auto& r = regions[i];
            if (r.type != MEM_PRIVATE || r.allocBase != r.base) continue;
            std::uintptr_t resEnd = r.End();
            std::size_t j = i + 1;
            while (j < regions.size() && regions[j].allocBase == r.allocBase) {
                resEnd = regions[j].End();
                ++j;
            }
            const std::uintptr_t span = resEnd - r.allocBase;
            if (span < 0x4000000ULL || span > 0x100000000ULL) { i = j - 1; continue; }

            for (std::size_t k = i; k < j; ++k) {
                scanRegionForBootAnchors(regions[k]);
                if (clKlass != 0 && objKlass != 0) break;
            }
            if (clKlass != 0) {
                L_.classSpaceStart = r.allocBase;
                L_.classSpaceEnd = resEnd;
                break;
            }
            i = j - 1;
        }
    }

    if (clKlass == 0) {
        outError = "Could not locate java.lang.ClassLoader Klass.";
        return false;
    }

    const std::uintptr_t clMirror = ReadMirrorVa(clKlass);
    const auto sclRefOpt = proc_.Read<std::uint32_t>(clMirror + L_.classLoaderScl, false);
    if (!sclRefOpt.has_value() || *sclRefOpt == 0) {
        outError = "SystemClassLoader (ClassLoader.scl) is null.";
        return false;
    }
    const std::uintptr_t sysLoaderObj = static_cast<std::uintptr_t>(*sclRefOpt) << L_.narrowShift;
    const auto cldOpt = proc_.Read<std::uintptr_t>(sysLoaderObj + L_.classLoaderData, false);
    if (!cldOpt.has_value() || *cldOpt == 0) {
        outError = "ClassLoaderData* for SystemClassLoader is null.";
        return false;
    }
    sysCld_ = *cldOpt;
    bootCld_ = (objKlass != 0)
        ? proc_.Read<std::uintptr_t>(objKlass + L_.klassLoaderData, true).value_or(0)
        : proc_.Read<std::uintptr_t>(clKlass + L_.klassLoaderData, true).value_or(0);

    (void)RefreshClasses(nullptr);
    return !classes_.empty();
}

std::size_t JvmRuntime::RefreshClasses(std::vector<LoadedClass>* outNewlyAdded) {
    if (outNewlyAdded != nullptr) outNewlyAdded->clear();
    if (jvmRdataStart_ == 0 || L_.classSpaceStart == 0) return 0;

    std::unordered_map<std::uintptr_t, std::uintptr_t> discoveredKlasses;
    std::unordered_set<std::uintptr_t> clds;
    if (sysCld_ != 0) clds.insert(sysCld_);
    if (bootCld_ != 0) clds.insert(bootCld_);

    const std::size_t minSpan = (std::max<std::size_t>)({ L_.klassMirror, L_.klassLoaderData, L_.klassNext, L_.klassArrayElement }) + 8;
    const auto regions = proc_.QueryRegions(L_.classSpaceStart, L_.ClassSpaceEnd());
    for (const auto& r : regions) {
        if (!r.IsCommittedReadable() || r.size < minSpan) continue;
        std::vector<std::uint8_t> buf(r.size);
        if (!proc_.ReadRaw(r.base, buf.data(), buf.size())) continue;
        const std::size_t maxOff = buf.size() - minSpan;
        for (std::size_t off = 0; off <= maxOff; off += 8) {
            std::uint64_t vt = 0;
            std::memcpy(&vt, buf.data() + off, 8);
            if (vt < jvmRdataStart_ || vt >= jvmRdataEnd_) continue;
            std::int32_t lh = 0;
            std::memcpy(&lh, buf.data() + off + 8, 4);
            if (lh == 0 || lh >= (1 << 20)) continue;
            std::uint64_t mirror = 0;
            std::memcpy(&mirror, buf.data() + off + L_.klassMirror, 8);
            if (mirror == 0 || (mirror & 7ULL) != 0 || mirror >= 0x00007FFFFFFFFFFFULL) continue;
            const auto back = proc_.Read<std::uint64_t>(mirror + L_.mirrorKlass, true);
            if (!back.has_value() || *back != r.base + off) continue;

            const std::uintptr_t kva = r.base + off;
            std::uintptr_t cld = 0;
            std::memcpy(&cld, buf.data() + off + L_.klassLoaderData, 8);
            if (cld >= 0x10000ULL) clds.insert(cld);
            discoveredKlasses.emplace(kva, cld);
        }
    }

    for (std::uintptr_t cld : clds) {
        const auto headOpt = proc_.Read<std::uintptr_t>(cld + L_.loaderDataClasses, false);
        if (!headOpt.has_value() || *headOpt == 0) continue;
        std::uintptr_t cur = *headOpt;
        std::size_t steps = 0;
        std::unordered_set<std::uintptr_t> chainSeen;
        while (cur != 0 && steps++ < 150000 && chainSeen.insert(cur).second) {
            const auto ownerOpt = proc_.Read<std::uintptr_t>(cur + L_.klassLoaderData, true);
            const auto nextOpt = proc_.Read<std::uintptr_t>(cur + L_.klassNext, true);
            if (!ownerOpt.has_value() || *ownerOpt != cld || !nextOpt.has_value()) break;
            discoveredKlasses.emplace(cur, cld);
            cur = *nextOpt;
        }
    }

    struct PendingArray { std::uintptr_t kva; std::uintptr_t cld; std::uintptr_t elem; };
    std::vector<PendingArray> arrays;
    std::unordered_map<std::uintptr_t, std::uintptr_t> arrElemsAll;
    std::size_t addedCount = 0;

    for (const auto& [kva, cld] : discoveredKlasses) {
        const auto lhOpt = proc_.Read<std::int32_t>(kva + 8, true);
        if (!lhOpt.has_value()) continue;
        const std::int32_t lh = *lhOpt;
        const std::uint32_t tag = static_cast<std::uint32_t>(lh) >> 30;
        if (tag == 2) {
            const auto elem = proc_.Read<std::uintptr_t>(kva + L_.klassArrayElement, true);
            if (elem.has_value() && *elem != 0) {
                arrElemsAll[kva] = *elem;
                if (byKlassVa_.find(kva) == byKlassVa_.end()) {
                    arrays.push_back(PendingArray{ kva, cld, *elem });
                }
            }
            continue;
        }
        if (byKlassVa_.find(kva) != byKlassVa_.end()) continue;

        std::string internalName;
        if (tag == 3) {
            const char* prim = PrimitiveArrayDescriptor((static_cast<std::uint32_t>(lh) >> 8) & 0xFFU);
            if (prim != nullptr) internalName = prim;
        } else {
            const std::uintptr_t mirror = ReadMirrorVa(kva);
            if (mirror != 0) {
                if (const auto nm = ReadMirrorName(mirror); nm.has_value() && !nm->empty()) {
                    internalName = NormalizeSlashName(*nm);
                }
            }
            if (internalName.empty() && L_.slotKlassName != 0) {
                internalName = ReadKlassName(kva);
            }
        }
        if (internalName.empty()) continue;

        LoadedClass lc{};
        lc.klassVa = kva;
        lc.loaderDataVa = cld;
        lc.internalName = std::move(internalName);
        lc.isArray = (tag == 3);
        lc.isSystemLoader = (cld != 0 && cld == sysCld_);
        lc.isBootstrap = (cld != 0 && cld == bootCld_);
        if (outNewlyAdded != nullptr) outNewlyAdded->push_back(lc);
        IndexLoadedClass(std::move(lc));
        ++addedCount;
    }

    for (const auto& pa : arrays) {
        if (byKlassVa_.find(pa.kva) != byKlassVa_.end()) continue;
        std::uintptr_t e = pa.elem;
        std::size_t dims = 1;
        while (dims < 32) {
            const auto it = arrElemsAll.find(e);
            if (it == arrElemsAll.end()) break;
            e = it->second;
            ++dims;
        }
        std::string full;
        if (const auto* base = FindClassByKlassVa(e); base != nullptr) {
            full = std::string(dims, '[');
            if (!base->internalName.empty() && base->internalName[0] == '[') {
                full.append(base->internalName);
            } else {
                full.push_back('L');
                full.append(base->internalName);
                full.push_back(';');
            }
        }
        if (full.empty()) continue;
        LoadedClass lc{};
        lc.klassVa = pa.kva;
        lc.loaderDataVa = pa.cld;
        lc.internalName = std::move(full);
        lc.isArray = true;
        lc.isSystemLoader = (pa.cld != 0 && pa.cld == sysCld_);
        lc.isBootstrap = (pa.cld != 0 && pa.cld == bootCld_);
        if (outNewlyAdded != nullptr) outNewlyAdded->push_back(lc);
        IndexLoadedClass(std::move(lc));
        ++addedCount;
    }
    return addedCount;
}

const LoadedClass* JvmRuntime::FindClass(std::string_view name) const noexcept {
    const std::string key = NormalizeSlashName(name);
    const auto it = byName_.find(key);
    return (it != byName_.end()) ? &classes_[it->second] : nullptr;
}

std::vector<const LoadedClass*> JvmRuntime::FindAllClasses(std::string_view name) const {
    std::vector<const LoadedClass*> out;
    const std::string key = NormalizeSlashName(name);
    const auto it = byNameAll_.find(key);
    if (it == byNameAll_.end()) return out;
    out.reserve(it->second.size());
    for (std::size_t idx : it->second) out.push_back(&classes_[idx]);
    return out;
}

const LoadedClass* JvmRuntime::FindClassByKlassVa(std::uintptr_t klassVa) const noexcept {
    const auto it = byKlassVa_.find(klassVa);
    return (it != byKlassVa_.end()) ? &classes_[it->second] : nullptr;
}

std::string JvmRuntime::ReadKlassName(std::uintptr_t klassVa) {
    if (klassVa == 0) return {};
    if (const auto* lc = FindClassByKlassVa(klassVa); lc != nullptr) {
        return lc->internalName;
    }
    if (const auto it = extraKlassNames_.find(klassVa); it != extraKlassNames_.end()) {
        return it->second;
    }
    const auto lhOpt = proc_.Read<std::int32_t>(klassVa + 8, true);
    if (lhOpt.has_value()) {
        const std::uint32_t tag = static_cast<std::uint32_t>(*lhOpt) >> 30;
        if (tag == 3) {
            if (const char* prim = PrimitiveArrayDescriptor((static_cast<std::uint32_t>(*lhOpt) >> 8) & 0xFFU)) {
                extraKlassNames_[klassVa] = prim;
                return prim;
            }
        } else if (tag == 2) {
            const auto elem = proc_.Read<std::uintptr_t>(klassVa + L_.klassArrayElement, true).value_or(0);
            if (elem != 0 && elem != klassVa) {
                const std::string elemName = ReadKlassName(elem);
                if (!elemName.empty()) {
                    std::string full = "[" + ((elemName[0] == '[') ? elemName : ("L" + elemName + ";"));
                    extraKlassNames_[klassVa] = full;
                    return full;
                }
            }
        }
    }
    const std::uintptr_t mirror = ReadMirrorVa(klassVa);
    if (mirror != 0) {
        if (const auto nm = ReadMirrorName(mirror); nm.has_value() && !nm->empty()) {
            std::string slash = NormalizeSlashName(*nm);
            extraKlassNames_[klassVa] = slash;
            return slash;
        }
    }
    if (L_.slotKlassName != 0) {
        const auto vt = proc_.Read<std::uintptr_t>(klassVa, true).value_or(0);
        const auto ent = (vt != 0) ? proc_.Read<std::uintptr_t>(vt + 8ULL * L_.slotKlassName, true).value_or(0) : 0;
        if (ent >= jvmBase_ && ent < jvmEnd_) {
            std::string found;
            auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
                for (std::uint64_t v : regs) {
                    if (v < 0x10000ULL || v >= (1ULL << 47) || (v & 1ULL) != 0) continue;
                    const auto lenOpt = proc_.Read<std::uint16_t>(static_cast<std::uintptr_t>(v), true);
                    if (!lenOpt.has_value() || *lenOpt == 0 || *lenOpt > 512U) continue;
                    std::string txt(*lenOpt, '\0');
                    if (!proc_.ReadCached(static_cast<std::uintptr_t>(v) + L_.symbolHeader, txt.data(), *lenOpt)) continue;
                    bool ok = true;
                    for (unsigned char c : txt) {
                        if (c < 0x20 || c > 0x7E) { ok = false; break; }
                    }
                    if (ok && (txt.find('/') != std::string::npos || txt.find('[') != std::string::npos || IsIdentifierOrInternalName(txt))) {
                        found = std::move(txt);
                        return static_cast<std::uintptr_t>(v);
                    }
                }
                return std::nullopt;
            };
            if (emu_.EmulateUntil(ent, klassVa, stop, false, 12000).has_value() && !found.empty()) {
                extraKlassNames_[klassVa] = found;
                return found;
            }
        }
    }
    return {};
}

std::uintptr_t JvmRuntime::ReadMirrorVa(std::uintptr_t klassVa) const noexcept {
    return proc_.Read<std::uintptr_t>(klassVa + L_.klassMirror, true).value_or(0);
}

std::uintptr_t JvmRuntime::ReadSuperKlass(std::uintptr_t klassVa) const noexcept {
    return proc_.Read<std::uintptr_t>(klassVa + L_.klassSuper, true).value_or(0);
}

std::vector<std::uintptr_t> JvmRuntime::SuperChain(std::uintptr_t klassVa) const {
    std::vector<std::uintptr_t> chain;
    std::uintptr_t cur = klassVa;
    while (cur != 0 && chain.size() < 64) {
        chain.push_back(cur);
        cur = ReadSuperKlass(cur);
    }
    return chain;
}

bool JvmRuntime::IsSubclassOf(std::uintptr_t subKlass, std::uintptr_t baseKlass) const {
    if (subKlass == 0 || baseKlass == 0) return false;
    for (std::uintptr_t k : SuperChain(subKlass)) {
        if (k == baseKlass) return true;
    }
    return false;
}

std::vector<JavaField> JvmRuntime::ReadDeclaredFields(std::uintptr_t klassVa) {
    if (const auto it = fieldsCache_.find(klassVa); it != fieldsCache_.end()) {
        return it->second;
    }

    std::vector<JavaField> out;
    const auto lhOpt = proc_.Read<std::int32_t>(klassVa + 8, true);
    if (!lhOpt.has_value() || *lhOpt < 0) return out;

    const auto fcountOpt = proc_.Read<std::uint16_t>(klassVa + L_.klassFieldCount, true);
    if (!fcountOpt.has_value() || *fcountOpt == 0) {
        fieldsCache_[klassVa] = out;
        return out;
    }

    const auto poolOpt = GetConstantPool(klassVa);
    if (!poolOpt.has_value()) return out;

    const auto vtOpt = proc_.Read<std::uintptr_t>(klassVa, true);
    if (!vtOpt.has_value()) return out;
    const auto entryOpt = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * L_.slotFieldArray, true);
    if (!entryOpt.has_value() || *entryOpt == 0) return out;

    const std::uintptr_t csLo = L_.classSpaceStart;
    const std::uintptr_t csHi = L_.ClassSpaceEnd();

    auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
        for (std::uint64_t val : regs) {
            if (val == 0 || (val & 1ULL) != 0 || val < 0x10000ULL || (csLo != 0 && val >= csLo && val < csHi)) continue;
            std::array<std::uint8_t, 36> hdr{};
            if (!proc_.ReadCached(static_cast<std::uintptr_t>(val), hdr.data(), hdr.size())) continue;
            std::uint32_t length = 0;
            std::memcpy(&length, hdr.data(), 4);
            if (length < L_.fieldStride || length > 0x40000U) continue;
            std::uint16_t words[16]{};
            std::memcpy(words, hdr.data() + 4, 32);
            if (L_.fieldName >= 16 || L_.fieldSignature >= 16) continue;
            const auto nm = ReadPoolSymbol(*poolOpt, words[L_.fieldName]);
            const auto sg = ReadPoolSymbol(*poolOpt, words[L_.fieldSignature]);
            if (nm.has_value() && sg.has_value() && IsIdentifierOrInternalName(*nm) && IsFieldDescriptor(*sg)) {
                return static_cast<std::uintptr_t>(val);
            }
        }
        return std::nullopt;
    };

    const auto arrOpt = emu_.EmulateUntil(*entryOpt, klassVa, stop);
    if (!arrOpt.has_value()) return out;

    const auto arrLenOpt = proc_.Read<std::uint32_t>(*arrOpt, true);
    if (!arrLenOpt.has_value() || *arrLenOpt < L_.fieldStride || *arrLenOpt > 0x40000U) return out;

    std::vector<std::uint16_t> words(*arrLenOpt);
    if (!proc_.ReadCached(*arrOpt + 4, words.data(), words.size() * 2)) return out;

    const LoadedClass* ownerCls = FindClassByKlassVa(klassVa);
    const std::string ownerName = ownerCls != nullptr ? ownerCls->internalName : std::string{};

    const std::uint32_t count = (std::min<std::uint32_t>)(*fcountOpt, *arrLenOpt / L_.fieldStride);
    out.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        const std::size_t base = static_cast<std::size_t>(i) * L_.fieldStride;
        const auto nm = ReadPoolSymbol(*poolOpt, words[base + L_.fieldName]);
        const auto sg = ReadPoolSymbol(*poolOpt, words[base + L_.fieldSignature]);
        if (!nm.has_value() || !sg.has_value() || !IsFieldDescriptor(*sg)) break;

        JavaField f{};
        f.ownerKlassVa = klassVa;
        f.ownerName = ownerName;
        f.name = *nm;
        f.descriptor = *sg;
        f.flags = words[base + L_.fieldFlags];
        std::uint32_t off = static_cast<std::uint32_t>(words[base + L_.fieldOffset] >> 2);
        if (highOffsetWord_.has_value()) {
            off |= static_cast<std::uint32_t>(words[base + *highOffsetWord_]) << 14;
        }
        f.offset = off;
        out.push_back(std::move(f));
    }

    fieldsCache_[klassVa] = out;
    return out;
}

std::uintptr_t JvmRuntime::ReadObjectKlass(std::uintptr_t objVa) const noexcept {
    const auto narrowOpt = proc_.Read<std::uint32_t>(objVa + 8, false);
    if (!narrowOpt.has_value() || *narrowOpt == 0) return 0;
    return L_.DecodeKlass(*narrowOpt);
}

std::optional<std::uintptr_t> JvmRuntime::ReadOopField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept {
    const auto narrowOpt = proc_.Read<std::uint32_t>(baseVa + offset, false);
    if (!narrowOpt.has_value()) return std::nullopt;
    if (*narrowOpt == 0) return 0ULL;
    return static_cast<std::uintptr_t>(*narrowOpt) << L_.narrowShift;
}

std::optional<std::int32_t> JvmRuntime::ReadIntField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept {
    return proc_.Read<std::int32_t>(baseVa + offset, false);
}

std::optional<std::int64_t> JvmRuntime::ReadLongField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept {
    return proc_.Read<std::int64_t>(baseVa + offset, false);
}

std::optional<float> JvmRuntime::ReadFloatField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept {
    return proc_.Read<float>(baseVa + offset, false);
}

std::optional<double> JvmRuntime::ReadDoubleField(std::uintptr_t baseVa, std::uint32_t offset) const noexcept {
    return proc_.Read<double>(baseVa + offset, false);
}

std::vector<std::uintptr_t> JvmRuntime::ReadArrayObjects(std::uintptr_t arrObjVa, std::size_t maxCount) const {
    std::vector<std::uintptr_t> out;
    auto slots = ReadArraySlots(arrObjVa, maxCount);
    if (!slots.has_value()) return out;
    out.reserve(slots->size());
    for (std::uintptr_t v : *slots) {
        if (v != 0) out.push_back(v);
    }
    return out;
}

std::optional<std::vector<std::uintptr_t>> JvmRuntime::ReadArraySlots(std::uintptr_t arrObjVa, std::size_t maxCount) const {
    if (arrObjVa == 0) return std::nullopt;
    const auto lenOpt = proc_.Read<std::uint32_t>(arrObjVa + 12, false);
    if (!lenOpt.has_value() || *lenOpt > 0x100000U) return std::nullopt;
    const std::size_t n = (std::min<std::size_t>)(*lenOpt, maxCount);
    std::vector<std::uint32_t> refs(n, 0);
    if (n > 0 && !proc_.ReadRaw(arrObjVa + 16, refs.data(), n * sizeof(std::uint32_t))) {
        return std::nullopt;
    }
    std::vector<std::uintptr_t> out(n, 0);
    for (std::size_t i = 0; i < n; ++i) {
        if (refs[i] != 0) {
            out[i] = static_cast<std::uintptr_t>(refs[i]) << L_.narrowShift;
        }
    }
    return out;
}

std::vector<std::uintptr_t> JvmRuntime::ReadClassMethodPtrs(std::uintptr_t klassVa) {
    if (const auto it = methodPtrsCache_.find(klassVa); it != methodPtrsCache_.end()) {
        return it->second;
    }
    std::vector<std::uintptr_t> out;
    if (L_.slotMethodArray == 0 || L_.methodConstMethod == 0 || L_.cmCodeOffset == 0 || L_.cmSizeWords == 0) {
        return out;
    }
    const auto lhOpt = proc_.Read<std::int32_t>(klassVa + 8, true);
    if (!lhOpt.has_value() || *lhOpt < 0) return out;

    const auto poolOpt = GetConstantPool(klassVa);
    if (!poolOpt.has_value()) return out;
    const std::uintptr_t pool = *poolOpt;

    const auto vtOpt = proc_.Read<std::uintptr_t>(klassVa, true);
    if (!vtOpt.has_value() || *vtOpt == 0) return out;
    const auto entryOpt = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * L_.slotMethodArray, true);
    if (!entryOpt.has_value() || *entryOpt == 0) return out;

    const std::uintptr_t csLo = L_.classSpaceStart;
    const std::uintptr_t csHi = L_.ClassSpaceEnd();

    auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
        for (std::uint64_t val : regs) {
            if (val < 0x10000ULL || val >= 0x00007FFFFFFFFFFFULL || (val & 7ULL) != 0 || val == klassVa || val == pool) continue;
            if (csLo != 0 && val >= csLo && val < csHi) continue;
            const auto cntOpt = proc_.Read<std::uint32_t>(static_cast<std::uintptr_t>(val), true);
            if (!cntOpt.has_value() || *cntOpt == 0 || *cntOpt > 2000U) continue;
            const auto m0 = proc_.Read<std::uintptr_t>(static_cast<std::uintptr_t>(val) + 8, true);
            if (!m0.has_value() || *m0 < 0x10000ULL || (*m0 & 7ULL) != 0) continue;
            const auto cm0 = proc_.Read<std::uintptr_t>(*m0 + L_.methodConstMethod, true);
            if (!cm0.has_value() || *cm0 < 0x10000ULL || (*cm0 & 7ULL) != 0) continue;
            const auto cpBack = proc_.Read<std::uintptr_t>(*cm0 + L_.cmConstants, true);
            if (cpBack.has_value() && *cpBack == pool) {
                return static_cast<std::uintptr_t>(val);
            }
        }
        return std::nullopt;
    };

    const auto arrOpt = emu_.EmulateUntil(*entryOpt, klassVa, stop);
    if (!arrOpt.has_value()) return out;

    const auto mCntOpt = proc_.Read<std::uint32_t>(*arrOpt, true);
    if (!mCntOpt.has_value() || *mCntOpt == 0 || *mCntOpt > 2000U) return out;
    out.resize(*mCntOpt, 0);
    if (!proc_.ReadCached(*arrOpt + 8, out.data(), out.size() * sizeof(std::uintptr_t))) {
        out.clear();
    } else {
        methodPtrsCache_[klassVa] = out;
    }
    return out;
}

std::vector<std::vector<std::uint8_t>> JvmRuntime::ReadClassMethodBytecodes(std::uintptr_t klassVa) {
    std::vector<std::vector<std::uint8_t>> out;
    const auto methods = ReadClassMethodPtrs(klassVa);
    if (methods.empty()) return out;

    out.reserve(methods.size());
    for (std::uintptr_t m : methods) {
        if (m < 0x10000ULL) continue;
        const auto cmOpt = proc_.Read<std::uintptr_t>(m + L_.methodConstMethod, true);
        if (!cmOpt.has_value() || *cmOpt < 0x10000ULL) continue;
        const auto wordsOpt = proc_.Read<std::uint32_t>(*cmOpt + L_.cmSizeWords, true);
        if (!wordsOpt.has_value()) continue;
        const std::size_t totalBytes = static_cast<std::size_t>(*wordsOpt) * 8ULL;
        if (totalBytes <= L_.cmCodeOffset || totalBytes > 0x40000ULL) continue;
        const std::size_t span = totalBytes - L_.cmCodeOffset;
        std::vector<std::uint8_t> code(span);
        if (proc_.ReadCached(*cmOpt + L_.cmCodeOffset, code.data(), span)) {
            out.push_back(std::move(code));
        }
    }
    return out;
}

std::vector<std::uintptr_t> JvmRuntime::ReadListObjects(std::uintptr_t listObjVa, std::size_t maxCount) {
    if (listObjVa == 0 || maxCount == 0) return {};

    std::uintptr_t curObj = listObjVa;
    for (int depth = 0; depth < 4 && curObj != 0; ++depth) {
        const std::uintptr_t curKlass = ReadObjectKlass(curObj);
        if (curKlass == 0) return {};

        std::optional<std::uint32_t> arrOff;
        std::optional<std::uint32_t> sizeOff;
        std::optional<std::uint32_t> innerColOff;
        bool hasHashKeys = false;

        for (std::uintptr_t k : SuperChain(curKlass)) {
            for (const auto& f : ReadDeclaredFields(k)) {
                if (f.IsStatic()) continue;
                if (f.descriptor == "[J") hasHashKeys = true;
                if (!arrOff.has_value() && f.descriptor == "[Ljava/lang/Object;") {
                    arrOff = f.offset;
                }
                if (!sizeOff.has_value() && f.descriptor == "I" && f.name == "size") {
                    sizeOff = f.offset;
                }
                if (!innerColOff.has_value() &&
                    (f.descriptor == "Ljava/util/List;" || f.descriptor == "Ljava/util/Collection;" ||
                     f.descriptor == "Ljava/util/concurrent/CopyOnWriteArrayList;")) {
                    innerColOff = f.offset;
                }
            }
        }

        if (arrOff.has_value()) {
            const auto backingArrOpt = ReadOopField(curObj, *arrOff);
            if (!backingArrOpt.has_value() || *backingArrOpt == 0) return {};

            const std::size_t scanSlots = hasHashKeys ? 65536ULL : maxCount;
            auto objs = ReadArrayObjects(*backingArrOpt, scanSlots);
            std::size_t limit = maxCount;
            if (sizeOff.has_value()) {
                if (const auto sz = ReadIntField(curObj, *sizeOff); sz.has_value() && *sz >= 0) {
                    limit = (std::min<std::size_t>)(limit, static_cast<std::size_t>(*sz));
                }
            } else if (!hasHashKeys) {
                for (std::uintptr_t k : SuperChain(curKlass)) {
                    for (const auto& f : ReadDeclaredFields(k)) {
                        if (f.IsStatic() || f.descriptor != "I") continue;
                        if (const auto sz = ReadIntField(curObj, f.offset);
                            sz.has_value() && *sz >= 0 && static_cast<std::size_t>(*sz) == objs.size()) {
                            limit = (std::min<std::size_t>)(limit, static_cast<std::size_t>(*sz));
                            break;
                        }
                    }
                }
            }
            if (limit == 0) return {};
            if (objs.size() > limit) objs.resize(limit);
            return objs;
        }

        if (!innerColOff.has_value()) break;
        const auto nextObj = ReadOopField(curObj, *innerColOff);
        if (!nextObj.has_value() || *nextObj == 0 || *nextObj == curObj) break;
        curObj = *nextObj;
    }
    return {};
}

std::vector<JavaMethod> JvmRuntime::ReadDeclaredMethods(std::uintptr_t klassVa, bool includeBytecode) {
    if (const auto it = methodsCache_.find(klassVa); it != methodsCache_.end()) {
        if (!includeBytecode || methodsHaveBytecode_[klassVa]) {
            return it->second;
        }
    }

    std::vector<JavaMethod> out;
    if (L_.methodNameDecoderRva == 0 || L_.methodSigDecoderRva == 0 ||
        L_.methodConstMethod == 0 || L_.methodFlags == 0 || jvmBase_ == 0) {
        return out;
    }
    const auto poolOpt = GetConstantPool(klassVa);
    if (!poolOpt.has_value()) return out;
    const std::uintptr_t pool = *poolOpt;

    const auto ptrs = ReadClassMethodPtrs(klassVa);
    if (ptrs.empty()) {
        methodsCache_[klassVa] = out;
        methodsHaveBytecode_[klassVa] = includeBytecode;
        return out;
    }

    const LoadedClass* ownerCls = FindClassByKlassVa(klassVa);
    const std::string ownerName = ownerCls != nullptr ? ownerCls->internalName : ReadKlassName(klassVa);
    const std::uintptr_t nameDec = jvmBase_ + L_.methodNameDecoderRva;
    const std::uintptr_t sigDec = jvmBase_ + L_.methodSigDecoderRva;

    out.reserve(ptrs.size());
    for (std::uintptr_t m : ptrs) {
        if (m < 0x10000ULL) continue;
        const auto cmOpt = proc_.Read<std::uintptr_t>(m + L_.methodConstMethod, true);
        if (!cmOpt.has_value() || *cmOpt < 0x10000ULL) continue;
        const std::uintptr_t cm = *cmOpt;

        std::uint16_t cmFlags = 0;
        if (L_.cmFlags != 0) {
            cmFlags = proc_.Read<std::uint16_t>(cm + L_.cmFlags, true).value_or(0);
            if ((cmFlags & 0x0040U) != 0) continue;
        }

        const auto nIdxOpt = emu_.EmulateCall(nameDec, m, 15000);
        const auto sIdxOpt = emu_.EmulateCall(sigDec, m, 15000);
        if (!nIdxOpt.has_value() || !sIdxOpt.has_value()) continue;

        const auto nameStr = ReadPoolSymbol(pool, static_cast<std::uint16_t>(*nIdxOpt & 0xFFFFULL));
        const auto sigStr = ReadPoolSymbol(pool, static_cast<std::uint16_t>(*sIdxOpt & 0xFFFFULL));
        if (!nameStr.has_value() || !sigStr.has_value()) continue;

        JavaMethod jm{};
        jm.ownerKlassVa = klassVa;
        jm.ownerName = ownerName;
        jm.methodVa = m;
        jm.constMethodVa = cm;
        jm.poolVa = pool;
        jm.name = *nameStr;
        jm.descriptor = *sigStr;
        jm.flags = proc_.Read<std::uint16_t>(m + L_.methodFlags, true).value_or(0);
        jm.cmFlags = cmFlags;
        jm.sizeOfParameters = proc_.Read<std::uint16_t>(cm + L_.cmSizeOfParameters, true).value_or(0);
        if (L_.methodCode != 0) {
            jm.nmethodVa = proc_.Read<std::uintptr_t>(m + L_.methodCode, false).value_or(0);
        }
        if (L_.methodCompiledEntry != 0) {
            jm.fromCompiledEntry = proc_.Read<std::uintptr_t>(m + L_.methodCompiledEntry, false).value_or(0);
        }
        if (L_.methodInterpretedEntry != 0) {
            jm.fromInterpretedEntry = proc_.Read<std::uintptr_t>(m + L_.methodInterpretedEntry, false).value_or(0);
        }

        if (includeBytecode && !jm.IsNative() && !jm.IsAbstract() && L_.cmSizeWords != 0 && L_.cmCodeOffset != 0) {
            const auto wordsOpt = proc_.Read<std::uint32_t>(cm + L_.cmSizeWords, true);
            if (wordsOpt.has_value()) {
                const std::uintptr_t totalBytes = static_cast<std::uintptr_t>(*wordsOpt) * 8ULL;
                if (totalBytes > L_.cmCodeOffset && totalBytes <= 0x80000ULL) {
                    std::uintptr_t codeEnd = cm + totalBytes;
                    if (L_.cmFlags != 0 && (cmFlags & ~0x07FFU) == 0) {
                        std::uint32_t annCount = 0;
                        for (std::uint32_t b = 0x80U; b <= 0x400U; b <<= 1) {
                            if (cmFlags & b) ++annCount;
                        }
                        std::uintptr_t endPtr = cm + totalBytes - 8ULL * annCount;
                        auto walkU16 = [&](std::uintptr_t& ptr) -> std::optional<std::uint16_t> {
                            if (ptr < cm + L_.cmCodeOffset + 2) return std::nullopt;
                            ptr -= 2;
                            return proc_.Read<std::uint16_t>(ptr, true);
                        };
                        if (cmFlags & 0x10U) (void)walkU16(endPtr);
                        if (cmFlags & 0x20U) {
                            if (auto pc = walkU16(endPtr); pc.has_value() && *pc <= 255U && endPtr >= cm + L_.cmCodeOffset + 4ULL * *pc) {
                                endPtr -= 4ULL * *pc;
                            }
                        }
                        if (cmFlags & 0x02U) {
                            if (auto cc = walkU16(endPtr); cc.has_value() && *cc <= 255U && endPtr >= cm + L_.cmCodeOffset + 2ULL * *cc) {
                                endPtr -= 2ULL * *cc;
                            }
                        }
                        if (cmFlags & 0x08U) {
                            if (auto ec = walkU16(endPtr); ec.has_value() && *ec <= 256U && endPtr >= cm + L_.cmCodeOffset + 8ULL * *ec) {
                                const std::uintptr_t tblStart = endPtr - 8ULL * *ec;
                                for (std::uint16_t ei = 0; ei < *ec; ++ei) {
                                    std::uint16_t h[4]{};
                                    if (proc_.ReadCached(tblStart + 8ULL * ei, h, sizeof(h))) {
                                        jm.handlers.push_back(JavaExceptionHandler{ h[0], h[1], h[2], h[3] });
                                    }
                                }
                                endPtr = tblStart;
                            }
                        }
                        if (endPtr >= cm + L_.cmCodeOffset && endPtr <= cm + totalBytes) {
                            codeEnd = endPtr;
                        }
                    }

                    const std::size_t span = static_cast<std::size_t>(codeEnd - (cm + L_.cmCodeOffset));
                    jm.codeSpan = static_cast<std::uint32_t>(span);
                    if (span > 0 && span <= 0x40000ULL) {
                        jm.bytecodes.resize(span);
                        if (!proc_.ReadCached(cm + L_.cmCodeOffset, jm.bytecodes.data(), span)) {
                            jm.bytecodes.clear();
                        }
                    }
                }
            }
        }

        out.push_back(std::move(jm));
    }

    methodsCache_[klassVa] = out;
    methodsHaveBytecode_[klassVa] = includeBytecode;
    return out;
}

} // namespace szd
