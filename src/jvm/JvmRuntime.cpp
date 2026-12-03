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

bool JvmRuntime::Initialize(std::string& outError) {
    classes_.clear();
    byName_.clear();
    byKlassVa_.clear();

    const auto jvmOpt = proc_.FindModule("jvm.dll");
    if (!jvmOpt.has_value() || jvmOpt->rdataStart == 0) {
        outError = "jvm.dll .rdata unavailable during JvmRuntime init.";
        return false;
    }

    // Find java.lang.ClassLoader mirror inside compressed class space
    std::uintptr_t clKlass = 0;
    const auto regions = proc_.QueryRegions(0, 1ULL << 35);
    for (std::size_t i = 0; i < regions.size() && clKlass == 0; ++i) {
        const auto& r = regions[i];
        if (r.type != MEM_PRIVATE || r.allocBase != r.base) continue;
        std::uintptr_t resEnd = r.End();
        std::size_t j = i + 1;
        while (j < regions.size() && regions[j].allocBase == r.allocBase) {
            resEnd = regions[j].End();
            ++j;
        }
        if ((resEnd - r.allocBase) != (1ULL << 30)) { i = j - 1; continue; }

        const auto& first = regions[i];
        if (first.IsCommittedReadable()) {
            const std::size_t readLen = (std::min<std::size_t>)(first.size, 1ULL << 20);
            std::vector<std::uint8_t> buf(readLen);
            if (proc_.ReadRaw(first.base, buf.data(), buf.size())) {
                for (std::size_t off = 0; off + L_.klassMirror + 8 <= buf.size(); off += 8) {
                    std::uint64_t vt = 0;
                    std::memcpy(&vt, buf.data() + off, 8);
                    if (vt < jvmOpt->rdataStart || vt >= jvmOpt->rdataEnd) continue;
                    std::int32_t lh = 0;
                    std::memcpy(&lh, buf.data() + off + 8, 4);
                    if (lh <= 0) continue;
                    std::uint64_t mirror = 0;
                    std::memcpy(&mirror, buf.data() + off + L_.klassMirror, 8);
                    if (mirror == 0 || (mirror & 7ULL) != 0 || mirror >= (1ULL << 35)) continue;
                    const auto back = proc_.Read<std::uint64_t>(mirror + L_.mirrorKlass, true);
                    if (!back.has_value() || *back != first.base + off) continue;
                    const auto nm = ReadMirrorName(static_cast<std::uintptr_t>(mirror));
                    if (nm.has_value() && *nm == "java.lang.ClassLoader") {
                        clKlass = first.base + off;
                        break;
                    }
                }
            }
        }
        i = j - 1;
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
    const std::uintptr_t cld = *cldOpt;
    const auto headOpt = proc_.Read<std::uintptr_t>(cld + L_.loaderDataClasses, false);
    if (!headOpt.has_value() || *headOpt == 0) {
        outError = "ClassLoaderData classes list head is null.";
        return false;
    }

    std::unordered_map<std::uintptr_t, std::string> names;
    std::unordered_map<std::uintptr_t, std::uintptr_t> arrElems;
    std::unordered_set<std::uintptr_t> seen;

    std::uintptr_t cur = *headOpt;
    while (cur != 0) {
        if (!seen.insert(cur).second) {
            outError = "Cycle detected in ClassLoaderData Klass list.";
            return false;
        }
        const auto lhOpt = proc_.Read<std::int32_t>(cur + 8, true);
        const auto ownerOpt = proc_.Read<std::uintptr_t>(cur + L_.klassLoaderData, true);
        const auto mirror = ReadMirrorVa(cur);
        const auto nextOpt = proc_.Read<std::uintptr_t>(cur + L_.klassNext, true);
        if (!lhOpt.has_value() || !ownerOpt.has_value() || *ownerOpt != cld || !nextOpt.has_value()) {
            break;
        }
        if (mirror != 0) {
            if (*lhOpt < 0) {
                const auto elem = proc_.Read<std::uintptr_t>(cur + L_.klassArrayElement, true);
                if (elem.has_value() && *elem != 0) arrElems.emplace(cur, *elem);
            } else {
                if (const auto nm = ReadMirrorName(mirror); nm.has_value()) {
                    names.emplace(cur, NormalizeSlashName(*nm));
                }
            }
        }
        cur = *nextOpt;
    }

    classes_.reserve(names.size() + arrElems.size());
    for (const auto& [kva, nm] : names) {
        const std::size_t idx = classes_.size();
        classes_.push_back(LoadedClass{ kva, nm, false });
        byName_[nm] = idx;
        byKlassVa_[kva] = idx;
    }
    for (const auto& [kva, elemInit] : arrElems) {
        std::uintptr_t e = elemInit;
        std::size_t dims = 1;
        while (dims < 32) {
            const auto it = arrElems.find(e);
            if (it == arrElems.end()) break;
            e = it->second;
            ++dims;
        }
        const auto nit = names.find(e);
        if (nit != names.end()) {
            std::string full(dims, '[');
            full.push_back('L');
            full.append(nit->second);
            full.push_back(';');
            const std::size_t idx = classes_.size();
            classes_.push_back(LoadedClass{ kva, full, true });
            byName_[full] = idx;
            byKlassVa_[kva] = idx;
        }
    }

    return !classes_.empty();
}

const LoadedClass* JvmRuntime::FindClass(std::string_view name) const noexcept {
    const std::string key = NormalizeSlashName(name);
    const auto it = byName_.find(key);
    return (it != byName_.end()) ? &classes_[it->second] : nullptr;
}

const LoadedClass* JvmRuntime::FindClassByKlassVa(std::uintptr_t klassVa) const noexcept {
    const auto it = byKlassVa_.find(klassVa);
    return (it != byKlassVa_.end()) ? &classes_[it->second] : nullptr;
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

std::optional<std::uintptr_t> JvmRuntime::GetConstantPool(std::uintptr_t klassVa) {
    if (const auto it = cpCache_.find(klassVa); it != cpCache_.end()) {
        return it->second;
    }
    const auto vtOpt = proc_.Read<std::uintptr_t>(klassVa, true);
    if (!vtOpt.has_value() || *vtOpt == 0) return std::nullopt;
    const auto entryOpt = proc_.Read<std::uintptr_t>(*vtOpt + 8ULL * L_.slotConstantPool, true);
    if (!entryOpt.has_value() || *entryOpt == 0) return std::nullopt;

    auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
        for (std::uint64_t val : regs) {
            if (val >= (1ULL << 35) && (val & 7ULL) == 0 && val != klassVa) {
                const auto holder = proc_.Read<std::uintptr_t>(static_cast<std::uintptr_t>(val) + L_.cpHolder, true);
                if (holder.has_value() && *holder == klassVa) {
                    return static_cast<std::uintptr_t>(val);
                }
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
    const std::uintptr_t csHi = L_.classSpaceStart + (1ULL << 30);

    auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
        for (std::uint64_t val : regs) {
            if (val == 0 || (val & 1ULL) != 0 || val < 0x10000ULL || (val >= csLo && val < csHi)) continue;
            std::array<std::uint8_t, 28> hdr{};
            if (!proc_.ReadCached(static_cast<std::uintptr_t>(val), hdr.data(), hdr.size())) continue;
            std::uint32_t length = 0;
            std::memcpy(&length, hdr.data(), 4);
            if (length < L_.fieldStride || length > 0x40000U) continue;
            std::uint16_t words[12]{};
            std::memcpy(words, hdr.data() + 4, 24);
            if (L_.fieldName >= 12 || L_.fieldSignature >= 12) continue;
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
        // Handle objects > 0x4000 bytes (rare, e.g. large arrays/classes) using high offset word if present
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
    return static_cast<std::uintptr_t>(*narrowOpt) << L_.narrowShift;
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
    const std::uintptr_t csHi = L_.classSpaceStart + (1ULL << 30);

    auto stop = [&](const Regs15& regs) -> std::optional<std::uintptr_t> {
        for (std::uint64_t val : regs) {
            if (val < (1ULL << 30) || (val & 7ULL) != 0 || val == klassVa || val == pool) continue;
            if (csLo != 0 && val >= csLo && val < csHi) continue;
            const auto cntOpt = proc_.Read<std::uint32_t>(static_cast<std::uintptr_t>(val), true);
            if (!cntOpt.has_value() || *cntOpt == 0 || *cntOpt > 2000U) continue;
            const auto m0 = proc_.Read<std::uintptr_t>(static_cast<std::uintptr_t>(val) + 8, true);
            if (!m0.has_value() || *m0 < (1ULL << 30) || (*m0 & 7ULL) != 0) continue;
            const auto cm0 = proc_.Read<std::uintptr_t>(*m0 + L_.methodConstMethod, true);
            if (!cm0.has_value() || *cm0 < (1ULL << 30) || (*cm0 & 7ULL) != 0) continue;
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
    }
    return out;
}

std::vector<std::vector<std::uint8_t>> JvmRuntime::ReadClassMethodBytecodes(std::uintptr_t klassVa) {
    std::vector<std::vector<std::uint8_t>> out;
    const auto methods = ReadClassMethodPtrs(klassVa);
    if (methods.empty()) return out;

    out.reserve(methods.size());
    for (std::uintptr_t m : methods) {
        if (m < (1ULL << 30)) continue;
        const auto cmOpt = proc_.Read<std::uintptr_t>(m + L_.methodConstMethod, true);
        if (!cmOpt.has_value() || *cmOpt < (1ULL << 30)) continue;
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

    if (cache >= (1ULL << 30)) {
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

    // Fallback for classes where the static field was never executed yet (q1 == 0) or unlinked (cache == 0):
    // Find Fieldref CP index via UTF8 -> Class / NameAndType -> Fieldref.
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

    if (cache >= (1ULL << 30)) {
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

    // Unlinked class: operand in ConstMethod is big-endian fieldRefCpIdx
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

std::vector<std::uintptr_t> JvmRuntime::ReadListObjects(std::uintptr_t listObjVa, std::size_t maxCount) {
    if (listObjVa == 0 || maxCount == 0) return {};

    // Unwrap wrapper collections (Collections.synchronizedList, unmodifiableList, CopyOnWriteArraySet, etc.)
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

} // namespace szd
