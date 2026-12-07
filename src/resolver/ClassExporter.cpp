#include "resolver/ClassExporter.hpp"
#include "resolver/SdkExporter.hpp"
#include "resolver/StaticAnalyzer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <unordered_map>
#include <unordered_set>

namespace szd {

namespace {

[[nodiscard]] bool ContainsCaseInsensitive(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty()) return true;
    auto toLower = [](unsigned char c) noexcept -> unsigned char {
        return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + 32) : c;
    };
    return std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
                       [&](char a, char b) noexcept {
                           return toLower(static_cast<unsigned char>(a)) ==
                                  toLower(static_cast<unsigned char>(b));
                       }) != hay.end();
}

[[nodiscard]] std::string EscapeJson(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else if (c == '\t') {
            out += "\\t";
        } else if (c < 0x20U) {
            char buf[8]{};
            std::snprintf(buf, sizeof(buf), "\\u%04x", c);
            out += buf;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

[[nodiscard]] std::string EscapeComment(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c < 0x20U) out.push_back(' ');
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

[[nodiscard]] std::string HexStr(std::uint64_t v) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(v));
    return buf;
}

[[nodiscard]] std::string SanitizeIdent(std::string_view raw) {
    std::string out;
    out.reserve(raw.size() + 2);
    for (unsigned char c : raw) {
        out.push_back(std::isalnum(c) ? static_cast<char>(c) : '_');
    }
    if (out.empty() || std::isdigit(static_cast<unsigned char>(out.front()))) {
        out.insert(out.begin(), '_');
    }
    return out;
}

[[nodiscard]] std::string DottedName(std::string_view internalName) {
    std::string out(internalName);
    std::replace(out.begin(), out.end(), '/', '.');
    return out;
}

[[nodiscard]] std::pair<std::string, std::string> SplitPackageAndSimple(std::string_view internalName) {
    const std::size_t slash = internalName.rfind('/');
    if (slash == std::string_view::npos) {
        return { {}, std::string(internalName) };
    }
    return { DottedName(internalName.substr(0, slash)), std::string(internalName.substr(slash + 1)) };
}

} // namespace

bool ClassExporter::IsLibraryClass(std::string_view internalName) noexcept {
    constexpr std::string_view kPrefixes[] = {
        "java/", "javax/", "sun/", "jdk/", "com/sun/", "com/oracle/",
        "org/ietf/", "org/omg/", "org/w3c/", "org/xml/", "org/jcp/",
        "org/lwjgl/", "io/netty/", "com/google/", "org/apache/", "it/unimi/",
        "kotlin/", "kotlinx/", "org/tinylog/", "org/bytedeco/", "com/fasterxml/",
        "org/jgrapht/", "org/jctools/", "org/whispersystems/", "net/objecthunter/",
        "com/vladsch/", "com/squarespace/", "khttp/", "imgui/", "org/slf4j/",
        "oshi/", "com/mojang/brigadier/"
    };
    if (internalName.empty() || internalName.front() == '[') return true;
    for (auto p : kPrefixes) {
        if (internalName.size() >= p.size() && internalName.substr(0, p.size()) == p) {
            return true;
        }
    }
    return false;
}

std::string ClassExporter::JvmDescriptorToJavaType(std::string_view desc) {
    if (desc.empty()) return "Object";
    std::size_t dims = 0;
    while (dims < desc.size() && desc[dims] == '[' && dims < 64) {
        ++dims;
    }
    if (dims >= desc.size()) return "Object";

    std::string base;
    const char c = desc[dims];
    switch (c) {
    case 'V': base = "void"; break;
    case 'Z': base = "boolean"; break;
    case 'B': base = "byte"; break;
    case 'C': base = "char"; break;
    case 'S': base = "short"; break;
    case 'I': base = "int"; break;
    case 'J': base = "long"; break;
    case 'F': base = "float"; break;
    case 'D': base = "double"; break;
    case 'L': {
        const std::size_t semi = desc.find(';', dims + 1);
        const std::string_view inner = (semi != std::string_view::npos)
            ? desc.substr(dims + 1, semi - (dims + 1))
            : desc.substr(dims + 1);
        base = DottedName(inner);
        if (base.rfind("java.lang.", 0) == 0 && base.find('.', 10) == std::string::npos) {
            base = base.substr(10);
        }
        break;
    }
    default:
        base = std::string(desc.substr(dims));
        break;
    }
    for (std::size_t d = 0; d < dims; ++d) {
        base += "[]";
    }
    return base;
}

std::string ClassExporter::FormatJavaModifiers(std::uint16_t flags, bool isMethod) {
    std::string out;
    auto add = [&](std::string_view kw) {
        if (!out.empty()) out.push_back(' ');
        out.append(kw);
    };
    if (flags & 0x0001U) add("public");
    else if (flags & 0x0002U) add("private");
    else if (flags & 0x0004U) add("protected");
    if (flags & 0x0008U) add("static");
    if (flags & 0x0010U) add("final");
    if (isMethod) {
        if (flags & 0x0020U) add("synchronized");
        if (flags & 0x0400U) add("abstract");
        if (flags & 0x0100U) add("native");
    } else {
        if (flags & 0x0040U) add("volatile");
        if (flags & 0x0080U) add("transient");
    }
    return out;
}

std::string ClassExporter::FormatMethodJavaSignature(
    std::string_view methodName,
    std::string_view descriptor,
    std::uint16_t flags
) {
    const std::string mods = FormatJavaModifiers(flags, true);
    const std::size_t lp = descriptor.find('(');
    const std::size_t rp = descriptor.find(')');
    if (lp == std::string_view::npos || rp == std::string_view::npos || rp <= lp) {
        return (mods.empty() ? std::string{} : mods + " ") + std::string(methodName) + "()";
    }

    const std::string retType = JvmDescriptorToJavaType(descriptor.substr(rp + 1));
    std::vector<std::string> params;
    std::size_t pos = lp + 1;
    while (pos < rp) {
        std::size_t start = pos;
        while (pos < rp && descriptor[pos] == '[') ++pos;
        if (pos >= rp) break;
        if (descriptor[pos] == 'L') {
            const std::size_t semi = descriptor.find(';', pos + 1);
            if (semi == std::string_view::npos || semi >= rp) break;
            pos = semi + 1;
        } else {
            ++pos;
        }
        params.push_back(JvmDescriptorToJavaType(descriptor.substr(start, pos - start)));
    }

    std::string out;
    if (!mods.empty()) out += mods + " ";
    if (methodName != "<init>" && methodName != "<clinit>") {
        out += retType + " ";
    }
    out += std::string(methodName) + "(";
    for (std::size_t i = 0; i < params.size(); ++i) {
        if (i != 0) out += ", ";
        out += params[i] + " arg" + std::to_string(i);
    }
    out += ")";
    return out;
}

std::string ClassExporter::SanitizeStubRelPath(std::string_view internalName) {
    std::string rel;
    rel.reserve(internalName.size() + 6);
    std::string segment;
    auto flushSegment = [&]() {
        if (segment.empty() || segment == "." || segment == "..") {
            segment.clear();
            return;
        }
        if (!rel.empty()) rel.push_back('/');
        rel.append(segment);
        segment.clear();
    };
    for (unsigned char c : internalName) {
        if (c == '/' || c == '\\') {
            flushSegment();
        } else if (c < 0x20U || c == '<' || c == '>' || c == ':' || c == '"' || c == '|' || c == '?' || c == '*') {
            segment.push_back('_');
        } else {
            segment.push_back(static_cast<char>(c));
        }
    }
    flushSegment();
    if (rel.empty()) rel = "_unnamed";
    return rel + ".java";
}

std::vector<DumpedClassRecord> ClassExporter::CollectClasses(
    JvmRuntime& rt,
    const StalzoneResolvedMap* resolvedMap,
    const ClassDumpOptions& opts
) {
    std::unordered_map<std::uintptr_t, std::string> klassToRole;
    std::unordered_map<std::string, std::string> memberToRole;
    if (resolvedMap != nullptr) {
        for (const auto& [role, entry] : resolvedMap->sdkClasses) {
            if (entry.klassVa != 0) {
                klassToRole[entry.klassVa] = role;
            }
        }
        for (const auto& [role, m] : resolvedMap->sdkMethods) {
            memberToRole[m.ownerClass + "." + m.name + m.descriptor] = role;
        }
        for (const auto& [role, f] : resolvedMap->sdkFields) {
            if (f.viaHolder) {
                memberToRole[f.ownerClass + "." + f.holderFieldName + ":L" + f.holderClass + ";"] = role + " [holder]";
                memberToRole[f.holderClass + "." + f.innerFieldName + ":" + f.descriptor] = role + " [inner]";
            } else {
                memberToRole[f.ownerClass + "." + f.name + ":" + f.descriptor] = role;
            }
        }
    }

    BytecodeDecoder decoder;
    bool decoderReady = false;
    if (opts.decodeMethods) {
        decoderReady = decoder.Calibrate(rt);
        if (decoderReady && resolvedMap != nullptr &&
            !resolvedMap->anchors.decryptorClass.empty() &&
            !resolvedMap->anchors.decryptorField.empty() &&
            !resolvedMap->stringTable.empty()) {
            decoder.SetStringDecryptor(
                resolvedMap->anchors.decryptorClass,
                resolvedMap->anchors.decryptorField,
                &resolvedMap->stringTable
            );
        }
    }

    std::vector<DumpedClassRecord> records;
    for (const auto& lc : rt.Classes()) {
        if (lc.isArray) continue;
        if (!opts.includeLibraries && (lc.isBootstrap || IsLibraryClass(lc.internalName))) {
            continue;
        }
        if (!ContainsCaseInsensitive(lc.internalName, opts.filterSubstr)) {
            continue;
        }

        DumpedClassRecord rec{};
        rec.internalName = lc.internalName;
        rec.klassVa = lc.klassVa;
        rec.loaderDataVa = lc.loaderDataVa;
        rec.isSystemLoader = lc.isSystemLoader;
        rec.isBootstrap = lc.isBootstrap;

        if (const auto rit = klassToRole.find(lc.klassVa); rit != klassToRole.end()) {
            rec.sdkRole = rit->second;
        }
        if (const std::uintptr_t superVa = rt.ReadSuperKlass(lc.klassVa); superVa != 0) {
            if (const auto* scls = rt.FindClassByKlassVa(superVa)) {
                rec.superName = scls->internalName;
            } else {
                rec.superName = rt.ReadKlassName(superVa);
            }
        }
        rec.fields = rt.ReadDeclaredFields(lc.klassVa);

        std::unordered_set<std::string> classStrSet;
        const ConstantPoolData* cp = decoderReady ? rt.ReadConstantPoolData(lc.klassVa) : nullptr;
        if (cp != nullptr) {
            for (const auto& [_, s] : cp->strings) {
                if (!s.empty() && classStrSet.insert(s).second) {
                    rec.decryptedStrings.push_back(s);
                }
            }
        }

        const auto rawMethods = rt.ReadDeclaredMethods(lc.klassVa, decoderReady);
        rec.methods.reserve(rawMethods.size());
        for (const auto& m : rawMethods) {
            DumpedMethodRecord dm{};
            dm.method = m;
            if (decoderReady && !m.bytecodes.empty()) {
                std::unordered_set<std::string> mStrSet;
                std::unordered_set<std::string> mRefSet;
                for (const auto& ins : decoder.Decode(m, cp)) {
                    if (!ins.stringVal.empty()) {
                        if (mStrSet.insert(ins.stringVal).second) {
                            dm.decryptedStrings.push_back(ins.stringVal);
                        }
                        if (classStrSet.insert(ins.stringVal).second) {
                            rec.decryptedStrings.push_back(ins.stringVal);
                        }
                    }
                    if (ins.memberRef.valid) {
                        const std::string key = ins.memberRef.isMethod
                            ? (ins.memberRef.owner + "." + ins.memberRef.name + ins.memberRef.descriptor)
                            : (ins.memberRef.owner + "." + ins.memberRef.name + ":" + ins.memberRef.descriptor);
                        std::string label = key;
                        if (const auto mit = memberToRole.find(key); mit != memberToRole.end()) {
                            label += " [@sdk " + mit->second + "]";
                        }
                        if (mRefSet.insert(label).second && dm.memberRefs.size() < 48) {
                            dm.memberRefs.push_back(std::move(label));
                        }
                    }
                }
            }
            rec.methods.push_back(std::move(dm));
        }

        records.push_back(std::move(rec));
    }

    std::sort(records.begin(), records.end(), [](const DumpedClassRecord& a, const DumpedClassRecord& b) {
        if (a.sdkRole.empty() != b.sdkRole.empty()) {
            return !a.sdkRole.empty();
        }
        return a.internalName < b.internalName;
    });
    return records;
}

bool ClassExporter::ExportAll(
    JvmRuntime& rt,
    const JvmLayout& layout,
    const StalzoneResolvedMap* resolvedMap,
    const ClassDumpOptions& opts,
    ClassDumpSummary& outSummary,
    bool verbose
) {
    outSummary = ClassDumpSummary{};
    outSummary.totalLoaded = rt.Classes().size();
    outSummary.outputDir = opts.outputDir;
    if (opts.outputDir.empty()) return false;

    std::error_code ec;
    const std::filesystem::path baseDir(opts.outputDir);
    std::filesystem::create_directories(baseDir, ec);
    if (ec) return false;

    std::unordered_map<std::string, std::string> memberToRole;
    if (resolvedMap != nullptr) {
        for (const auto& [role, m] : resolvedMap->sdkMethods) {
            memberToRole[m.ownerClass + "." + m.name + m.descriptor] = role;
        }
        for (const auto& [role, f] : resolvedMap->sdkFields) {
            if (f.viaHolder) {
                memberToRole[f.ownerClass + "." + f.holderFieldName + ":L" + f.holderClass + ";"] = role + " [holder]";
                memberToRole[f.holderClass + "." + f.innerFieldName + ":" + f.descriptor] = role + " [inner]";
            } else {
                memberToRole[f.ownerClass + "." + f.name + ":" + f.descriptor] = role;
            }
        }
    }

    const auto records = CollectClasses(rt, resolvedMap, opts);
    outSummary.dumpedClasses = records.size();
    for (const auto& r : records) {
        outSummary.totalFields += r.fields.size();
        outSummary.totalMethods += r.methods.size();
        outSummary.totalDecryptedStrings += r.decryptedStrings.size();
    }

    if (opts.writeIndex) {
        std::ofstream out(baseDir / "index.txt", std::ios::trunc);
        if (!out) return false;
        out << "# STALZONE Game Classes Index (sz_dumper)\n"
            << "# Total loaded JVM classes: " << rt.Classes().size()
            << " | Dumped classes: " << records.size()
            << " | Decrypted class strings: " << outSummary.totalDecryptedStrings << "\n"
            << "# Format: <klassVa> | <loader> | <sdkRole> | <fields>F/<methods>M | <className> extends <superName> | strings...\n\n";
        for (const auto& r : records) {
            const char* loaderTag = r.isSystemLoader ? "sys" : (r.isBootstrap ? "boot" : "dyn");
            out << HexStr(r.klassVa) << " | " << loaderTag << " | "
                << (r.sdkRole.empty() ? "-" : r.sdkRole) << " | "
                << r.fields.size() << "F/" << r.methods.size() << "M | "
                << r.internalName;
            if (!r.superName.empty() && r.superName != "java/lang/Object") {
                out << " extends " << r.superName;
            }
            if (!r.decryptedStrings.empty()) {
                out << " | [";
                const std::size_t preview = (std::min<std::size_t>)(r.decryptedStrings.size(), 5);
                for (std::size_t si = 0; si < preview; ++si) {
                    if (si != 0) out << ", ";
                    out << "\"" << EscapeComment(r.decryptedStrings[si].substr(0, 64)) << "\"";
                }
                if (r.decryptedStrings.size() > preview) {
                    out << ", ...+" << (r.decryptedStrings.size() - preview);
                }
                out << "]";
            }
            out << "\n";
        }
    }

    if (opts.writeJson) {
        std::ofstream out(baseDir / "classes.json", std::ios::trunc);
        if (!out) return false;
        out << "{\n"
            << "  \"total_loaded\": " << rt.Classes().size() << ",\n"
            << "  \"dumped_count\": " << records.size() << ",\n"
            << "  \"classes\": [\n";
        for (std::size_t ci = 0; ci < records.size(); ++ci) {
            const auto& r = records[ci];
            out << "    {\n"
                << "      \"name\": \"" << EscapeJson(r.internalName) << "\",\n"
                << "      \"super\": \"" << EscapeJson(r.superName) << "\",\n"
                << "      \"sdk_role\": \"" << EscapeJson(r.sdkRole) << "\",\n"
                << "      \"klass\": \"" << HexStr(r.klassVa) << "\",\n"
                << "      \"loader\": \"" << (r.isSystemLoader ? "sys" : (r.isBootstrap ? "boot" : "dyn")) << "\",\n"
                << "      \"decrypted_strings\": [";
            for (std::size_t si = 0; si < r.decryptedStrings.size(); ++si) {
                if (si != 0) out << ", ";
                out << "\"" << EscapeJson(r.decryptedStrings[si]) << "\"";
            }
            out << "],\n"
                << "      \"fields\": [\n";
            for (std::size_t fi = 0; fi < r.fields.size(); ++fi) {
                const auto& f = r.fields[fi];
                const std::string fKey = r.internalName + "." + f.name + ":" + f.descriptor;
                const auto fit = memberToRole.find(fKey);
                out << "        { \"name\": \"" << EscapeJson(f.name)
                    << "\", \"descriptor\": \"" << EscapeJson(f.descriptor)
                    << "\", \"flags\": \"" << HexStr(f.flags)
                    << "\", \"static\": " << (f.IsStatic() ? "true" : "false")
                    << ", \"offset\": \"" << HexStr(f.offset) << "\"";
                if (fit != memberToRole.end()) {
                    out << ", \"sdk_role\": \"" << EscapeJson(fit->second) << "\"";
                }
                out << " }" << (fi + 1 < r.fields.size() ? "," : "") << "\n";
            }
            out << "      ],\n"
                << "      \"methods\": [\n";
            for (std::size_t mi = 0; mi < r.methods.size(); ++mi) {
                const auto& dm = r.methods[mi];
                const auto& m = dm.method;
                const std::string mKey = r.internalName + "." + m.name + m.descriptor;
                const auto mit = memberToRole.find(mKey);
                out << "        { \"name\": \"" << EscapeJson(m.name)
                    << "\", \"descriptor\": \"" << EscapeJson(m.descriptor)
                    << "\", \"flags\": \"" << HexStr(m.flags)
                    << "\", \"static\": " << (m.IsStatic() ? "true" : "false")
                    << ", \"method_va\": \"" << HexStr(m.methodVa)
                    << "\", \"nmethod_va\": \"" << HexStr(m.nmethodVa) << "\"";
                if (mit != memberToRole.end()) {
                    out << ", \"sdk_role\": \"" << EscapeJson(mit->second) << "\"";
                }
                if (!dm.decryptedStrings.empty()) {
                    out << ", \"strings\": [";
                    for (std::size_t si = 0; si < dm.decryptedStrings.size(); ++si) {
                        if (si != 0) out << ", ";
                        out << "\"" << EscapeJson(dm.decryptedStrings[si]) << "\"";
                    }
                    out << "]";
                }
                if (!dm.memberRefs.empty()) {
                    out << ", \"refs\": [";
                    for (std::size_t ri = 0; ri < dm.memberRefs.size(); ++ri) {
                        if (ri != 0) out << ", ";
                        out << "\"" << EscapeJson(dm.memberRefs[ri]) << "\"";
                    }
                    out << "]";
                }
                out << " }" << (mi + 1 < r.methods.size() ? "," : "") << "\n";
            }
            out << "      ]\n"
                << "    }" << (ci + 1 < records.size() ? "," : "") << "\n";
        }
        out << "  ]\n}\n";
    }

    if (opts.writeStubs) {
        const std::filesystem::path stubsRoot = baseDir / "stubs";
        std::filesystem::create_directories(stubsRoot, ec);
        for (const auto& r : records) {
            const std::filesystem::path stubPath = stubsRoot / SanitizeStubRelPath(r.internalName);
            std::filesystem::create_directories(stubPath.parent_path(), ec);
            std::ofstream out(stubPath, std::ios::trunc);
            if (!out) continue;

            const auto [pkg, simple] = SplitPackageAndSimple(r.internalName);
            out << "// Auto-generated by sz_dumper (Game Class Dumper)\n"
                << "// Klass: " << HexStr(r.klassVa)
                << " | Loader: " << (r.isSystemLoader ? "System" : (r.isBootstrap ? "Bootstrap" : "Dynamic")) << "\n";
            if (!r.sdkRole.empty()) {
                out << "// @sdk " << r.sdkRole << "\n";
            }
            if (!r.decryptedStrings.empty()) {
                out << "// Decrypted strings (" << r.decryptedStrings.size() << "):\n";
                const std::size_t maxClsStr = (std::min<std::size_t>)(r.decryptedStrings.size(), 40);
                for (std::size_t si = 0; si < maxClsStr; ++si) {
                    out << "//   \"" << EscapeComment(r.decryptedStrings[si]) << "\"\n";
                }
                if (r.decryptedStrings.size() > maxClsStr) {
                    out << "//   ... (" << (r.decryptedStrings.size() - maxClsStr) << " more in classes.json)\n";
                }
            }
            if (!pkg.empty()) {
                out << "package " << pkg << ";\n\n";
            }
            out << "public class " << simple;
            if (!r.superName.empty() && r.superName != "java/lang/Object") {
                out << " extends " << DottedName(r.superName);
            }
            out << " {\n";

            if (!r.fields.empty()) {
                out << "    // Fields (" << r.fields.size() << ")\n";
                for (const auto& f : r.fields) {
                    const std::string mods = FormatJavaModifiers(f.flags, false);
                    const std::string fKey = r.internalName + "." + f.name + ":" + f.descriptor;
                    const auto fit = memberToRole.find(fKey);
                    out << "    ";
                    if (!mods.empty()) out << mods << " ";
                    out << JvmDescriptorToJavaType(f.descriptor) << " " << f.name
                        << "; // desc=" << f.descriptor << " offset=" << HexStr(f.offset);
                    if (fit != memberToRole.end()) {
                        out << " [@sdk " << fit->second << "]";
                    }
                    out << "\n";
                }
                out << "\n";
            }
            if (!r.methods.empty()) {
                out << "    // Methods (" << r.methods.size() << ")\n";
                for (const auto& dm : r.methods) {
                    const auto& m = dm.method;
                    const std::string mKey = r.internalName + "." + m.name + m.descriptor;
                    const auto mit = memberToRole.find(mKey);
                    out << "    " << FormatMethodJavaSignature(m.name, m.descriptor, m.flags)
                        << "; // desc=" << m.descriptor << " method=" << HexStr(m.methodVa);
                    if (m.nmethodVa != 0) {
                        out << " nmethod=" << HexStr(m.nmethodVa);
                    }
                    if (mit != memberToRole.end()) {
                        out << " [@sdk " << mit->second << "]";
                    }
                    out << "\n";
                    for (const auto& s : dm.decryptedStrings) {
                        out << "        // str: \"" << EscapeComment(s) << "\"\n";
                    }
                    for (const auto& ref : dm.memberRefs) {
                        out << "        // ref: " << EscapeComment(ref) << "\n";
                    }
                }
            }
            out << "}\n";
            ++outSummary.stubsWritten;
        }
    }

    if (opts.writeInternalHeader) {
        std::ofstream out(baseDir / "sz_internal_sdk.hpp", std::ios::trunc);
        if (!out) return false;
        out << "#pragma once\n\n"
            << "// Auto-generated by sz_dumper (All-in-One External + Internal/JNI STALZONE SDK)\n"
            << "// Source jvm.dll SHA-256: " << layout.jvmSha256 << "\n"
            << "// Dumped game classes: " << records.size() << " (with decrypted strings & full SDK resolvers)\n\n"
            << "#include <array>\n"
            << "#include <bit>\n"
            << "#include <cstddef>\n"
            << "#include <cstdint>\n\n";

        if (resolvedMap != nullptr) {
            SdkExporter::WriteSharedSdkBody(out, layout, *resolvedMap);
            out << "\n";
        }

        out << "namespace sz_internal {\n\n"
            << "struct ClassMeta {\n"
            << "    const char* name;\n"
            << "    const char* superName;\n"
            << "    const char* sdkRole;\n"
            << "    std::uintptr_t klassVa;\n"
            << "    std::uint32_t fieldCount;\n"
            << "    std::uint32_t methodCount;\n"
            << "};\n\n"
            << "struct FieldChainMeta {\n"
            << "    const char* owner;\n"
            << "    const char* name;\n"
            << "    const char* descriptor;\n"
            << "    bool isStatic;\n"
            << "    std::uint32_t offset;\n"
            << "    bool viaHolder;\n"
            << "    const char* holderClass;\n"
            << "    const char* innerName;\n"
            << "    const char* innerDescriptor;\n"
            << "    std::uint32_t innerOffset;\n"
            << "};\n\n"
            << "struct MethodMeta {\n"
            << "    const char* owner;\n"
            << "    const char* name;\n"
            << "    const char* descriptor;\n"
            << "    bool isStatic;\n"
            << "    std::uintptr_t methodVa;\n"
            << "    std::uintptr_t nmethodVa;\n"
            << "};\n\n";

        if (resolvedMap != nullptr && !resolvedMap->sdkClasses.empty()) {
            out << "namespace sdk_classes {\n";
            for (const auto& [role, cls] : resolvedMap->sdkClasses) {
                out << "inline constexpr const char* " << SanitizeIdent(role)
                    << " = \"" << EscapeJson(cls.className) << "\";\n";
            }
            out << "} // namespace sdk_classes\n\n";
        }
        if (resolvedMap != nullptr && !resolvedMap->sdkFields.empty()) {
            out << "namespace sdk_fields {\n";
            for (const auto& [role, f] : resolvedMap->sdkFields) {
                out << "inline constexpr FieldChainMeta " << SanitizeIdent(role) << " = { \""
                    << EscapeJson(f.ownerClass) << "\", \""
                    << EscapeJson(f.viaHolder ? f.holderFieldName : f.name) << "\", \""
                    << EscapeJson(f.viaHolder ? ("L" + f.holderClass + ";") : f.descriptor) << "\", "
                    << (f.isStatic ? "true" : "false") << ", 0x" << std::hex
                    << (f.viaHolder ? f.holderFieldOffset : f.offset) << "U, "
                    << (f.viaHolder ? "true" : "false") << ", \""
                    << EscapeJson(f.viaHolder ? f.holderClass : "") << "\", \""
                    << EscapeJson(f.viaHolder ? f.innerFieldName : "") << "\", \""
                    << EscapeJson(f.viaHolder ? f.descriptor : "") << "\", 0x"
                    << (f.viaHolder ? f.innerFieldOffset : 0U) << "U };\n" << std::dec;
            }
            out << "} // namespace sdk_fields\n\n";
        }
        if (resolvedMap != nullptr && !resolvedMap->sdkMethods.empty()) {
            out << "namespace sdk_methods {\n";
            for (const auto& [role, m] : resolvedMap->sdkMethods) {
                out << "inline constexpr MethodMeta " << SanitizeIdent(role) << " = { \""
                    << EscapeJson(m.ownerClass) << "\", \""
                    << EscapeJson(m.name) << "\", \""
                    << EscapeJson(m.descriptor) << "\", "
                    << ((m.accessFlags & 0x0008U) ? "true" : "false") << ", 0x" << std::hex
                    << m.methodVa << "ULL, 0x" << m.nmethodVa << "ULL };\n" << std::dec;
            }
            out << "} // namespace sdk_methods\n\n";
        }

        out << "inline constexpr std::array<ClassMeta, " << records.size() << "> kClasses = {{\n";
        for (std::size_t i = 0; i < records.size(); ++i) {
            const auto& r = records[i];
            out << "    { \"" << EscapeJson(r.internalName) << "\", \""
                << EscapeJson(r.superName) << "\", \""
                << EscapeJson(r.sdkRole) << "\", 0x" << std::hex << r.klassVa << "ULL, " << std::dec
                << r.fields.size() << "U, " << r.methods.size() << "U }"
                << (i + 1 < records.size() ? "," : "") << "\n";
        }
        out << "}};\n\n"
            << "#if defined(__has_include)\n"
            << "#if __has_include(<jni.h>)\n"
            << "} // namespace sz_internal\n"
            << "#include <jni.h>\n"
            << "namespace sz_internal::jni {\n"
            << "[[nodiscard]] inline jclass Find(JNIEnv* env, const char* name) noexcept {\n"
            << "    return (env && name) ? env->FindClass(name) : nullptr;\n"
            << "}\n"
            << "[[nodiscard]] inline jfieldID ResolveFieldId(JNIEnv* env, jclass cls, const char* name, const char* desc, bool isStatic) noexcept {\n"
            << "    if (!env || !cls || !name || !desc) return nullptr;\n"
            << "    return isStatic ? env->GetStaticFieldID(cls, name, desc) : env->GetFieldID(cls, name, desc);\n"
            << "}\n"
            << "[[nodiscard]] inline jmethodID ResolveMethod(JNIEnv* env, const MethodMeta& m) noexcept {\n"
            << "    if (!env) return nullptr;\n"
            << "    jclass cls = env->FindClass(m.owner);\n"
            << "    if (!cls) return nullptr;\n"
            << "    return m.isStatic ? env->GetStaticMethodID(cls, m.name, m.descriptor) : env->GetMethodID(cls, m.name, m.descriptor);\n"
            << "}\n"
            << "[[nodiscard]] inline jobject GetObjectField(JNIEnv* env, jobject obj, const FieldChainMeta& f) noexcept {\n"
            << "    if (!env) return nullptr;\n"
            << "    jclass cls = env->FindClass(f.owner);\n"
            << "    if (!cls) return nullptr;\n"
            << "    jfieldID fid = ResolveFieldId(env, cls, f.name, f.descriptor, f.isStatic);\n"
            << "    if (!fid) return nullptr;\n"
            << "    jobject cur = f.isStatic ? env->GetStaticObjectField(cls, fid) : (obj ? env->GetObjectField(obj, fid) : nullptr);\n"
            << "    if (!f.viaHolder || !cur) return cur;\n"
            << "    jclass hCls = env->FindClass(f.holderClass);\n"
            << "    if (!hCls) return nullptr;\n"
            << "    jfieldID innerFid = env->GetFieldID(hCls, f.innerName, f.innerDescriptor);\n"
            << "    return innerFid ? env->GetObjectField(cur, innerFid) : nullptr;\n"
            << "}\n"
            << "[[nodiscard]] inline jdouble GetRawDoubleField(JNIEnv* env, jobject obj, const FieldChainMeta& f, bool* ok = nullptr) noexcept {\n"
            << "    if (ok) *ok = false;\n"
            << "    if (!env || !obj) return 0.0;\n"
            << "    jclass cls = env->FindClass(f.owner);\n"
            << "    if (!cls) return 0.0;\n"
            << "    jfieldID fid = ResolveFieldId(env, cls, f.name, f.descriptor, f.isStatic);\n"
            << "    if (!fid) return 0.0;\n"
            << "    if (!f.viaHolder) {\n"
            << "        if (ok) *ok = true;\n"
            << "        return f.isStatic ? env->GetStaticDoubleField(cls, fid) : env->GetDoubleField(obj, fid);\n"
            << "    }\n"
            << "    jobject holder = f.isStatic ? env->GetStaticObjectField(cls, fid) : env->GetObjectField(obj, fid);\n"
            << "    if (!holder) return 0.0;\n"
            << "    jclass hCls = env->FindClass(f.holderClass);\n"
            << "    if (!hCls) return 0.0;\n"
            << "    jfieldID innerFid = env->GetFieldID(hCls, f.innerName, f.innerDescriptor);\n"
            << "    if (!innerFid) return 0.0;\n"
            << "    if (ok) *ok = true;\n"
            << "    return env->GetDoubleField(holder, innerFid);\n"
            << "}\n"
            << "[[nodiscard]] inline jfloat GetRawFloatField(JNIEnv* env, jobject obj, const FieldChainMeta& f, bool* ok = nullptr) noexcept {\n"
            << "    if (ok) *ok = false;\n"
            << "    if (!env || !obj) return 0.0f;\n"
            << "    jclass cls = env->FindClass(f.owner);\n"
            << "    if (!cls) return 0.0f;\n"
            << "    jfieldID fid = ResolveFieldId(env, cls, f.name, f.descriptor, f.isStatic);\n"
            << "    if (!fid) return 0.0f;\n"
            << "    if (!f.viaHolder) {\n"
            << "        if (ok) *ok = true;\n"
            << "        return f.isStatic ? env->GetStaticFloatField(cls, fid) : env->GetFloatField(obj, fid);\n"
            << "    }\n"
            << "    jobject holder = f.isStatic ? env->GetStaticObjectField(cls, fid) : env->GetObjectField(obj, fid);\n"
            << "    if (!holder) return 0.0f;\n"
            << "    jclass hCls = env->FindClass(f.holderClass);\n"
            << "    if (!hCls) return 0.0f;\n"
            << "    jfieldID innerFid = env->GetFieldID(hCls, f.innerName, f.innerDescriptor);\n"
            << "    if (!innerFid) return 0.0f;\n"
            << "    if (ok) *ok = true;\n"
            << "    return env->GetFloatField(holder, innerFid);\n"
            << "}\n"
            << "} // namespace sz_internal::jni\n"
            << "namespace sz_internal {\n"
            << "#endif\n"
            << "#endif\n"
            << "} // namespace sz_internal\n";
    }

    if (verbose) {
        std::printf("[classes-dump] Exported %zu classes (%zu fields, %zu methods, %zu decrypted strings, %zu stubs) -> %s\n",
                    outSummary.dumpedClasses, outSummary.totalFields, outSummary.totalMethods,
                    outSummary.totalDecryptedStrings, outSummary.stubsWritten, opts.outputDir.c_str());
    }
    return true;
}

} // namespace szd
