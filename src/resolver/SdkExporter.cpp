#include "resolver/SdkExporter.hpp"

#include "core/ProcessReader.hpp"

#include <Windows.h>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <set>
#include <unordered_map>

namespace szd {

namespace {

std::string JsonEscape(std::string_view s) {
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

std::string ToHexStr(std::uint64_t v) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(v));
    return buf;
}

std::string SanitizeCppIdent(std::string_view raw) {
    std::string out;
    out.reserve(raw.size() + 2);
    for (unsigned char c : raw) {
        if (std::isalnum(c)) out.push_back(static_cast<char>(c));
        else out.push_back('_');
    }
    if (out.empty() || std::isdigit(static_cast<unsigned char>(out.front()))) {
        out.insert(out.begin(), '_');
    }
    return out;
}

void WriteVariantsJson(std::ofstream& out, const std::vector<VariantCandidate>& vars, const char* indent) {
    if (vars.empty()) {
        out << "[]";
        return;
    }
    out << "[\n";
    for (std::size_t i = 0; i < vars.size(); ++i) {
        const auto& v = vars[i];
        out << indent << "  { \"symbol\": \"" << JsonEscape(v.symbolName)
            << "\", \"address\": \"" << ToHexStr(v.address)
            << "\", \"offset\": \"" << ToHexStr(v.offset)
            << "\", \"score\": " << v.score
            << ", \"source\": \"" << JsonEscape(v.source)
            << "\", \"evidence\": \"" << JsonEscape(v.evidence) << "\" }"
            << (i + 1 < vars.size() ? "," : "") << "\n";
    }
    out << indent << "]";
}

} // namespace

void SdkExporter::PrintSdkSummary(const StalzoneResolvedMap& map) {
    std::printf("\n---------------------- SDK HYBRID MAP (%zu classes / %zu methods / %zu fields) ----------------------\n",
        map.sdkClasses.size(), map.sdkMethods.size(), map.sdkFields.size());
    for (const auto& [role, cls] : map.sdkClasses) {
        std::printf("  [CLS] %-28s -> %-34s (conf=%d%%, %s, vars=%zu)\n",
            role.c_str(), cls.className.c_str(), cls.confidence, cls.source.c_str(), cls.variants.size());
    }
    for (const auto& [role, m] : map.sdkMethods) {
        std::printf("  [MTH] %-28s -> %s.%s%s (%s, flags=0x%X%s)\n",
            role.c_str(), m.ownerClass.c_str(), m.name.c_str(), m.descriptor.c_str(),
            m.source.c_str(), m.accessFlags, m.nmethodVa ? ", JIT" : "");
    }
    for (const auto& [role, f] : map.sdkFields) {
        if (f.viaHolder) {
            std::printf("  [FLD] %-28s -> %s.%s(+0x%X) -> %s(+0x%X) %s (%s)\n",
                role.c_str(), f.ownerClass.c_str(), f.holderFieldName.c_str(), f.holderFieldOffset,
                f.innerFieldName.c_str(), f.innerFieldOffset, f.descriptor.c_str(), f.source.c_str());
        } else {
            std::printf("  [FLD] %-28s -> %s.%s %s (+0x%X, %s, %s)\n",
                role.c_str(), f.ownerClass.c_str(), f.name.c_str(), f.descriptor.c_str(),
                f.offset, f.isStatic ? "static" : "inst", f.source.c_str());
        }
    }
    if (!map.dynamicClasses.empty()) {
        std::printf("  [DYN] Non-SystemClassLoader / Dynamic / Collected classes tracked: %zu\n", map.dynamicClasses.size());
    }
    std::printf("-------------------------------------------------------------------------------------------------------\n");
}

bool SdkExporter::WriteFullJsonReport(
    const std::string& path,
    const JvmLayout& L,
    const StalzoneResolvedMap& map
) {
    if (path.empty()) return false;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;

    out << "{\n";
    out << "  \"jvm_layout\": {\n";
    out << "    \"jvm_sha256\": \"" << JsonEscape(L.jvmSha256) << "\",\n";
    out << "    \"version\": " << L.version << ",\n";
    out << "    \"narrow_shift\": " << L.narrowShift << ",\n";
    out << "    \"klass_mirror\": \"" << ToHexStr(L.klassMirror) << "\",\n";
    out << "    \"klass_super\": \"" << ToHexStr(L.klassSuper) << "\",\n";
    out << "    \"klass_field_count\": \"" << ToHexStr(L.klassFieldCount) << "\",\n";
    out << "    \"klass_method_count\": \"" << ToHexStr(L.klassMethodCount) << "\",\n";
    out << "    \"cp_cache\": \"" << ToHexStr(L.cpCache) << "\",\n";
    out << "    \"cp_ref_map\": \"" << ToHexStr(L.cpRefMap) << "\",\n";
    out << "    \"slot_constant_pool\": " << L.slotConstantPool << ",\n";
    out << "    \"slot_field_array\": " << L.slotFieldArray << ",\n";
    out << "    \"slot_method_array\": " << L.slotMethodArray << ",\n";
    out << "    \"method_name_decoder_rva\": \"" << ToHexStr(L.methodNameDecoderRva) << "\",\n";
    out << "    \"method_sig_decoder_rva\": \"" << ToHexStr(L.methodSigDecoderRva) << "\",\n";
    out << "    \"method_const_method\": \"" << ToHexStr(L.methodConstMethod) << "\",\n";
    out << "    \"method_flags\": \"" << ToHexStr(L.methodFlags) << "\",\n";
    out << "    \"method_code\": \"" << ToHexStr(L.methodCode) << "\",\n";
    out << "    \"cm_size_of_parameters\": \"" << ToHexStr(L.cmSizeOfParameters) << "\",\n";
    out << "    \"cm_flags\": \"" << ToHexStr(L.cmFlags) << "\",\n";
    out << "    \"cm_code_offset\": \"" << ToHexStr(L.cmCodeOffset) << "\",\n";
    out << "    \"cp_utf8_tag\": " << L.cpUtf8Tag << "\n";
    out << "  },\n";

    out << "  \"string_decryptor\": {\n";
    out << "    \"class\": \"" << JsonEscape(map.anchors.decryptorClass) << "\",\n";
    out << "    \"field\": \"" << JsonEscape(map.anchors.decryptorField) << "\",\n";
    out << "    \"offset\": \"" << ToHexStr(map.anchors.decryptorFieldOff) << "\",\n";
    out << "    \"count\": " << map.anchors.stringTableSize << "\n";
    out << "  },\n";

    out << "  \"sdk_classes\": {\n";
    {
        std::size_t idx = 0;
        for (const auto& [role, cls] : map.sdkClasses) {
            out << "    \"" << JsonEscape(role) << "\": {\n";
            out << "      \"name\": \"" << JsonEscape(cls.className) << "\",\n";
            out << "      \"klass\": \"" << ToHexStr(cls.klassVa) << "\",\n";
            out << "      \"confidence\": " << cls.confidence << ",\n";
            out << "      \"source\": \"" << JsonEscape(cls.source) << "\",\n";
            out << "      \"evidence\": \"" << JsonEscape(cls.evidence) << "\",\n";
            out << "      \"variants\": ";
            WriteVariantsJson(out, cls.variants, "      ");
            out << "\n    }" << (++idx < map.sdkClasses.size() ? "," : "") << "\n";
        }
    }
    out << "  },\n";

    out << "  \"sdk_methods\": {\n";
    {
        std::size_t idx = 0;
        for (const auto& [role, m] : map.sdkMethods) {
            out << "    \"" << JsonEscape(role) << "\": {\n";
            out << "      \"owner\": \"" << JsonEscape(m.ownerClass) << "\",\n";
            out << "      \"name\": \"" << JsonEscape(m.name) << "\",\n";
            out << "      \"descriptor\": \"" << JsonEscape(m.descriptor) << "\",\n";
            out << "      \"access_flags\": \"" << ToHexStr(m.accessFlags) << "\",\n";
            out << "      \"method_va\": \"" << ToHexStr(m.methodVa) << "\",\n";
            out << "      \"nmethod_va\": \"" << ToHexStr(m.nmethodVa) << "\",\n";
            out << "      \"code_span\": " << m.codeSpan << ",\n";
            out << "      \"confidence\": " << m.confidence << ",\n";
            out << "      \"source\": \"" << JsonEscape(m.source) << "\",\n";
            out << "      \"evidence\": \"" << JsonEscape(m.evidence) << "\",\n";
            out << "      \"variants\": ";
            WriteVariantsJson(out, m.variants, "      ");
            out << "\n    }" << (++idx < map.sdkMethods.size() ? "," : "") << "\n";
        }
    }
    out << "  },\n";

    out << "  \"sdk_fields\": {\n";
    {
        std::size_t idx = 0;
        for (const auto& [role, f] : map.sdkFields) {
            out << "    \"" << JsonEscape(role) << "\": {\n";
            out << "      \"owner\": \"" << JsonEscape(f.ownerClass) << "\",\n";
            out << "      \"name\": \"" << JsonEscape(f.name) << "\",\n";
            out << "      \"descriptor\": \"" << JsonEscape(f.descriptor) << "\",\n";
            out << "      \"offset\": \"" << ToHexStr(f.offset) << "\",\n";
            out << "      \"static\": " << (f.isStatic ? "true" : "false") << ",\n";
            out << "      \"via_holder\": " << (f.viaHolder ? "true" : "false") << ",\n";
            if (f.viaHolder) {
                out << "      \"holder_class\": \"" << JsonEscape(f.holderClass) << "\",\n";
                out << "      \"holder_field\": \"" << JsonEscape(f.holderFieldName) << "\",\n";
                out << "      \"holder_offset\": \"" << ToHexStr(f.holderFieldOffset) << "\",\n";
                out << "      \"inner_field\": \"" << JsonEscape(f.innerFieldName) << "\",\n";
                out << "      \"inner_offset\": \"" << ToHexStr(f.innerFieldOffset) << "\",\n";
            }
            out << "      \"confidence\": " << f.confidence << ",\n";
            out << "      \"source\": \"" << JsonEscape(f.source) << "\",\n";
            out << "      \"evidence\": \"" << JsonEscape(f.evidence) << "\",\n";
            out << "      \"variants\": ";
            WriteVariantsJson(out, f.variants, "      ");
            out << "\n    }" << (++idx < map.sdkFields.size() ? "," : "") << "\n";
        }
    }
    out << "  },\n";

    out << "  \"entity_codecs\": [\n";
    {
        std::vector<const CoordAxisCodec*> codecs;
        for (const auto* cc : { &map.coordX, &map.coordY, &map.coordZ, &map.coordPrevX, &map.coordPrevY, &map.coordPrevZ }) {
            if (cc->valid) codecs.push_back(cc);
        }
        for (std::size_t i = 0; i < codecs.size(); ++i) {
            const auto* cc = codecs[i];
            out << "    { \"axis\": \"" << JsonEscape(cc->axisName) << "\", \"via_holder\": " << (cc->viaHolder ? "true" : "false")
                << ", \"entity_offset\": \"" << ToHexStr(cc->entityFieldOff)
                << "\", \"holder_inner_offset\": \"" << ToHexStr(cc->holderInnerOff)
                << "\", \"key_salt\": \"" << ToHexStr(cc->keySalt) << "\", \"alu_ops\": [";
            for (std::size_t j = 0; j < cc->decodeOps.size(); ++j) {
                const auto& op = cc->decodeOps[j];
                const char* kn = "xor";
                if (op.kind == AluOp::Kind::AddImm) kn = "add";
                else if (op.kind == AluOp::Kind::SubImm) kn = "sub";
                else if (op.kind == AluOp::Kind::RolImm) kn = "rol";
                else if (op.kind == AluOp::Kind::RorImm) kn = "ror";
                out << (j ? ", " : "") << "{ \"op\": \"" << kn << "\", \"imm\": \"" << ToHexStr(op.imm) << "\" }";
            }
            out << "] }" << (i + 1 < codecs.size() ? "," : "") << "\n";
        }
    }
    out << "  ],\n";

    out << "  \"static_matrices\": [\n";
    for (std::size_t i = 0; i < map.staticMatrices.size(); ++i) {
        const auto& m = map.staticMatrices[i];
        out << "    { \"role\": \"" << JsonEscape(m.role) << "\", \"owner\": \"" << JsonEscape(m.ownerClass)
            << "\", \"field\": \"" << JsonEscape(m.fieldName) << "\", \"offset\": \"" << ToHexStr(m.staticFieldOff)
            << "\", \"mirror_va\": \"" << ToHexStr(m.fieldOwnerMirrorVa) << "\" }"
            << (i + 1 < map.staticMatrices.size() ? "," : "") << "\n";
    }
    out << "  ],\n";

    out << "  \"dynamic_classes\": [\n";
    {
        const std::size_t limit = (std::min<std::size_t>)(map.dynamicClasses.size(), 500);
        for (std::size_t i = 0; i < limit; ++i) {
            const auto& d = map.dynamicClasses[i];
            out << "    { \"name\": \"" << JsonEscape(d.className) << "\", \"klass\": \"" << ToHexStr(d.klassVa)
                << "\", \"cld\": \"" << ToHexStr(d.loaderDataVa) << "\", \"collected_later\": "
                << (d.collectedLater ? "true" : "false") << " }" << (i + 1 < limit ? "," : "") << "\n";
        }
    }
    out << "  ]\n";
    out << "}\n";
    return true;
}

bool SdkExporter::WriteFullTextReport(
    const std::string& path,
    std::uint32_t pid,
    const std::string& processPath,
    const JvmLayout& L,
    const StalzoneResolvedMap& map,
    const JvmRuntime& rt
) {
    if (path.empty()) return false;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;

    char line[512]{};
    out << "====================================================================\n";
    out << "  STALZONE EXTERNAL HYBRID SDK & RUNTIME DUMP REPORT (sz_dumper)\n";
    out << "====================================================================\n";
    std::snprintf(line, sizeof(line), "PID           : %u\n", pid);
    out << line;
    out << "Process       : " << processPath << "\n";
    out << "jvm.dll SHA256: " << L.jvmSha256 << "\n";
    std::snprintf(line, sizeof(line), "Total Classes : %zu (Non-System/Dynamic: %zu)\n",
                  rt.Classes().size(), map.dynamicClasses.size());
    out << line;
    std::snprintf(line, sizeof(line), "Method Decoders: name RVA=0x%X, sig RVA=0x%X, CM=0x%X, flags=0x%X, params=0x%X, code=0x%X\n",
                  L.methodNameDecoderRva, L.methodSigDecoderRva, L.methodConstMethod, L.methodFlags,
                  L.cmSizeOfParameters, L.cmCodeOffset);
    out << line;
    out << "--------------------------------------------------------------------\n";
    out << "[RESOLVED SDK CLASSES (" << map.sdkClasses.size() << ")]\n";
    for (const auto& [role, cls] : map.sdkClasses) {
        std::snprintf(line, sizeof(line), "  %-28s -> %-36s klass=0x%llX conf=%d%% (%s) [%s]\n",
                      role.c_str(), cls.className.c_str(), static_cast<unsigned long long>(cls.klassVa),
                      cls.confidence, cls.source.c_str(), cls.evidence.c_str());
        out << line;
        if (cls.variants.size() > 1) {
            for (const auto& v : cls.variants) {
                std::snprintf(line, sizeof(line), "      variant: %-36s klass=0x%llX score=%d (%s)\n",
                              v.symbolName.c_str(), static_cast<unsigned long long>(v.address), v.score, v.evidence.c_str());
                out << line;
            }
        }
    }
    out << "\n[RESOLVED SDK METHODS (" << map.sdkMethods.size() << ")]\n";
    for (const auto& [role, m] : map.sdkMethods) {
        std::snprintf(line, sizeof(line), "  %-32s -> %s.%s%s (flags=0x%X method=0x%llX nmethod=0x%llX %s)\n",
                      role.c_str(), m.ownerClass.c_str(), m.name.c_str(), m.descriptor.c_str(),
                      m.accessFlags, static_cast<unsigned long long>(m.methodVa),
                      static_cast<unsigned long long>(m.nmethodVa), m.source.c_str());
        out << line;
    }
    out << "\n[RESOLVED SDK FIELDS (" << map.sdkFields.size() << ")]\n";
    for (const auto& [role, f] : map.sdkFields) {
        if (f.viaHolder) {
            std::snprintf(line, sizeof(line), "  %-28s -> %s.%s(+0x%X) -> %s.%s(+0x%X) %s (%s)\n",
                          role.c_str(), f.ownerClass.c_str(), f.holderFieldName.c_str(), f.holderFieldOffset,
                          f.holderClass.c_str(), f.innerFieldName.c_str(), f.innerFieldOffset,
                          f.descriptor.c_str(), f.source.c_str());
        } else {
            std::snprintf(line, sizeof(line), "  %-28s -> %s.%s (+0x%X, %s, %s, %s)\n",
                          role.c_str(), f.ownerClass.c_str(), f.name.c_str(), f.offset,
                          f.descriptor.c_str(), f.isStatic ? "static" : "inst", f.source.c_str());
        }
        out << line;
    }

    if (!map.staticMatrices.empty()) {
        out << "\n[STATIC MATRICES (" << map.staticMatrices.size() << ")]\n";
        for (const auto& m : map.staticMatrices) {
            std::snprintf(line, sizeof(line), "  %-20s %s.%s (+0x%X, mirror=0x%llX)\n",
                          m.role.c_str(), m.ownerClass.c_str(), m.fieldName.c_str(), m.staticFieldOff,
                          static_cast<unsigned long long>(m.fieldOwnerMirrorVa));
            out << line;
        }
    }
    if (!map.dynamicClasses.empty()) {
        out << "\n[NON-SYSTEM / DYNAMIC / COLLECTED CLASSES (" << map.dynamicClasses.size() << ")]\n";
        for (const auto& d : map.dynamicClasses) {
            std::snprintf(line, sizeof(line), "  klass=0x%llX  cld=0x%llX  %s%s\n",
                          static_cast<unsigned long long>(d.klassVa),
                          static_cast<unsigned long long>(d.loaderDataVa),
                          d.className.c_str(),
                          d.collectedLater ? " [newly-collected]" : "");
            out << line;
        }
    }
    return true;
}

bool SdkExporter::WriteCppSdkHeader(
    const std::string& path,
    const JvmLayout& L,
    const StalzoneResolvedMap& map
) {
    if (path.empty()) return false;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;

    out << "#pragma once\n\n"
        << "// Auto-generated by sz_dumper (zero-hardcode external STALZONE JVM SDK)\n"
        << "// Source jvm.dll SHA-256: " << L.jvmSha256 << "\n"
        << "// Do not assume offsets remain valid across different builds without re-dumping.\n\n"
        << "#include <array>\n"
        << "#include <bit>\n"
        << "#include <cstdint>\n\n"
        << "namespace sz_sdk {\n\n"
        << "inline constexpr std::uint32_t kUnsetOffset = 0xFFFFFFFFU;\n\n"
        << "namespace jvm {\n"
        << "inline constexpr std::uint32_t narrow_shift        = " << L.narrowShift << "U;\n"
        << "inline constexpr std::uint32_t klass_mirror        = 0x" << std::hex << L.klassMirror << "U;\n"
        << "inline constexpr std::uint32_t klass_super         = 0x" << L.klassSuper << "U;\n"
        << "inline constexpr std::uint32_t string_value        = 0x" << L.stringValue << "U;\n"
        << "inline constexpr std::uint32_t string_coder        = 0x" << L.stringCoder << "U;\n"
        << "inline constexpr std::uint32_t class_loader_scl    = 0x" << L.classLoaderScl << "U;\n"
        << std::dec << "} // namespace jvm\n\n";

    out << "namespace classes {\n";
    for (const auto& [role, cls] : map.sdkClasses) {
        out << "inline constexpr const char* " << SanitizeCppIdent(role)
            << " = \"" << JsonEscape(cls.className) << "\"; // conf=" << cls.confidence
            << "% (" << cls.source << ")\n";
    }
    out << "} // namespace classes\n\n";

    out << "namespace fields {\n";
    for (const auto& [role, f] : map.sdkFields) {
        const std::string id = SanitizeCppIdent(role);
        if (f.viaHolder) {
            out << "inline constexpr std::uint32_t " << id << "_holder_off = 0x" << std::hex << f.holderFieldOffset
                << "U; // " << f.ownerClass << "." << f.holderFieldName << " (" << f.source << ")\n";
            out << "inline constexpr std::uint32_t " << id << "_inner_off  = 0x" << f.innerFieldOffset
                << "U; // " << f.holderClass << "." << f.innerFieldName << " " << f.descriptor << "\n" << std::dec;
        } else {
            out << "inline constexpr std::uint32_t " << id << "_off = 0x" << std::hex << f.offset
                << "U; // " << f.ownerClass << "." << f.name << " " << f.descriptor
                << (f.isStatic ? " [static]" : " [inst]") << " (" << f.source << ")\n" << std::dec;
        }
    }
    out << "} // namespace fields\n\n";

    out << "namespace methods {\n";
    for (const auto& [role, m] : map.sdkMethods) {
        const std::string id = SanitizeCppIdent(role);
        out << "inline constexpr const char* " << id << "_name = \"" << JsonEscape(m.name) << "\";\n";
        out << "inline constexpr const char* " << id << "_desc = \"" << JsonEscape(m.descriptor) << "\";\n";
    }
    out << "} // namespace methods\n\n";

    // Inline Coordinate Codec Helpers
    out << "namespace codecs {\n";
    auto emitAxis = [&](const char* axName, const CoordAxisCodec& c) {
        out << "inline constexpr bool kHas" << axName << " = " << (c.valid ? "true" : "false") << ";\n";
        out << "inline constexpr bool k" << axName << "ViaHolder = " << (c.viaHolder ? "true" : "false") << ";\n";
        if (c.valid) {
            out << "inline constexpr std::uint32_t k" << axName << "EntityOff = 0x" << std::hex << c.entityFieldOff << "U;\n"
                << "inline constexpr std::uint32_t k" << axName << "InnerOff  = 0x" << c.holderInnerOff << "U;\n"
                << "inline constexpr std::uint32_t k" << axName << "Salt      = 0x" << c.keySalt << "U;\n" << std::dec;
            out << "[[nodiscard]] inline double Decode" << axName << "(std::uint64_t rawBits) noexcept {\n";
            if (!c.decodeOps.empty()) {
                out << "    std::uint64_t v = rawBits;\n";
                for (const auto& op : c.decodeOps) {
                    switch (op.kind) {
                    case AluOp::Kind::AddImm:
                        out << "    v += 0x" << std::hex << op.imm << "ULL;\n" << std::dec;
                        break;
                    case AluOp::Kind::SubImm:
                        out << "    v -= 0x" << std::hex << op.imm << "ULL;\n" << std::dec;
                        break;
                    case AluOp::Kind::XorImm:
                        out << "    v ^= 0x" << std::hex << op.imm << "ULL;\n" << std::dec;
                        break;
                    case AluOp::Kind::RolImm:
                        out << "    v = std::rotl(v, " << static_cast<unsigned>(op.imm & 63U) << ");\n";
                        break;
                    case AluOp::Kind::RorImm:
                        out << "    v = std::rotr(v, " << static_cast<unsigned>(op.imm & 63U) << ");\n";
                        break;
                    }
                }
                out << "    return std::bit_cast<double>(v);\n";
            } else {
                out << "    return std::bit_cast<double>(rawBits);\n";
            }
            out << "}\n";
        } else {
            out << "inline constexpr std::uint32_t k" << axName << "EntityOff = kUnsetOffset;\n"
                << "inline constexpr std::uint32_t k" << axName << "InnerOff  = kUnsetOffset;\n"
                << "inline constexpr std::uint32_t k" << axName << "Salt      = 0U;\n";
        }
    };
    emitAxis("PosX", map.coordX);
    emitAxis("PosY", map.coordY);
    emitAxis("PosZ", map.coordZ);
    emitAxis("PosPrevZ", map.coordPrevZ);
    out << "} // namespace codecs\n\n";

    // Column-Major Matrix4f Layout
    out << "namespace matrix {\n"
        << "inline constexpr bool kHasColMajorMatrix4f = " << (map.matrix4fColMajorOk ? "true" : "false") << ";\n"
        << "inline constexpr std::array<std::uint32_t, 16> kMatrix4fColMajorOffsets = { ";
    for (std::size_t i = 0; i < 16; ++i) {
        if (i != 0) out << ", ";
        if (map.matrix4fColMajorOk) out << "0x" << std::hex << map.matrix4fColMajorOffsets[i] << "U" << std::dec;
        else out << "kUnsetOffset";
    }
    out << " };\n} // namespace matrix\n\n";

    // Discovered World Container Offsets
    out << "namespace world {\n"
        << "struct WorldListLayout {\n"
        << "    const char* fieldName;\n"
        << "    std::uint32_t worldFieldOff;\n"
        << "    const char* containerClass;\n"
        << "    std::uint32_t arrayOff;\n"
        << "    std::uint32_t sizeOff;\n"
        << "    std::uint32_t keysOff;\n"
        << "};\n"
        << "inline constexpr std::array<WorldListLayout, " << map.worldContainerDetails.size() << "> kWorldLists = {{\n";
    for (std::size_t i = 0; i < map.worldContainerDetails.size(); ++i) {
        const auto& wc = map.worldContainerDetails[i];
        out << "    { \"" << JsonEscape(wc.worldFieldName) << "\", 0x" << std::hex << wc.worldFieldOff
            << "U, \"" << JsonEscape(wc.containerClass) << "\", 0x" << wc.arrayFieldOff
            << "U, 0x" << wc.sizeFieldOff << "U, 0x" << wc.keyArrayFieldOff << "U }" << std::dec
            << (i + 1 < map.worldContainerDetails.size() ? "," : "") << "\n";
    }
    out << "}};\n} // namespace world\n\n"
        << "} // namespace sz_sdk\n";
    return true;
}

std::size_t SdkExporter::RunLiveCollector(
    JvmRuntime& rt,
    std::uint32_t durationSeconds,
    const std::string& collectCachePath,
    StalzoneResolvedMap& ioMap,
    bool verbose
) {
    // Load previously collected dynamic class names from cache if present
    std::unordered_map<std::string, std::uintptr_t> historical;
    if (!collectCachePath.empty()) {
        std::ifstream in(collectCachePath);
        std::string line;
        while (in && std::getline(in, line)) {
            if (!line.empty() && line.front() != '#') {
                historical.emplace(line, 0);
            }
        }
    }

    std::size_t newInSession = 0;
    const std::uint64_t endTick = GetTickCount64() + static_cast<std::uint64_t>(durationSeconds) * 1000ULL;
    while (true) {
        std::vector<LoadedClass> newly;
        const std::size_t n = rt.RefreshClasses(&newly);
        if (n > 0) {
            newInSession += n;
            for (const auto& lc : newly) {
                historical[lc.internalName] = lc.klassVa;
                if (!lc.isBootstrap && !lc.isArray) {
                    ioMap.dynamicClasses.push_back(SdkDynamicClassRecord{
                        lc.internalName, lc.klassVa, lc.loaderDataVa, lc.isSystemLoader, !lc.isSystemLoader, true
                    });
                    if (verbose) {
                        std::printf("  [collect] + %s (klass=0x%llX, cld=0x%llX%s)\n",
                            lc.internalName.c_str(), static_cast<unsigned long long>(lc.klassVa),
                            static_cast<unsigned long long>(lc.loaderDataVa),
                            lc.isSystemLoader ? ", sys" : ", dynamic/temp");
                    }
                }
            }
        }
        if (GetTickCount64() >= endTick) break;
        Sleep(250);
    }

    // Merge all non-SystemClassLoader / dynamic classes & persist cache
    for (const auto& lc : rt.Classes()) {
        if (!lc.isBootstrap && !lc.isArray) {
            historical.try_emplace(lc.internalName, lc.klassVa);
        }
    }
    if (!collectCachePath.empty()) {
        std::ofstream out(collectCachePath, std::ios::trunc);
        if (out) {
            out << "# sz_dumper accumulated loaded/temporary classes\n";
            std::vector<std::string> sortedNames;
            sortedNames.reserve(historical.size());
            for (const auto& [nm, _] : historical) sortedNames.push_back(nm);
            std::sort(sortedNames.begin(), sortedNames.end());
            for (const auto& nm : sortedNames) out << nm << "\n";
        }
    }
    return newInSession;
}

bool SdkExporter::RunLiveVerification(
    JvmRuntime& rt,
    const StalzoneResolver& resolver,
    const StalzoneResolvedMap& map
) {
    const auto& L = rt.Layout();
    int total = 0;
    int passed = 0;
    auto check = [&](const char* label, bool ok, const std::string& detail) {
        ++total;
        if (ok) ++passed;
        std::printf("  [VERIFY] %-28s : %-4s (%s)\n", label, ok ? "PASS" : "FAIL", detail.c_str());
    };

    std::printf("\n==================== LIVE SDK VERIFICATION ====================\n");
    check("HotSpot decoders", L.methodNameDecoderRva != 0 && L.methodSigDecoderRva != 0,
          "name/sig RVA discovered");
    check("Minecraft instance", map.minecraftKlass != 0 && map.mcInstanceObj != 0,
          map.minecraftName);
    check("LocalPlayer object", map.localPlayerKlass != 0 && map.localPlayerObj != 0,
          map.localPlayerName);

    double x = 0, y = 0, z = 0;
    const bool posOk = (map.localPlayerObj != 0) &&
        resolver.DecodeEntityPosition(map.localPlayerObj, map, x, y, z) &&
        std::isfinite(x) && std::isfinite(y) && std::isfinite(z) &&
        (std::fabs(x) > 1e-6 || std::fabs(y) > 1e-6 || std::fabs(z) > 1e-6);
    {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "X=%.3f Y=%.3f Z=%.3f", x, y, z);
        check("LocalPlayer XYZ codec", posOk, buf);
    }

    float yaw = 0, pitch = 0;
    const bool rotOk = (map.localPlayerObj != 0) &&
        resolver.ReadEntityRotation(map.localPlayerObj, map, yaw, pitch) &&
        std::isfinite(yaw) && std::isfinite(pitch);
    {
        char buf[96];
        std::snprintf(buf, sizeof(buf), "Yaw=%.2f Pitch=%.2f", yaw, pitch);
        check("LivingBase yaw/pitch", rotOk, buf);
    }

    const auto hp = (map.localPlayerObj != 0) ? resolver.ReadEntityHealth(map.localPlayerObj, map) : std::nullopt;
    {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "HP=%.1f", hp.value_or(-1.0f));
        check("LivingEntity health", hp.has_value() && std::isfinite(*hp) && *hp >= 0.0f && *hp <= 100000.0f, buf);
    }

    std::size_t liveEnts = 0;
    if (map.worldObj != 0 && !map.worldListFields.empty()) {
        if (auto lo = rt.ReadOopField(map.worldObj, map.worldListFields.front().offset); lo.has_value() && *lo != 0) {
            liveEnts = rt.ReadListObjects(*lo, 2048).size();
        }
    }
    check("World entity list", map.worldObj != 0 && !map.worldContainerDetails.empty(),
          "entities=" + std::to_string(liveEnts));
    check("Matrix4f ColMajor layout", map.matrix4fColMajorOk && !map.staticMatrices.empty(),
          "active_matrices=" + std::to_string(map.staticMatrices.size()));
    check("Core SDK coverage", map.sdkClasses.size() >= 35 && map.sdkFields.size() >= 30 && map.sdkMethods.size() >= 35,
          std::to_string(map.sdkClasses.size()) + " cls / " +
          std::to_string(map.sdkMethods.size()) + " mth / " +
          std::to_string(map.sdkFields.size()) + " fld");

    std::printf("----------------------------------------------------------------\n");
    std::printf("  [VERIFY SUMMARY] %d / %d checks PASSED\n", passed, total);
    std::printf("================================================================\n");
    return passed == total;
}

} // namespace szd
