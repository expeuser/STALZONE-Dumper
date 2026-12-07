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
    out << "  \"client_edition\": \"" << JsonEscape(map.clientEdition) << "\",\n";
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
                << ", \"uses_position_key\": " << (cc->usesPositionKey ? "true" : "false")
                << ", \"position_key_offset\": \"" << ToHexStr(cc->positionKeyOff) << "\""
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
    out << "Client Edition: " << map.clientEdition << "\n";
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

    if (!map.worldContainerDetails.empty()) {
        out << "\n[WORLD CONTAINERS (" << map.worldContainerDetails.size() << ")]\n";
        for (const auto& wcd : map.worldContainerDetails) {
            std::snprintf(line, sizeof(line), "  [%-8s] World.%-12s (+0x%X) -> %-24s arr=+0x%X(len=%u) size=+0x%X(live=%zu) keys=+0x%X\n",
                          wcd.role.c_str(), wcd.worldFieldName.c_str(), wcd.worldFieldOff,
                          wcd.containerClass.c_str(), wcd.arrayFieldOff, wcd.arrayLength,
                          wcd.sizeFieldOff, wcd.liveCount, wcd.keyArrayFieldOff);
            out << line;
        }
    }
    out << "\n[COORD CODECS & TELEMETRY]\n";
    for (const auto* cc : { &map.coordX, &map.coordY, &map.coordZ, &map.coordPrevX, &map.coordPrevY, &map.coordPrevZ }) {
        if (!cc->valid) continue;
        std::snprintf(line, sizeof(line), "  %-10s : ent=+0x%X inner=+0x%X viaHolder=%s posKey=%s(+0x%X) vm=%s sample=%.3f\n",
                      cc->axisName.c_str(), cc->entityFieldOff, cc->holderInnerOff,
                      cc->viaHolder ? "true" : "false", cc->usesPositionKey ? "true" : "false",
                      cc->positionKeyOff, cc->program.valid ? "yes" : "no", cc->sampleValue);
        out << line;
    }
    {
        auto emitRotLine = [&](const char* nm, const ResolvedFieldRef& rf, const RotChannelInfo& ch) {
            std::snprintf(line, sizeof(line), "  %-10s : ent=+0x%X inner=+0x%X holder=%s cipher=%s verified=%s progInsns=%zu\n",
                          nm, ch.viaHolder ? ch.holderFieldOffset : rf.offset,
                          ch.viaHolder ? ch.innerFieldOffset : 0U,
                          ch.viaHolder ? "true" : "false", ch.hasCipher ? "true" : "false",
                          ch.floatCodecVerified ? "true" : "false", ch.floatProgram.insns.size());
            out << line;
        };
        emitRotLine("Yaw", map.telemetry.yawField, map.telemetry.yawChan);
        emitRotLine("PrevYaw", map.telemetry.prevYawField, map.telemetry.prevYawChan);
        emitRotLine("Pitch", map.telemetry.pitchField, map.telemetry.pitchChan);
        emitRotLine("PrevPitch", map.telemetry.prevPitchField, map.telemetry.prevPitchChan);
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
        << "#include <cstddef>\n"
        << "#include <cstdint>\n\n";

    WriteSharedSdkBody(out, L, map);
    return true;
}

void SdkExporter::WriteSharedSdkBody(
    std::ostream& out,
    const JvmLayout& L,
    const StalzoneResolvedMap& map
) {
    out << "namespace sz_sdk {\n\n"
        << "inline constexpr std::uint32_t kUnsetOffset = 0xFFFFFFFFU;\n"
        << "inline constexpr const char* kClientEdition = \"" << JsonEscape(map.clientEdition) << "\";\n\n"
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
        out << "inline constexpr const char* " << id << "_owner  = \"" << JsonEscape(f.ownerClass) << "\";\n";
        out << "inline constexpr const char* " << id << "_name   = \"" << JsonEscape(f.viaHolder ? f.holderFieldName : f.name) << "\";\n";
        out << "inline constexpr const char* " << id << "_desc   = \"" << JsonEscape(f.descriptor) << "\";\n";
        out << "inline constexpr bool        " << id << "_static = " << (f.isStatic ? "true" : "false") << ";\n";
        if (f.viaHolder) {
            out << "inline constexpr const char* " << id << "_holder_class = \"" << JsonEscape(f.holderClass) << "\";\n";
            out << "inline constexpr const char* " << id << "_inner_name   = \"" << JsonEscape(f.innerFieldName) << "\";\n";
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

    // Postfix Stack Codec VM for complex obfuscated T m(T, int) transforms
    out << "namespace codec_vm {\n"
        << "enum class CodecOp : std::uint8_t {\n"
        << "    Value, Key, IConst, LConst,\n"
        << "    IAdd, ISub, IMul, IAnd, IOr, IXor, IShl, IShr, IUShr, INeg,\n"
        << "    LAdd, LSub, LMul, LAnd, LOr, LXor, LShl, LShr, LUShr, LNeg,\n"
        << "    I2L, L2I, I2B, I2C, I2S\n"
        << "};\n"
        << "struct CodecInsn { CodecOp op; std::int64_t operand; };\n"
        << "[[nodiscard]] inline std::uint64_t RunCodec(const CodecInsn* insns, std::size_t count, char type, std::uint64_t rawBits, std::int32_t keyVal) noexcept {\n"
        << "    if (!insns || count == 0) return rawBits;\n"
        << "    const bool narrow = (type == 'I' || type == 'F');\n"
        << "    auto widen = [](std::uint32_t u) noexcept -> std::uint64_t { return static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int32_t>(u))); };\n"
        << "    auto low32 = [](std::uint64_t s) noexcept -> std::uint32_t { return static_cast<std::uint32_t>(s); };\n"
        << "    std::uint64_t st[64]{};\n"
        << "    int sp = 0;\n"
        << "    for (std::size_t idx = 0; idx < count; ++idx) {\n"
        << "        const auto& ins = insns[idx];\n"
        << "        switch (ins.op) {\n"
        << "        case CodecOp::Value:  if (sp >= 64) return rawBits; st[sp++] = narrow ? widen(low32(rawBits)) : rawBits; break;\n"
        << "        case CodecOp::Key:    if (sp >= 64) return rawBits; st[sp++] = widen(static_cast<std::uint32_t>(keyVal)); break;\n"
        << "        case CodecOp::IConst:\n"
        << "        case CodecOp::LConst: if (sp >= 64) return rawBits; st[sp++] = static_cast<std::uint64_t>(ins.operand); break;\n"
        << "        case CodecOp::INeg:   if (sp < 1) return rawBits; st[sp - 1] = widen(0U - low32(st[sp - 1])); break;\n"
        << "        case CodecOp::LNeg:   if (sp < 1) return rawBits; st[sp - 1] = 0ULL - st[sp - 1]; break;\n"
        << "        case CodecOp::I2L:    if (sp < 1) return rawBits; break;\n"
        << "        case CodecOp::L2I:    if (sp < 1) return rawBits; st[sp - 1] = widen(low32(st[sp - 1])); break;\n"
        << "        case CodecOp::I2B:    if (sp < 1) return rawBits; st[sp - 1] = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int8_t>(st[sp - 1] & 0xFFU))); break;\n"
        << "        case CodecOp::I2C:    if (sp < 1) return rawBits; st[sp - 1] = st[sp - 1] & 0xFFFFULL; break;\n"
        << "        case CodecOp::I2S:    if (sp < 1) return rawBits; st[sp - 1] = static_cast<std::uint64_t>(static_cast<std::int64_t>(static_cast<std::int16_t>(st[sp - 1] & 0xFFFFU))); break;\n"
        << "        default: {\n"
        << "            if (sp < 2) return rawBits;\n"
        << "            const std::uint64_t b = st[--sp];\n"
        << "            const std::uint64_t a = st[sp - 1];\n"
        << "            const std::uint32_t ia = low32(a), ib = low32(b);\n"
        << "            switch (ins.op) {\n"
        << "            case CodecOp::IAdd:  st[sp - 1] = widen(ia + ib); break;\n"
        << "            case CodecOp::ISub:  st[sp - 1] = widen(ia - ib); break;\n"
        << "            case CodecOp::IMul:  st[sp - 1] = widen(ia * ib); break;\n"
        << "            case CodecOp::IAnd:  st[sp - 1] = widen(ia & ib); break;\n"
        << "            case CodecOp::IOr:   st[sp - 1] = widen(ia | ib); break;\n"
        << "            case CodecOp::IXor:  st[sp - 1] = widen(ia ^ ib); break;\n"
        << "            case CodecOp::IShl:  st[sp - 1] = widen(ia << (ib & 31U)); break;\n"
        << "            case CodecOp::IShr:  st[sp - 1] = widen(static_cast<std::uint32_t>(static_cast<std::int32_t>(ia) >> (ib & 31U))); break;\n"
        << "            case CodecOp::IUShr: st[sp - 1] = widen(ia >> (ib & 31U)); break;\n"
        << "            case CodecOp::LAdd:  st[sp - 1] = a + b; break;\n"
        << "            case CodecOp::LSub:  st[sp - 1] = a - b; break;\n"
        << "            case CodecOp::LMul:  st[sp - 1] = a * b; break;\n"
        << "            case CodecOp::LAnd:  st[sp - 1] = a & b; break;\n"
        << "            case CodecOp::LOr:   st[sp - 1] = a | b; break;\n"
        << "            case CodecOp::LXor:  st[sp - 1] = a ^ b; break;\n"
        << "            case CodecOp::LShl:  st[sp - 1] = a << (ib & 63U); break;\n"
        << "            case CodecOp::LShr:  st[sp - 1] = static_cast<std::uint64_t>(static_cast<std::int64_t>(a) >> (ib & 63U)); break;\n"
        << "            case CodecOp::LUShr: st[sp - 1] = a >> (ib & 63U); break;\n"
        << "            default: break;\n"
        << "            } break;\n"
        << "        } }\n"
        << "    }\n"
        << "    return (sp == 1) ? (narrow ? static_cast<std::uint64_t>(low32(st[0])) : st[0]) : rawBits;\n"
        << "}\n"
        << "} // namespace codec_vm\n\n";

    auto codecOpLit = [](CodecOp op) -> const char* {
        switch (op) {
        case CodecOp::Value:  return "codec_vm::CodecOp::Value";
        case CodecOp::Key:    return "codec_vm::CodecOp::Key";
        case CodecOp::IConst: return "codec_vm::CodecOp::IConst";
        case CodecOp::LConst: return "codec_vm::CodecOp::LConst";
        case CodecOp::IAdd:   return "codec_vm::CodecOp::IAdd";
        case CodecOp::ISub:   return "codec_vm::CodecOp::ISub";
        case CodecOp::IMul:   return "codec_vm::CodecOp::IMul";
        case CodecOp::IAnd:   return "codec_vm::CodecOp::IAnd";
        case CodecOp::IOr:    return "codec_vm::CodecOp::IOr";
        case CodecOp::IXor:   return "codec_vm::CodecOp::IXor";
        case CodecOp::IShl:   return "codec_vm::CodecOp::IShl";
        case CodecOp::IShr:   return "codec_vm::CodecOp::IShr";
        case CodecOp::IUShr:  return "codec_vm::CodecOp::IUShr";
        case CodecOp::INeg:   return "codec_vm::CodecOp::INeg";
        case CodecOp::LAdd:   return "codec_vm::CodecOp::LAdd";
        case CodecOp::LSub:   return "codec_vm::CodecOp::LSub";
        case CodecOp::LMul:   return "codec_vm::CodecOp::LMul";
        case CodecOp::LAnd:   return "codec_vm::CodecOp::LAnd";
        case CodecOp::LOr:    return "codec_vm::CodecOp::LOr";
        case CodecOp::LXor:   return "codec_vm::CodecOp::LXor";
        case CodecOp::LShl:   return "codec_vm::CodecOp::LShl";
        case CodecOp::LShr:   return "codec_vm::CodecOp::LShr";
        case CodecOp::LUShr:  return "codec_vm::CodecOp::LUShr";
        case CodecOp::LNeg:   return "codec_vm::CodecOp::LNeg";
        case CodecOp::I2L:    return "codec_vm::CodecOp::I2L";
        case CodecOp::L2I:    return "codec_vm::CodecOp::L2I";
        case CodecOp::I2B:    return "codec_vm::CodecOp::I2B";
        case CodecOp::I2C:    return "codec_vm::CodecOp::I2C";
        case CodecOp::I2S:    return "codec_vm::CodecOp::I2S";
        }
        return "codec_vm::CodecOp::Value";
    };
    auto emitProgArray = [&](const char* prefix, const CodecProgram& p) {
        out << "inline constexpr std::array<codec_vm::CodecInsn, " << p.insns.size() << "> k" << prefix << "Prog = {{\n";
        for (std::size_t idx = 0; idx < p.insns.size(); ++idx) {
            out << "    { " << codecOpLit(p.insns[idx].op) << ", " << p.insns[idx].operand << "LL }"
                << (idx + 1 < p.insns.size() ? "," : "") << "\n";
        }
        out << "}};\n";
    };

    // Inline Coordinate Codec Helpers
    out << "namespace codecs {\n";
    out << "inline constexpr bool kHasPositionKey = " << ((map.positionKeyField.offset != 0) ? "true" : "false") << ";\n";
    if (map.positionKeyField.offset != 0) {
        out << "inline constexpr std::uint32_t kPositionKeyOff = 0x" << std::hex << map.positionKeyField.offset << "U;\n" << std::dec;
    } else {
        out << "inline constexpr std::uint32_t kPositionKeyOff = kUnsetOffset;\n";
    }
    auto emitAxis = [&](const char* axName, const CoordAxisCodec& c) {
        out << "inline constexpr bool kHas" << axName << " = " << (c.valid ? "true" : "false") << ";\n";
        out << "inline constexpr bool k" << axName << "ViaHolder = " << (c.viaHolder ? "true" : "false") << ";\n";
        out << "inline constexpr bool k" << axName << "UsesPositionKey = " << (c.usesPositionKey ? "true" : "false") << ";\n";
        if (c.valid) {
            out << "inline constexpr std::uint32_t k" << axName << "EntityOff = 0x" << std::hex << c.entityFieldOff << "U;\n"
                << "inline constexpr std::uint32_t k" << axName << "InnerOff  = 0x" << c.holderInnerOff << "U;\n"
                << "inline constexpr std::uint32_t k" << axName << "Salt      = 0x" << c.keySalt << "U;\n" << std::dec;
            if (c.program.valid && !c.program.insns.empty()) {
                emitProgArray(axName, c.program);
            }
            out << "[[nodiscard]] inline double Decode" << axName << "(std::uint64_t rawBits, std::uint64_t positionKey = 0ULL) noexcept {\n";
            if (c.usesPositionKey) {
                out << "    std::uint64_t v = rawBits ^ positionKey;\n";
            } else {
                out << "    (void)positionKey;\n"
                    << "    std::uint64_t v = rawBits;\n";
            }
            if (c.program.valid && !c.program.insns.empty()) {
                out << "    v = codec_vm::RunCodec(k" << axName << "Prog.data(), k" << axName << "Prog.size(), 'D', v, 0);\n";
            } else {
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
            }
            out << "    return std::bit_cast<double>(v);\n"
                << "}\n";
        } else {
            out << "inline constexpr std::uint32_t k" << axName << "EntityOff = kUnsetOffset;\n"
                << "inline constexpr std::uint32_t k" << axName << "InnerOff  = kUnsetOffset;\n"
                << "inline constexpr std::uint32_t k" << axName << "Salt      = 0U;\n";
        }
    };
    emitAxis("PosX", map.coordX);
    emitAxis("PosY", map.coordY);
    emitAxis("PosZ", map.coordZ);
    emitAxis("PosPrevX", map.coordPrevX);
    emitAxis("PosPrevY", map.coordPrevY);
    emitAxis("PosPrevZ", map.coordPrevZ);
    out << "} // namespace codecs\n\n";

    // LivingBase / LivingEntity / EntityPlayer Telemetry
    out << "namespace telemetry {\n";
    out << "inline constexpr bool kPlayerNameViaHolder = " << (map.telemetry.playerNameViaHolder ? "true" : "false") << ";\n"
        << "inline constexpr std::uint32_t kPlayerNameHolderOff = 0x" << std::hex
        << (map.telemetry.playerNameHolderOff != 0 ? map.telemetry.playerNameHolderOff : 0U) << "U;\n"
        << "inline constexpr std::uint32_t kPlayerNameOff       = "
        << (map.telemetry.playerNameField.offset != 0 ? ("0x" + ToHexStr(map.telemetry.playerNameField.offset).substr(2) + "U") : "kUnsetOffset")
        << ";\n" << std::dec;
    out << "inline constexpr bool kHasHealthDataEntry = " << ((map.telemetry.healthDataField.offset != 0 && map.telemetry.dataEntryKlass != 0) ? "true" : "false") << ";\n"
        << "inline constexpr std::uint32_t kHealthDataFieldOff     = " << (map.telemetry.healthDataField.offset != 0 ? (std::string("0x") + ToHexStr(map.telemetry.healthDataField.offset).substr(2) + "U") : std::string("kUnsetOffset")) << ";\n"
        << "inline constexpr std::uint32_t kHealthDataTypeClassOff = " << (map.telemetry.dataEntryTypeClassOff != 0 ? (std::string("0x") + ToHexStr(map.telemetry.dataEntryTypeClassOff).substr(2) + "U") : std::string("kUnsetOffset")) << ";\n"
        << "inline constexpr std::uint32_t kHealthDataBaseValOff   = " << (map.telemetry.dataEntryBaseValOff != 0 ? (std::string("0x") + ToHexStr(map.telemetry.dataEntryBaseValOff).substr(2) + "U") : std::string("kUnsetOffset")) << ";\n"
        << "inline constexpr std::uint32_t kHealthDataCurValOff    = " << (map.telemetry.dataEntryCurValOff != 0 ? (std::string("0x") + ToHexStr(map.telemetry.dataEntryCurValOff).substr(2) + "U") : std::string("kUnsetOffset")) << ";\n"
        << "inline constexpr std::uint32_t kBoxedFloatValueOff     = " << (map.telemetry.boxedFloatValueOff != 0 ? (std::string("0x") + ToHexStr(map.telemetry.boxedFloatValueOff).substr(2) + "U") : std::string("kUnsetOffset")) << ";\n"
        << "inline constexpr std::uint32_t kHealthFallbackFloatOff = " << (map.telemetry.healthFallbackFloatField.offset != 0 ? (std::string("0x") + ToHexStr(map.telemetry.healthFallbackFloatField.offset).substr(2) + "U") : std::string("kUnsetOffset")) << ";\n";

    auto emitRot = [&](const char* rotName, const ResolvedFieldRef& ref, const RotChannelInfo& ch) {
        const std::uint32_t entOff = ch.viaHolder ? ch.holderFieldOffset : ref.offset;
        const std::uint32_t innOff = ch.viaHolder ? ch.innerFieldOffset : 0U;
        out << "inline constexpr bool k" << rotName << "ViaHolder          = " << (ch.viaHolder ? "true" : "false") << ";\n"
            << "inline constexpr bool k" << rotName << "HasCipher          = " << (ch.hasCipher ? "true" : "false") << ";\n"
            << "inline constexpr bool k" << rotName << "FloatCodecVerified = " << (ch.floatCodecVerified ? "true" : "false") << ";\n"
            << "inline constexpr std::uint32_t k" << rotName << "EntityOff = "
            << (entOff != 0 ? ("0x" + ToHexStr(entOff).substr(2) + "U") : "kUnsetOffset") << ";\n"
            << "inline constexpr std::uint32_t k" << rotName << "InnerOff  = "
            << (innOff != 0 ? ("0x" + ToHexStr(innOff).substr(2) + "U") : "kUnsetOffset") << ";\n"
            << "inline constexpr std::int32_t k" << rotName << "KeyArg     = " << ch.cipherKeyArg << ";\n";
        if (ch.hasCipher && ch.floatProgram.valid && !ch.floatProgram.insns.empty()) {
            emitProgArray(rotName, ch.floatProgram);
            out << "[[nodiscard]] inline float Decode" << rotName << "(std::uint32_t rawBits) noexcept {\n"
                << "    const std::uint32_t v = static_cast<std::uint32_t>(codec_vm::RunCodec(k"
                << rotName << "Prog.data(), k" << rotName << "Prog.size(), 'F', rawBits, k" << rotName << "KeyArg));\n"
                << "    return std::bit_cast<float>(v);\n"
                << "}\n";
        } else {
            out << "[[nodiscard]] inline float Decode" << rotName << "(std::uint32_t rawBits) noexcept {\n"
                << "    std::uint32_t v = rawBits;\n";
            if (ch.hasCipher && ch.floatCodecVerified) {
                for (const auto& op : ch.floatDecodeOps) {
                    const std::uint32_t imm = static_cast<std::uint32_t>(op.imm & 0xFFFFFFFFULL);
                    switch (op.kind) {
                    case AluOp::Kind::AddImm:
                        out << "    v += 0x" << std::hex << imm << "U;\n" << std::dec;
                        break;
                    case AluOp::Kind::SubImm:
                        out << "    v -= 0x" << std::hex << imm << "U;\n" << std::dec;
                        break;
                    case AluOp::Kind::XorImm:
                        out << "    v ^= 0x" << std::hex << imm << "U;\n" << std::dec;
                        break;
                    case AluOp::Kind::RolImm:
                        out << "    v = std::rotl(v, " << static_cast<unsigned>(imm & 31U) << ");\n";
                        break;
                    case AluOp::Kind::RorImm:
                        out << "    v = std::rotr(v, " << static_cast<unsigned>(imm & 31U) << ");\n";
                        break;
                    }
                }
            }
            out << "    return std::bit_cast<float>(v);\n"
                << "}\n";
        }
    };
    emitRot("Yaw", map.telemetry.yawField, map.telemetry.yawChan);
    emitRot("PrevYaw", map.telemetry.prevYawField, map.telemetry.prevYawChan);
    emitRot("Pitch", map.telemetry.pitchField, map.telemetry.pitchChan);
    emitRot("PrevPitch", map.telemetry.prevPitchField, map.telemetry.prevPitchChan);
    out << "} // namespace telemetry\n\n";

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
        << "    const char* role;\n"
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
        out << "    { \"" << JsonEscape(wc.role) << "\", \"" << JsonEscape(wc.worldFieldName) << "\", 0x" << std::hex << wc.worldFieldOff
            << "U, \"" << JsonEscape(wc.containerClass) << "\", 0x" << wc.arrayFieldOff
            << "U, 0x" << wc.sizeFieldOff << "U, 0x" << wc.keyArrayFieldOff << "U }" << std::dec
            << (i + 1 < map.worldContainerDetails.size() ? "," : "") << "\n";
    }
    out << "}};\n} // namespace world\n\n"
        << "} // namespace sz_sdk\n";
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
    const bool posOk = map.coordX.valid && map.coordY.valid && map.coordZ.valid &&
        (map.localPlayerObj != 0) &&
        resolver.DecodeEntityPosition(map.localPlayerObj, map, x, y, z) &&
        std::isfinite(x) && std::isfinite(y) && std::isfinite(z) &&
        (std::fabs(x) > 1e-6 || std::fabs(y) > 1e-6 || std::fabs(z) > 1e-6);
    {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "X=%.3f Y=%.3f Z=%.3f", x, y, z);
        check("LocalPlayer XYZ codec", posOk, buf);
    }

    std::string playerDispName = (map.localPlayerObj != 0)
        ? resolver.ReadEntityDisplayName(map.localPlayerObj, map)
        : std::string{};
    if (playerDispName.empty()) playerDispName = map.telemetry.localPlayerNameStr;
    std::string dummyTag;
    if (map.localPlayerObj != 0 && map.telemetry.entityConstTagField.offset != 0) {
        if (const auto cso = rt.ReadOopField(map.localPlayerObj, map.telemetry.entityConstTagField.offset); cso.has_value() && *cso != 0) {
            dummyTag = rt.ReadJavaString(*cso).value_or("");
        }
    }
    const bool nameOk = !playerDispName.empty() && playerDispName != dummyTag && map.telemetry.playerNameField.offset != 0;
    check("EntityPlayer display name", nameOk,
          nameOk ? ("\"" + playerDispName + "\"") : "unresolved_or_dummy");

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
    if (map.worldObj != 0) {
        std::uint32_t probeOff = 0;
        if (!map.worldContainerDetails.empty()) probeOff = map.worldContainerDetails.front().worldFieldOff;
        else if (!map.worldListFields.empty()) probeOff = map.worldListFields.front().offset;
        if (probeOff != 0) {
            if (auto lo = rt.ReadOopField(map.worldObj, probeOff); lo.has_value() && *lo != 0) {
                liveEnts = rt.ReadListObjects(*lo, 2048).size();
            }
        }
        if (liveEnts == 0 && !map.worldContainerDetails.empty()) {
            liveEnts = map.worldContainerDetails.front().liveCount;
        }
    }
    check("World entity list", map.worldObj != 0 && !map.worldContainerDetails.empty(),
          "entities=" + std::to_string(liveEnts));

    std::size_t classifiedMatrices = 0;
    for (const auto& m : map.staticMatrices) {
        if (m.columnMajorResolved && m.role != "Unordered") ++classifiedMatrices;
    }
    check("Matrix4f ColMajor layout",
          map.matrix4fColMajorOk && !map.staticMatrices.empty() && classifiedMatrices > 0,
          "active=" + std::to_string(map.staticMatrices.size()) +
          " classified=" + std::to_string(classifiedMatrices));
    check("Core SDK coverage", map.sdkClasses.size() >= 35 && map.sdkFields.size() >= 30 && map.sdkMethods.size() >= 35,
          std::to_string(map.sdkClasses.size()) + " cls / " +
          std::to_string(map.sdkMethods.size()) + " mth / " +
          std::to_string(map.sdkFields.size()) + " fld");

    {
        CodecProgram vmSelf{};
        vmSelf.valid = true;
        vmSelf.type = 'I';
        vmSelf.insns = {
            CodecInsn{ CodecOp::Value, 0 },
            CodecInsn{ CodecOp::Key, 0 },
            CodecInsn{ CodecOp::IXor, 0 },
            CodecInsn{ CodecOp::IConst, 5 },
            CodecInsn{ CodecOp::IAdd, 0 }
        };
        std::uint64_t vmOut = 0;
        const bool vmOk = EvalCodecProgram(vmSelf, 0x12345678ULL, 0x0F0F0F0F, vmOut) &&
                          (vmOut == ((0x12345678ULL ^ 0x0F0F0F0FULL) + 5ULL));
        int ciphered = 0, cipherOk = 0;
        for (const auto* ch : { &map.telemetry.yawChan, &map.telemetry.prevYawChan, &map.telemetry.pitchChan, &map.telemetry.prevPitchChan }) {
            if (ch->hasCipher) {
                ++ciphered;
                if (ch->floatCodecVerified || ch->getterCompiledEntry != 0) ++cipherOk;
            }
        }
        check("CodecVM & Rot ciphers", vmOk && (cipherOk == ciphered),
              "vm=" + std::string(vmOk ? "OK" : "FAIL") + " rot_ciphers=" + std::to_string(cipherOk) + "/" + std::to_string(ciphered));
    }

    std::printf("----------------------------------------------------------------\n");
    std::printf("  [VERIFY SUMMARY] %d / %d checks PASSED\n", passed, total);
    std::printf("================================================================\n");
    return passed == total;
}

} // namespace szd
