#include "jvm/JvmLayout.hpp"
#include "jvm/JvmLayoutInternal.hpp"
#include "common/JsonUtil.hpp"

#include <cstdio>
#include <fstream>
#include <unordered_map>

namespace szd {

bool SaveJvmLayoutCache(const std::string& path, const JvmLayout& L) {
    if (path.empty() || (L.jvmSha256.empty() && L.jvmPeId.empty())) return false;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;
    out << "{\n"
        << "  \"jvm_sha256\": \"" << EscapeJson(L.jvmSha256) << "\",\n"
        << "  \"jvm_pe_id\": \"" << EscapeJson(L.jvmPeId) << "\",\n"
        << "  \"version\": " << L.version << ",\n"
        << "  \"narrow_shift\": " << L.narrowShift << ",\n"
        << "  \"narrow_klass_base\": " << L.narrowKlassBase << ",\n"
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
        << "  \"class_space_start\": " << L.classSpaceStart << ",\n"
        << "  \"class_space_end\": " << L.classSpaceEnd << "\n"
        << "}\n";
    return out.good();
}

bool TryLoadJvmLayoutCache(
    const std::string& path,
    const std::string& expectedSha,
    const std::string& expectedPeId,
    JvmLayout& out
) {
    if (path.empty() || (expectedSha.empty() && expectedPeId.empty())) return false;
    std::ifstream in(path);
    if (!in) return false;
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());

    std::unordered_map<std::string, JsonFlatValue> fields;
    if (!ParseFlatJsonObject(content, fields)) return false;

    const std::string cachedSha = JsonGetString(fields, "jvm_sha256").value_or(std::string{});
    const std::string cachedPeId = JsonGetString(fields, "jvm_pe_id").value_or(std::string{});

    // Reject if both identifiers exist and either changed (e.g. updated jvm.dll).
    if (!expectedSha.empty() && !cachedSha.empty() && cachedSha != expectedSha) return false;
    if (!expectedPeId.empty() && !cachedPeId.empty() && cachedPeId != expectedPeId) return false;

    const bool shaMatch = !expectedSha.empty() && !cachedSha.empty() && (cachedSha == expectedSha);
    const bool peMatch = !expectedPeId.empty() && !cachedPeId.empty() && (cachedPeId == expectedPeId);
    if (!shaMatch && !peMatch) return false;

    out = JvmLayout{};
    out.jvmSha256 = !expectedSha.empty() ? expectedSha : cachedSha;
    out.jvmPeId = !expectedPeId.empty() ? expectedPeId : cachedPeId;

    bool ok = JsonGetU32(fields, "version", out.version) && out.version == 4 &&
        JsonGetU32(fields, "narrow_shift", out.narrowShift) &&
        JsonGetU32(fields, "klass_next", out.klassNext) &&
        JsonGetU32(fields, "klass_loader_data", out.klassLoaderData) &&
        JsonGetU32(fields, "klass_mirror", out.klassMirror) &&
        JsonGetU32(fields, "klass_super", out.klassSuper) &&
        JsonGetU32(fields, "klass_array_element", out.klassArrayElement) &&
        JsonGetU32(fields, "klass_field_count", out.klassFieldCount) &&
        JsonGetU32(fields, "klass_method_count", out.klassMethodCount) &&
        JsonGetU32(fields, "mirror_klass", out.mirrorKlass) &&
        JsonGetU32(fields, "mirror_name", out.mirrorName) &&
        JsonGetU32(fields, "mirror_class_loader", out.mirrorClassLoader) &&
        JsonGetU32(fields, "string_value", out.stringValue) &&
        JsonGetU32(fields, "string_coder", out.stringCoder) &&
        JsonGetU32(fields, "loader_data_classes", out.loaderDataClasses) &&
        JsonGetU32(fields, "class_loader_data", out.classLoaderData) &&
        JsonGetU32(fields, "class_loader_scl", out.classLoaderScl) &&
        JsonGetU32(fields, "cp_tags", out.cpTags) &&
        JsonGetU32(fields, "cp_holder", out.cpHolder) &&
        JsonGetU32(fields, "cp_symbols", out.cpSymbols) &&
        JsonGetU32(fields, "cp_cache", out.cpCache) &&
        JsonGetU32(fields, "cp_utf8_tag", out.cpUtf8Tag) &&
        JsonGetU32(fields, "symbol_header", out.symbolHeader) &&
        JsonGetU32(fields, "slot_constant_pool", out.slotConstantPool) &&
        JsonGetU32(fields, "slot_field_array", out.slotFieldArray) &&
        JsonGetU32(fields, "slot_method_array", out.slotMethodArray) &&
        JsonGetU32(fields, "method_name_decoder_rva", out.methodNameDecoderRva) &&
        JsonGetU32(fields, "method_sig_decoder_rva", out.methodSigDecoderRva) &&
        JsonGetU32(fields, "method_const_method", out.methodConstMethod) &&
        JsonGetU32(fields, "method_flags", out.methodFlags) &&
        JsonGetU32(fields, "cm_constants", out.cmConstants) &&
        JsonGetU32(fields, "cm_size_words", out.cmSizeWords) &&
        JsonGetU32(fields, "cm_size_of_parameters", out.cmSizeOfParameters) &&
        JsonGetU32(fields, "cm_code_offset", out.cmCodeOffset) &&
        JsonGetU32(fields, "field_stride", out.fieldStride) &&
        JsonGetU32(fields, "field_flags", out.fieldFlags) &&
        JsonGetU32(fields, "field_name", out.fieldName) &&
        JsonGetU32(fields, "field_signature", out.fieldSignature) &&
        JsonGetU32(fields, "field_offset", out.fieldOffset) &&
        JsonGetU32(fields, "field_initval", out.fieldInitval);

    (void)JsonGetU32(fields, "cp_ref_map", out.cpRefMap);
    (void)JsonGetU32(fields, "slot_klass_name", out.slotKlassName);
    (void)JsonGetU32(fields, "slot_method_print", out.slotMethodPrint);
    (void)JsonGetU32(fields, "method_i2i_entry", out.methodI2iEntry);
    (void)JsonGetU32(fields, "method_interpreted_entry", out.methodInterpretedEntry);
    (void)JsonGetU32(fields, "method_compiled_entry", out.methodCompiledEntry);
    (void)JsonGetU32(fields, "method_code", out.methodCode);
    (void)JsonGetU32(fields, "cm_flags", out.cmFlags);

    std::uint64_t u64 = 0;
    if (JsonGetU64(fields, "class_space_start", u64)) out.classSpaceStart = static_cast<std::uintptr_t>(u64);
    if (JsonGetU64(fields, "class_space_end", u64)) out.classSpaceEnd = static_cast<std::uintptr_t>(u64);
    if (JsonGetU64(fields, "narrow_klass_base", u64)) out.narrowKlassBase = static_cast<std::uintptr_t>(u64);
    return ok && out.IsComplete();
}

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
        if (TryLoadJvmLayoutCache(cachePath, sha, peId, cached)) {
            if (verbose) {
                std::printf("[LAYOUT] Loaded cached HotSpot layout for jvm.dll SHA-256=%s\n",
                            (!sha.empty() ? sha : peId).c_str());
            }
            if (cached.jvmPeId.empty() && !peId.empty()) {
                cached.jvmPeId = peId;
                (void)SaveJvmLayoutCache(cachePath, cached);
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

    jvm_detail::LayoutDiscovery disc(proc, emu, *jvmOpt, verbose);
    if (!disc.Run(outLayout, outError)) {
        return false;
    }
    if (allowCache && (!outLayout.jvmSha256.empty() || !outLayout.jvmPeId.empty())) {
        (void)SaveJvmLayoutCache(cachePath, outLayout);
    }
    return true;
}

void PrintJvmLayout(const JvmLayout& L) {
    std::printf(
        "  narrow_shift        = %u  narrow_base=0x%llX\n"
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
        L.narrowShift, static_cast<unsigned long long>(L.narrowKlassBase),
        L.klassNext, L.klassLoaderData, L.klassMirror, L.klassSuper, L.klassArrayElement,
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
