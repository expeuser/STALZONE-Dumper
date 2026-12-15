#include "native/NativeAnalyzer.hpp"
#include "common/CryptoUtil.hpp"
#include "common/JsonUtil.hpp"
#include "common/StringUtil.hpp"
#include "core/ProcessReader.hpp"

#include <Windows.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace szd {

namespace {

[[nodiscard]] bool IsPrintableAscii(std::uint8_t b) noexcept {
    return b >= 0x20U && b < 0x7FU;
}

[[nodiscard]] bool IsIdentifierOrPathChar(std::uint8_t b) noexcept {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
           b == '_' || b == '.' || b == ':' || b == '/' || b == '\\' || b == '-';
}

[[nodiscard]] std::string FormatGuid(const std::uint8_t bytes[16]) {
    std::uint32_t d1 = 0;
    std::uint16_t d2 = 0, d3 = 0;
    std::memcpy(&d1, bytes + 0, 4);
    std::memcpy(&d2, bytes + 4, 2);
    std::memcpy(&d3, bytes + 6, 2);
    char buf[64]{};
    std::snprintf(buf, sizeof(buf),
        "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        d1, d2, d3,
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
    return buf;
}

struct PeSliceView {
    std::uint32_t rva = 0;
    std::vector<std::uint8_t> bytes;
};

[[nodiscard]] std::size_t FindSubstrBytes(
    const std::vector<std::uint8_t>& hay,
    std::string_view needle,
    std::size_t startPos = 0
) noexcept {
    if (needle.empty() || startPos + needle.size() > hay.size()) return std::string::npos;
    const auto it = std::search(
        hay.begin() + static_cast<std::ptrdiff_t>(startPos),
        hay.end(),
        needle.begin(),
        needle.end()
    );
    if (it == hay.end()) return std::string::npos;
    return static_cast<std::size_t>(std::distance(hay.begin(), it));
}

[[nodiscard]] bool IsAsciiSpanClean(const std::uint8_t* data, std::size_t from, std::size_t to) noexcept {
    for (std::size_t i = from; i < to; ++i) {
        const std::uint8_t c = data[i];
        if (!(IsPrintableAscii(c) || c == '\n' || c == '\r' || c == '\t')) {
            return false;
        }
    }
    return true;
}

void ParsePdataBuffer(const std::vector<std::uint8_t>& pdata, std::vector<NativePdataFunction>& outFuncs) {
    outFuncs.clear();
    if (pdata.size() < 12) return;
    outFuncs.reserve(pdata.size() / 12);
    for (std::size_t i = 0; i + 12 <= pdata.size(); i += 12) {
        NativePdataFunction fn{};
        std::memcpy(&fn.beginRva, pdata.data() + i + 0, 4);
        std::memcpy(&fn.endRva, pdata.data() + i + 4, 4);
        std::memcpy(&fn.unwindRva, pdata.data() + i + 8, 4);
        if (fn.beginRva != 0 && fn.endRva > fn.beginRva) {
            outFuncs.push_back(fn);
        }
    }
    std::sort(outFuncs.begin(), outFuncs.end(), [](const NativePdataFunction& a, const NativePdataFunction& b) {
        return a.beginRva < b.beginRva;
    });
}

void ExtractCratePaths(const std::vector<std::uint8_t>& rdata, NativeAnalysisReport& rep) {
    std::set<std::string> uniqueFiles;
    std::size_t pos = 0;
    while (pos < rdata.size()) {
        const std::size_t hit = FindSubstrBytes(rdata, "crates", pos);
        if (hit == std::string::npos) break;
        pos = hit + 6;
        if (hit + 10 >= rdata.size()) break;
        const char sep = static_cast<char>(rdata[hit + 6]);
        if (sep != '\\' && sep != '/') continue;
        if (rdata[hit + 7] != 's' || rdata[hit + 8] != 'r' || rdata[hit + 9] != '-') continue;

        std::size_t end = hit + 10;
        while (end < rdata.size() && end - hit < 220 && IsIdentifierOrPathChar(rdata[end])) {
            ++end;
        }
        std::string path(reinterpret_cast<const char*>(rdata.data() + hit), end - hit);
        if (path.size() >= 14 && path.ends_with(".rs")) {
            std::replace(path.begin(), path.end(), '\\', '/');
            uniqueFiles.insert(path);
        }
    }

    std::map<std::string, NativeCrateSummary> byCrate;
    for (const auto& f : uniqueFiles) {
        rep.allCrateFiles.push_back(f);
        const std::size_t slash1 = f.find('/');
        const std::size_t slash2 = (slash1 != std::string::npos) ? f.find('/', slash1 + 1) : std::string::npos;
        const std::string crateName = (slash1 != std::string::npos && slash2 != std::string::npos)
            ? f.substr(slash1 + 1, slash2 - slash1 - 1)
            : std::string("sr-unknown");
        auto& summary = byCrate[crateName];
        summary.crateName = crateName;
        summary.fileCount++;
        if (summary.sampleFiles.size() < 8) {
            summary.sampleFiles.push_back(f);
        }
    }
    for (auto& [_, s] : byCrate) {
        rep.crates.push_back(std::move(s));
    }
    std::sort(rep.crates.begin(), rep.crates.end(), [](const NativeCrateSummary& a, const NativeCrateSummary& b) {
        if (a.fileCount != b.fileCount) return a.fileCount > b.fileCount;
        return a.crateName < b.crateName;
    });
}

void ExtractWgslUniforms(
    const std::vector<std::uint8_t>& rdata,
    std::uint32_t rdataRvaBase,
    NativeAnalysisReport& rep
) {
    std::set<std::string> seenBodies;
    std::size_t pos = 0;
    while (pos < rdata.size()) {
        const std::size_t hit = FindSubstrBytes(rdata, "struct Camera", pos);
        if (hit == std::string::npos) break;
        pos = hit + 13;

        std::size_t brace = hit + 13;
        while (brace < rdata.size() && brace - hit < 32 && rdata[brace] != '{') {
            if (!IsPrintableAscii(rdata[brace]) && rdata[brace] != '\n' && rdata[brace] != '\r') break;
            ++brace;
        }
        if (brace >= rdata.size() || rdata[brace] != '{') continue;

        std::size_t endBrace = brace + 1;
        while (endBrace < rdata.size() && endBrace - brace < 512 && rdata[endBrace] != '}') {
            if (!IsPrintableAscii(rdata[endBrace]) && rdata[endBrace] != '\n' && rdata[endBrace] != '\r' && rdata[endBrace] != '\t') {
                endBrace = rdata.size();
                break;
            }
            ++endBrace;
        }
        if (endBrace >= rdata.size() || rdata[endBrace] != '}') continue;

        std::string body(reinterpret_cast<const char*>(rdata.data() + hit), endBrace - hit + 1);
        if (!seenBodies.insert(body).second) continue;

        std::string binding;
        const std::size_t searchEnd = (std::min)(rdata.size(), endBrace + 256);
        const std::string tail(reinterpret_cast<const char*>(rdata.data() + endBrace + 1), searchEnd - (endBrace + 1));
        const std::size_t grpPos = tail.find("@group(");
        if (grpPos != std::string::npos) {
            const std::size_t semi = tail.find(';', grpPos);
            if (semi != std::string::npos && semi - grpPos < 120) {
                binding = std::string(TrimAscii(std::string_view(tail).substr(grpPos, semi - grpPos + 1)));
            }
        }
        rep.wgslUniforms.push_back(NativeWgslUniform{
            "Camera",
            std::move(body),
            std::move(binding),
            rdataRvaBase + static_cast<std::uint32_t>(hit)
        });
    }
}

void ExtractProtosAndCompiledBackends(const std::vector<std::uint8_t>& rdata, NativeAnalysisReport& rep) {
    auto hasPat = [&](std::string_view p) { return FindSubstrBytes(rdata, p) != std::string::npos; };

    if (hasPat("wgpu-hal") || hasPat("wgpu_hal") || hasPat("sr_render")) {
        if (hasPat("wgpu-hal\\src\\dx12") || hasPat("wgpu-hal/src/dx12") ||
            (hasPat("sr_render::gpu::") && hasPat("::dx12"))) {
            rep.compiledBackends.push_back("Dx12");
        }
        if ((hasPat("gpu-allocator") && hasPat("vulkan")) || hasPat("vkGetInstanceProcAddr")) {
            rep.compiledBackends.push_back("Vulkan");
        }
        if (hasPat("No OpenGL 3.3 context") || hasPat("wgpu-hal\\src\\gles") || hasPat("wgpu-hal/src/gles")) {
            rep.compiledBackends.push_back("Gl");
        }
    } else {
        if (hasPat("d3d12.dll") || hasPat("ID3D12Device")) rep.compiledBackends.push_back("Dx12");
        if (hasPat("vkGetInstanceProcAddr") || hasPat("vulkan-1.dll")) rep.compiledBackends.push_back("Vulkan");
        if (hasPat("wglCreateContext") || hasPat("glGetString")) rep.compiledBackends.push_back("Gl");
    }

    std::set<std::string> pktSet;
    std::set<std::string> statSet;
    std::set<std::string> strSet;

    // Scan exbo.* packet identifiers
    for (const char* prefix : { "exbo.network.packets.", "exbo.stalcraft." }) {
        std::size_t pos = 0;
        const std::size_t plen = std::strlen(prefix);
        while (pos < rdata.size()) {
            const std::size_t hit = FindSubstrBytes(rdata, prefix, pos);
            if (hit == std::string::npos) break;
            pos = hit + plen;
            std::size_t end = hit + plen;
            while (end < rdata.size() && end - hit < 160 && IsIdentifierOrPathChar(rdata[end])) {
                ++end;
            }
            std::string pkt(reinterpret_cast<const char*>(rdata.data() + hit), end - hit);
            if (pkt.size() > plen + 2) {
                pktSet.insert(pkt);
                strSet.insert(pkt);
            }
        }
    }

    // Scan Protos* identifiers
    {
        std::size_t pos = 0;
        while (pos < rdata.size()) {
            const std::size_t hit = FindSubstrBytes(rdata, "Protos", pos);
            if (hit == std::string::npos) break;
            pos = hit + 6;
            std::size_t start = hit;
            while (start > 0 && hit - start < 80 && IsIdentifierOrPathChar(rdata[start - 1])) {
                --start;
            }
            std::size_t end = hit + 6;
            while (end < rdata.size() && end - start < 140 && IsIdentifierOrPathChar(rdata[end])) {
                ++end;
            }
            std::string tok(reinterpret_cast<const char*>(rdata.data() + start), end - start);
            if (tok.size() >= 6) {
                if (tok.find("exbo.") == 0) pktSet.insert(tok);
                else statSet.insert(tok);
                strSet.insert(tok);
            }
        }
    }

    // Scan sr_client:: / sr_world:: / sr_render:: / sr_core:: symbols for --grep and sz_strings
    for (const char* nsPrefix : { "sr_client::", "sr_world::", "sr_render::", "sr_core::", "sr_anim::" }) {
        std::size_t pos = 0;
        const std::size_t nlen = std::strlen(nsPrefix);
        while (pos < rdata.size()) {
            const std::size_t hit = FindSubstrBytes(rdata, nsPrefix, pos);
            if (hit == std::string::npos) break;
            pos = hit + nlen;
            std::size_t end = hit + nlen;
            while (end < rdata.size() && end - hit < 160 &&
                   (IsIdentifierOrPathChar(rdata[end]) || rdata[end] == '{' || rdata[end] == '}')) {
                ++end;
            }
            std::string sym(reinterpret_cast<const char*>(rdata.data() + hit), end - hit);
            if (sym.size() > nlen + 1) {
                strSet.insert(sym);
            }
        }
    }

    // Extract Build string if present (e.g. "Build 0.1.0 ...")
    if (const std::size_t bpos = FindSubstrBytes(rdata, "Build 0."); bpos != std::string::npos) {
        std::size_t end = bpos;
        while (end < rdata.size() && end - bpos < 64 && IsPrintableAscii(rdata[end])) ++end;
        rep.buildVersion = std::string(reinterpret_cast<const char*>(rdata.data() + bpos), end - bpos);
    }

    // Detect client edition hints from backend URLs if not already set from path
    if (rep.render.clientEdition.empty()) {
        if (hasPat("backend.stalzone.net") || hasPat("stalzone.net")) {
            rep.render.clientEdition = "ru";
        }
    }

    rep.protosPackets.assign(pktSet.begin(), pktSet.end());
    rep.protosStats.assign(statSet.begin(), statSet.end());
    for (const auto& u : rep.wgslUniforms) {
        strSet.insert(u.body);
    }
    for (const auto& f : rep.allCrateFiles) {
        strSet.insert(f);
    }
    rep.interestingStrings.assign(strSet.begin(), strSet.end());
}

void ResolveKeyXrefs(
    const std::vector<std::uint8_t>& text,
    std::uint32_t textRva,
    const std::vector<std::uint8_t>& rdata,
    std::uint32_t rdataRva,
    std::uintptr_t imageBase,
    const std::vector<NativePdataFunction>& pdataFuncs,
    NativeAnalysisReport& rep
) {
    struct AnchorSpec {
        const char* roleKey;
        const char* needle;
        std::uint32_t backWindow;
    };
    static constexpr std::array<AnchorSpec, 11> kSpecs{{
        { "Protos.Transport",       "Using the Protos UDP transport",    128  },
        { "Protos.StreamStats",     "ProtosStreamStats",                 64   },
        { "Protos.PacketStats",     "PacketRoxyProtosStats",             64   },
        { "Renderer.Ready",         "Renderer ready in ",                256  },
        { "Render.CameraWgsl",      "struct Camera {",                   4096 },
        { "Render.Dx12Device",      "wgpu-hal\\src\\dx12\\device.rs",    128  },
        { "Render.VulkanMod",       "vkGetInstanceProcAddr",             128  },
        { "Render.OpenGLProbe",     "No OpenGL 3.3 context",             128  },
        { "World.WorldClient",      "sr_client::world::WorldClient",     64   },
        { "World.ActorAttribs",     "ActorAttribs initialized:",         256  },
        { "World.HealthBars",       "go_health_bars",                    64   }
    }};

    struct TargetRange {
        std::size_t specIdx = 0;
        std::uint32_t strRva = 0;
        std::uint32_t windowMinRva = 0;
        bool isSliceSlot = false;
    };

    std::vector<TargetRange> targets;
    std::unordered_map<std::uint64_t, std::size_t> vaToSpec;

    for (std::size_t i = 0; i < kSpecs.size(); ++i) {
        const std::size_t off = FindSubstrBytes(rdata, kSpecs[i].needle);
        if (off == std::string::npos) continue;
        const std::uint32_t strRva = rdataRva + static_cast<std::uint32_t>(off);

        // Compute clean printable ASCII prefix start within backWindow so we match Rust slice starts safely.
        std::size_t cleanBack = 0;
        const std::size_t maxBack = (std::min<std::size_t>)(off, kSpecs[i].backWindow);
        while (cleanBack < maxBack) {
            const std::uint8_t ch = rdata[off - cleanBack - 1];
            if (!(IsPrintableAscii(ch) || ch == '\n' || ch == '\r' || ch == '\t')) break;
            ++cleanBack;
        }
        const std::uint32_t minRva = strRva - static_cast<std::uint32_t>(cleanBack);
        targets.push_back(TargetRange{ i, strRva, minRva, false });

        if (imageBase != 0) {
            vaToSpec[static_cast<std::uint64_t>(imageBase) + strRva] = i;
        }
    }

    if (targets.empty()) return;

    // Level 2: find 64-bit pointer slots in .rdata pointing directly to target string VAs (Rust &str / fmt pieces).
    if (imageBase != 0 && rdata.size() >= 8) {
        for (std::size_t off = 0; off + 8 <= rdata.size(); off += 8) {
            std::uint64_t ptr = 0;
            std::memcpy(&ptr, rdata.data() + off, 8);
            const auto it = vaToSpec.find(ptr);
            if (it != vaToSpec.end()) {
                const std::uint32_t slotRva = rdataRva + static_cast<std::uint32_t>(off);
                targets.push_back(TargetRange{ it->second, slotRva, slotRva, true });
            }
        }
    }

    std::uint32_t globalMin = UINT32_MAX;
    std::uint32_t globalMax = 0;
    for (const auto& t : targets) {
        if (t.windowMinRva < globalMin) globalMin = t.windowMinRva;
        if (t.strRva > globalMax) globalMax = t.strRva;
    }

    if (text.size() < 7) return;

    struct BestHit {
        bool found = false;
        bool rexW = false;
        bool exact = false;
        bool viaSlice = false;
        std::uint32_t insnRva = 0;
        std::uint32_t targetRva = 0;
        std::uint32_t funcBegin = 0;
        std::uint32_t funcEnd = 0;
    };
    std::vector<BestHit> best(kSpecs.size());

    // Single linear scan over .text looking for RIP-relative LEA (0x8D) / MOV (0x8B)
    const std::size_t limit = text.size() - 6;
    for (std::size_t p = 0; p < limit; ++p) {
        const std::uint8_t op = text[p];
        if (op != 0x8DU && op != 0x8BU) continue;
        const std::uint8_t modrm = text[p + 1];
        if ((modrm & 0xC7U) != 0x05U) continue;
        const bool isRexW = (p > 0 && (text[p - 1] & 0xF8U) == 0x48U);

        std::int32_t disp = 0;
        std::memcpy(&disp, text.data() + p + 2, 4);
        const std::int64_t dst = static_cast<std::int64_t>(textRva) + static_cast<std::int64_t>(p) + 6 + disp;
        if (dst < static_cast<std::int64_t>(globalMin) || dst > static_cast<std::int64_t>(globalMax)) {
            continue;
        }
        const std::uint32_t dstRva = static_cast<std::uint32_t>(dst);

        for (const auto& t : targets) {
            if (dstRva < t.windowMinRva || dstRva > t.strRva) continue;
            const bool isExact = (dstRva == t.strRva);
            auto& cur = best[t.specIdx];
            const int newRank = (isRexW ? 4 : 0) + (isExact ? 2 : 0) + (!t.isSliceSlot ? 1 : 0);
            const int curRank = cur.found ? ((cur.rexW ? 4 : 0) + (cur.exact ? 2 : 0) + (!cur.viaSlice ? 1 : 0)) : -1;
            if (newRank <= curRank) continue;

            const std::uint32_t insnRva = textRva + static_cast<std::uint32_t>(p);
            const auto* fn = NativeAnalyzer::FindPdataFunction(pdataFuncs, insnRva);
            if (fn == nullptr && cur.found && cur.funcBegin != 0) continue;
            cur.found = true;
            cur.rexW = isRexW;
            cur.exact = isExact;
            cur.viaSlice = t.isSliceSlot;
            cur.insnRva = insnRva;
            cur.targetRva = t.strRva;
            if (fn != nullptr) {
                cur.funcBegin = fn->beginRva;
                cur.funcEnd = fn->endRva;
            }
        }
    }

    for (std::size_t i = 0; i < kSpecs.size(); ++i) {
        const std::size_t off = FindSubstrBytes(rdata, kSpecs[i].needle);
        if (off == std::string::npos) continue;
        const std::uint32_t strRva = rdataRva + static_cast<std::uint32_t>(off);

        NativeXrefAnchor anc{};
        anc.roleKey = kSpecs[i].roleKey;
        anc.anchorText = kSpecs[i].needle;
        anc.rdataRva = strRva;
        if (best[i].found) {
            anc.insnRva = best[i].insnRva;
            anc.funcBeginRva = best[i].funcBegin;
            anc.funcEndRva = best[i].funcEnd;
            anc.viaSliceTable = best[i].viaSlice;
            anc.evidence = best[i].viaSlice ? "rip-rel xref via .rdata slice descriptor"
                         : (best[i].exact ? "direct rip-rel xref" : "windowed rip-rel xref into literal block");
        } else {
            anc.evidence = ".rdata anchor present (no direct LEA/MOV xref found)";
        }
        rep.anchors.push_back(std::move(anc));
    }
}

void ParseDebugCodeViewFromBytes(
    const std::uint8_t* dbgBytes,
    std::size_t dbgSize,
    NativeAnalysisReport& rep
) {
    if (dbgBytes == nullptr || dbgSize < 24) return;
    if (std::memcmp(dbgBytes, "RSDS", 4) != 0) return;
    rep.pdbGuid = FormatGuid(dbgBytes + 4);
    std::memcpy(&rep.pdbAge, dbgBytes + 20, 4);
    std::size_t nameEnd = 24;
    while (nameEnd < dbgSize && dbgBytes[nameEnd] != 0 && nameEnd - 24 < 260) {
        ++nameEnd;
    }
    rep.pdbName.assign(reinterpret_cast<const char*>(dbgBytes + 24), nameEnd - 24);
}

} // namespace

const NativePdataFunction* NativeAnalyzer::FindPdataFunction(
    const std::vector<NativePdataFunction>& funcs,
    std::uint32_t rva
) noexcept {
    if (funcs.empty()) return nullptr;
    auto it = std::upper_bound(funcs.begin(), funcs.end(), rva,
        [](std::uint32_t key, const NativePdataFunction& f) { return key < f.beginRva; });
    if (it == funcs.begin()) return nullptr;
    --it;
    if (rva >= it->beginRva && rva < it->endRva) {
        return &(*it);
    }
    return nullptr;
}

bool NativeAnalyzer::AnalyzeLiveProcess(
    const ProcessReader& proc,
    NativeAnalysisReport& out,
    std::string& outError,
    bool scanTextXrefs
) {
    out = NativeAnalysisReport{};
    out.sourceMode = "live-memory";
    out.targetPath = proc.ProcessPath();

    const auto modules = proc.EnumerateModules();
    std::optional<RemoteModuleInfo> mainMod;
    if (!out.targetPath.empty()) {
        const std::string baseName = std::filesystem::path(out.targetPath).filename().string();
        if (!baseName.empty()) {
            mainMod = proc.FindModule(baseName);
        }
    }
    if (!mainMod.has_value()) {
        for (const auto& m : modules) {
            if (ToLowerAscii(m.name).ends_with(".exe")) {
                mainMod = proc.FindModule(m.name);
                if (mainMod.has_value()) break;
            }
        }
    }
    if (!mainMod.has_value() || mainMod->base == 0) {
        outError = "Failed to locate main executable module in target process.";
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    if (!proc.ReadRaw(mainMod->base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        outError = "Failed to read PE DOS header from target module (access may be blocked).";
        return false;
    }
    const std::uintptr_t ntVa = mainMod->base + static_cast<std::uintptr_t>(dos.e_lfanew);
    IMAGE_NT_HEADERS64 nt{};
    if (!proc.ReadRaw(ntVa, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) {
        outError = "Invalid PE NT64 header in target module.";
        return false;
    }

    out.imageBase = mainMod->base;
    out.sizeOfImage = nt.OptionalHeader.SizeOfImage;
    out.timeDateStamp = nt.FileHeader.TimeDateStamp;
    out.entryPointRva = nt.OptionalHeader.AddressOfEntryPoint;
    out.peSha256 = proc.ComputeModuleFileSha256(*mainMod);
    out.peFingerprint = proc.ComputeModulePeFingerprint(*mainMod);

    const WORD nSec = (std::min<WORD>)(nt.FileHeader.NumberOfSections, 64);
    const std::uintptr_t secVa = ntVa + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    std::vector<IMAGE_SECTION_HEADER> secs(nSec);
    if (nSec > 0 && !proc.ReadRaw(secVa, secs.data(), nSec * sizeof(IMAGE_SECTION_HEADER))) {
        outError = "Failed to read PE section table.";
        return false;
    }

    const IMAGE_SECTION_HEADER* textSec = nullptr;
    const IMAGE_SECTION_HEADER* rdataSec = nullptr;
    const IMAGE_SECTION_HEADER* pdataSec = nullptr;
    for (const auto& s : secs) {
        char sname[9]{};
        std::memcpy(sname, s.Name, 8);
        NativeSectionInfo ns{};
        ns.name = sname;
        ns.virtualAddress = s.VirtualAddress;
        ns.virtualSize = s.Misc.VirtualSize;
        ns.pointerToRawData = s.PointerToRawData;
        ns.sizeOfRawData = s.SizeOfRawData;
        ns.characteristics = s.Characteristics;
        out.sections.push_back(std::move(ns));
    }
    for (std::size_t i = 0; i < out.sections.size(); ++i) {
        if (out.sections[i].name == ".text") textSec = &secs[i];
        else if (out.sections[i].name == ".rdata") rdataSec = &secs[i];
        else if (out.sections[i].name == ".pdata") pdataSec = &secs[i];
    }

    // Read Debug Directory (PDB RSDS)
    const auto& dbgDirEntry = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (dbgDirEntry.VirtualAddress != 0 && dbgDirEntry.Size >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
        const std::size_t count = (std::min<std::size_t>)(dbgDirEntry.Size / sizeof(IMAGE_DEBUG_DIRECTORY), 16);
        std::vector<IMAGE_DEBUG_DIRECTORY> dirs(count);
        if (proc.ReadCached(mainMod->base + dbgDirEntry.VirtualAddress, dirs.data(), count * sizeof(IMAGE_DEBUG_DIRECTORY))) {
            for (const auto& d : dirs) {
                if (d.Type == IMAGE_DEBUG_TYPE_CODEVIEW && d.AddressOfRawData != 0 &&
                    d.SizeOfData >= 24 && d.SizeOfData <= 1024) {
                    std::vector<std::uint8_t> cv(d.SizeOfData);
                    if (proc.ReadCached(mainMod->base + d.AddressOfRawData, cv.data(), cv.size())) {
                        ParseDebugCodeViewFromBytes(cv.data(), cv.size(), out);
                        break;
                    }
                }
            }
        }
    }

    auto readSectionBytes = [&](const IMAGE_SECTION_HEADER* sec, std::size_t maxCap) -> std::vector<std::uint8_t> {
        if (sec == nullptr || sec->Misc.VirtualSize == 0) return {};
        const std::size_t sz = (std::min<std::size_t>)(sec->Misc.VirtualSize, maxCap);
        std::vector<std::uint8_t> buf(sz);
        // Chunked cached read (with scatter prefetch in DMA mode) tolerating guard/unmapped tail pages.
        constexpr std::size_t kChunk = 2ULL * 1024ULL * 1024ULL;
        for (std::size_t off = 0; off < sz; off += kChunk) {
            const std::size_t take = (std::min)(sz - off, kChunk);
            const std::uintptr_t va = mainMod->base + sec->VirtualAddress + off;
            proc.PrefetchRange(va, take);
            if (!proc.ReadCached(va, buf.data() + off, take)) {
                // Fallback page-by-page so a single missing page does not discard the whole section.
                for (std::size_t po = 0; po < take; po += 4096) {
                    const std::size_t pTake = (std::min<std::size_t>)(4096, take - po);
                    (void)proc.ReadCached(va + po, buf.data() + off + po, pTake);
                }
            }
        }
        return buf;
    };

    const std::vector<std::uint8_t> rdata = readSectionBytes(rdataSec, 32ULL * 1024ULL * 1024ULL);
    const std::vector<std::uint8_t> pdata = readSectionBytes(pdataSec, 8ULL * 1024ULL * 1024ULL);
    if (!pdata.empty()) {
        ParsePdataBuffer(pdata, out.pdataFunctions);
        out.pdataFunctionCount = out.pdataFunctions.size();
    }

    out.render = DetectLiveEngineAndRender(proc);

    if (!rdata.empty() && rdataSec != nullptr) {
        ExtractCratePaths(rdata, out);
        ExtractWgslUniforms(rdata, rdataSec->VirtualAddress, out);
        ExtractProtosAndCompiledBackends(rdata, out);
    }

    // Re-classify with compiledBackends filled
    out.render = DetectLiveEngineAndRender(proc, out.compiledBackends);

    if (scanTextXrefs && textSec != nullptr && rdataSec != nullptr && !rdata.empty()) {
        const std::vector<std::uint8_t> text = readSectionBytes(textSec, 96ULL * 1024ULL * 1024ULL);
        if (!text.empty()) {
            ResolveKeyXrefs(
                text, textSec->VirtualAddress,
                rdata, rdataSec->VirtualAddress,
                mainMod->base, out.pdataFunctions, out
            );
        }
    }

    out.ok = !out.sections.empty();
    return out.ok;
}

bool NativeAnalyzer::AnalyzeOfflineFile(
    const std::string& filePath,
    NativeAnalysisReport& out,
    std::string& outError,
    bool scanTextXrefs
) {
    out = NativeAnalysisReport{};
    out.sourceMode = "offline-pe";
    out.targetPath = filePath;

    std::ifstream in(filePath, std::ios::binary | std::ios::ate);
    if (!in) {
        outError = "Failed to open PE file: " + filePath;
        return false;
    }
    const std::streamsize fsize = in.tellg();
    if (fsize < static_cast<std::streamsize>(sizeof(IMAGE_DOS_HEADER))) {
        outError = "File too small to be a valid PE: " + filePath;
        return false;
    }
    in.seekg(0, std::ios::beg);

    std::vector<std::uint8_t> raw(static_cast<std::size_t>(fsize));
    if (!in.read(reinterpret_cast<char*>(raw.data()), fsize)) {
        outError = "Failed reading PE file bytes: " + filePath;
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, raw.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<std::size_t>(dos.e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > raw.size()) {
        outError = "Invalid PE DOS/NT64 header in: " + filePath;
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    std::memcpy(&nt, raw.data() + dos.e_lfanew, sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        outError = "Target PE is not a valid PE32+ (x64) executable: " + filePath;
        return false;
    }

    out.imageBase = static_cast<std::uintptr_t>(nt.OptionalHeader.ImageBase);
    out.sizeOfImage = nt.OptionalHeader.SizeOfImage;
    out.timeDateStamp = nt.FileHeader.TimeDateStamp;
    out.entryPointRva = nt.OptionalHeader.AddressOfEntryPoint;
    out.peSha256 = ComputeFileSha256HexW(Utf8ToWide(filePath));

    const std::size_t secOff = static_cast<std::size_t>(dos.e_lfanew) +
        offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    const WORD nSec = (std::min<WORD>)(nt.FileHeader.NumberOfSections, 64);
    if (secOff + static_cast<std::size_t>(nSec) * sizeof(IMAGE_SECTION_HEADER) > raw.size()) {
        outError = "Truncated PE section table.";
        return false;
    }

    std::vector<IMAGE_SECTION_HEADER> secs(nSec);
    std::memcpy(secs.data(), raw.data() + secOff, nSec * sizeof(IMAGE_SECTION_HEADER));

    auto rvaToFileOff = [&](std::uint32_t rva) -> std::optional<std::size_t> {
        for (const auto& s : secs) {
            const std::uint32_t span = (std::max)(s.Misc.VirtualSize, s.SizeOfRawData);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span) {
                const std::uint32_t delta = rva - s.VirtualAddress;
                if (delta < s.SizeOfRawData) {
                    const std::size_t fo = static_cast<std::size_t>(s.PointerToRawData) + delta;
                    if (fo < raw.size()) return fo;
                }
            }
        }
        return std::nullopt;
    };

    const IMAGE_SECTION_HEADER* textSec = nullptr;
    const IMAGE_SECTION_HEADER* rdataSec = nullptr;
    const IMAGE_SECTION_HEADER* pdataSec = nullptr;
    for (const auto& s : secs) {
        char sname[9]{};
        std::memcpy(sname, s.Name, 8);
        NativeSectionInfo ns{};
        ns.name = sname;
        ns.virtualAddress = s.VirtualAddress;
        ns.virtualSize = s.Misc.VirtualSize;
        ns.pointerToRawData = s.PointerToRawData;
        ns.sizeOfRawData = s.SizeOfRawData;
        ns.characteristics = s.Characteristics;
        out.sections.push_back(std::move(ns));
    }
    for (std::size_t i = 0; i < out.sections.size(); ++i) {
        if (out.sections[i].name == ".text") textSec = &secs[i];
        else if (out.sections[i].name == ".rdata") rdataSec = &secs[i];
        else if (out.sections[i].name == ".pdata") pdataSec = &secs[i];
    }

    // Debug directory (CodeView RSDS)
    const auto& dbgDirEntry = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    if (dbgDirEntry.VirtualAddress != 0 && dbgDirEntry.Size >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
        if (const auto fo = rvaToFileOff(dbgDirEntry.VirtualAddress); fo.has_value()) {
            const std::size_t count = (std::min<std::size_t>)(dbgDirEntry.Size / sizeof(IMAGE_DEBUG_DIRECTORY), 16);
            if (*fo + count * sizeof(IMAGE_DEBUG_DIRECTORY) <= raw.size()) {
                for (std::size_t i = 0; i < count; ++i) {
                    IMAGE_DEBUG_DIRECTORY d{};
                    std::memcpy(&d, raw.data() + *fo + i * sizeof(IMAGE_DEBUG_DIRECTORY), sizeof(d));
                    if (d.Type == IMAGE_DEBUG_TYPE_CODEVIEW && d.PointerToRawData != 0 &&
                        d.SizeOfData >= 24 && d.SizeOfData <= 1024 &&
                        static_cast<std::size_t>(d.PointerToRawData) + d.SizeOfData <= raw.size()) {
                        ParseDebugCodeViewFromBytes(raw.data() + d.PointerToRawData, d.SizeOfData, out);
                        break;
                    }
                }
            }
        }
    }

    // Import Directory DLL names
    std::vector<RemoteModuleInfo> syntheticMods;
    {
        RemoteModuleInfo selfMod{};
        selfMod.name = std::filesystem::path(filePath).filename().string();
        selfMod.fullPath = filePath;
        selfMod.base = out.imageBase;
        selfMod.imageSize = out.sizeOfImage;
        syntheticMods.push_back(std::move(selfMod));
    }
    const auto& impEntry = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impEntry.VirtualAddress != 0 && impEntry.Size >= sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        if (const auto impFo = rvaToFileOff(impEntry.VirtualAddress); impFo.has_value()) {
            for (std::size_t off = *impFo; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= raw.size(); off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
                IMAGE_IMPORT_DESCRIPTOR desc{};
                std::memcpy(&desc, raw.data() + off, sizeof(desc));
                if (desc.Name == 0 && desc.FirstThunk == 0) break;
                if (const auto nfo = rvaToFileOff(desc.Name); nfo.has_value()) {
                    std::size_t end = *nfo;
                    while (end < raw.size() && raw[end] != 0 && end - *nfo < 128) ++end;
                    std::string dll(reinterpret_cast<const char*>(raw.data() + *nfo), end - *nfo);
                    if (!dll.empty()) {
                        out.importedDlls.push_back(dll);
                        RemoteModuleInfo im{};
                        im.name = dll;
                        syntheticMods.push_back(std::move(im));
                    }
                }
            }
        }
    }

    // Also include sibling DLLs in the same directory as hints (without overriding live signals).
    auto sliceRawSection = [&](const IMAGE_SECTION_HEADER* sec) -> std::vector<std::uint8_t> {
        if (sec == nullptr || sec->SizeOfRawData == 0 || sec->PointerToRawData >= raw.size()) return {};
        const std::size_t sz = (std::min<std::size_t>)(sec->SizeOfRawData, raw.size() - sec->PointerToRawData);
        return std::vector<std::uint8_t>(
            raw.data() + sec->PointerToRawData,
            raw.data() + sec->PointerToRawData + sz
        );
    };

    const std::vector<std::uint8_t> rdata = sliceRawSection(rdataSec);
    const std::vector<std::uint8_t> pdata = sliceRawSection(pdataSec);
    if (!pdata.empty()) {
        ParsePdataBuffer(pdata, out.pdataFunctions);
        out.pdataFunctionCount = out.pdataFunctions.size();
    }
    if (!rdata.empty() && rdataSec != nullptr) {
        ExtractCratePaths(rdata, out);
        ExtractWgslUniforms(rdata, rdataSec->VirtualAddress, out);
        ExtractProtosAndCompiledBackends(rdata, out);
    }

    std::string cfgPath;
    const std::string cfgApi = FindRenderBackendConfigNear(filePath, &cfgPath);
    out.render = ClassifyEngineAndRender(syntheticMods, filePath, {}, cfgApi, cfgPath, out.compiledBackends);

    if (scanTextXrefs && textSec != nullptr && rdataSec != nullptr && !rdata.empty()) {
        const std::vector<std::uint8_t> text = sliceRawSection(textSec);
        if (!text.empty()) {
            ResolveKeyXrefs(
                text, textSec->VirtualAddress,
                rdata, rdataSec->VirtualAddress,
                out.imageBase, out.pdataFunctions, out
            );
        }
    }

    out.ok = !out.sections.empty();
    return out.ok;
}

bool NativeAnalyzer::AnalyzeDiskPeWithLiveRender(
    const std::string& filePath,
    const RenderDetectionResult& liveRender,
    NativeAnalysisReport& out,
    std::string& outError,
    bool scanTextXrefs
) {
    if (!AnalyzeOfflineFile(filePath, out, outError, scanTextXrefs)) {
        return false;
    }
    out.sourceMode = "live-detect+disk-pe (live VM_READ blocked by protection)";
    if (liveRender.api != RenderApi::Unknown && liveRender.confidence >= out.render.confidence) {
        out.render.api = liveRender.api;
        out.render.apiName = liveRender.apiName;
        out.render.apiLabel = liveRender.apiLabel;
        out.render.confidence = liveRender.confidence;
    }
    if (!liveRender.commandLine.empty()) out.render.commandLine = liveRender.commandLine;
    if (!liveRender.commandLineApi.empty()) out.render.commandLineApi = liveRender.commandLineApi;
    if (!liveRender.configFileApi.empty() && out.render.configFileApi.empty()) {
        out.render.configFileApi = liveRender.configFileApi;
        out.render.configFilePath = liveRender.configFilePath;
    }
    for (const auto& sig : liveRender.signals) {
        if (std::find(out.render.signals.begin(), out.render.signals.end(), sig) == out.render.signals.end()) {
            out.render.signals.push_back(sig);
        }
    }
    return true;
}

void NativeAnalyzer::PrintSummary(const NativeAnalysisReport& rep) {
    std::printf("\n==================== STALZONE NATIVE CLIENT REPORT ====================\n");
    std::printf("  Source Mode     : %s\n", rep.sourceMode.c_str());
    std::printf("  Target          : %s\n", rep.targetPath.c_str());
    std::printf("  Engine          : %s (%s)\n", rep.render.engineName.c_str(), rep.render.engineEvidence.c_str());
    std::printf("  Render API      : %s [%s] (conf=%d%%)\n",
                rep.render.apiLabel.c_str(), rep.render.apiName.c_str(), rep.render.confidence);
    if (!rep.render.commandLineApi.empty()) {
        std::printf("    cmdline api   : --graphics-api %s\n", rep.render.commandLineApi.c_str());
    }
    if (!rep.render.configFileApi.empty()) {
        std::printf("    config api    : %s (%s)\n", rep.render.configFileApi.c_str(), rep.render.configFilePath.c_str());
    }
    if (!rep.compiledBackends.empty()) {
        std::printf("    wgpu backends : ");
        for (std::size_t i = 0; i < rep.compiledBackends.size(); ++i) {
            std::printf("%s%s", i ? ", " : "", rep.compiledBackends[i].c_str());
        }
        std::printf("\n");
    }
    if (!rep.render.signals.empty()) {
        for (const auto& s : rep.render.signals) {
            std::printf("    signal        : %s\n", s.c_str());
        }
    }
    std::printf("  ImageBase       : 0x%llX  SizeOfImage=0x%zX  TimeStamp=0x%08X\n",
                static_cast<unsigned long long>(rep.imageBase), rep.sizeOfImage, rep.timeDateStamp);
    if (!rep.pdbName.empty()) {
        std::printf("  PDB (RSDS)      : %s (GUID=%s Age=%u)\n",
                    rep.pdbName.c_str(), rep.pdbGuid.c_str(), rep.pdbAge);
    }
    if (!rep.buildVersion.empty()) {
        std::printf("  Build           : %s\n", rep.buildVersion.c_str());
    }
    std::printf("  .pdata funcs    : %zu\n", rep.pdataFunctionCount);
    std::printf("  WGSL Camera     : %zu uniform block(s)\n", rep.wgslUniforms.size());
    for (const auto& u : rep.wgslUniforms) {
        std::printf("    @0x%08X %s%s%s\n",
                    u.rdataRva, u.structName.c_str(),
                    u.groupBinding.empty() ? "" : " | ", u.groupBinding.c_str());
    }
    std::printf("  Protos          : %zu packet(s), %zu stat/transport anchor(s)\n",
                rep.protosPackets.size(), rep.protosStats.size());
    std::printf("  Rust Crates     : %zu crate(s), %zu .rs module(s)\n",
                rep.crates.size(), rep.allCrateFiles.size());
    for (std::size_t i = 0; i < rep.crates.size() && i < 10; ++i) {
        std::printf("    %-18s (%zu files)\n", rep.crates[i].crateName.c_str(), rep.crates[i].fileCount);
    }
    std::printf("  Resolved XREFs  : %zu anchor(s)\n", rep.anchors.size());
    for (const auto& a : rep.anchors) {
        if (a.funcBeginRva != 0) {
            std::printf("    %-20s fn=[0x%08X..0x%08X] insn=0x%08X str=0x%08X (%s)\n",
                        a.roleKey.c_str(), a.funcBeginRva, a.funcEndRva, a.insnRva, a.rdataRva, a.evidence.c_str());
        } else {
            std::printf("    %-20s str=0x%08X (%s)\n",
                        a.roleKey.c_str(), a.rdataRva, a.evidence.c_str());
        }
    }
    std::printf("=======================================================================\n");
}

bool NativeAnalyzer::WriteJsonReport(const std::string& path, const NativeAnalysisReport& rep) {
    if (path.empty()) return false;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;

    out << "{\n";
    out << "  \"engine\": \"" << EscapeJson(rep.render.engineName) << "\",\n";
    out << "  \"source_mode\": \"" << EscapeJson(rep.sourceMode) << "\",\n";
    out << "  \"client_edition\": \"" << EscapeJson(rep.render.clientEdition) << "\",\n";
    out << "  \"target_path\": \"" << EscapeJson(rep.targetPath) << "\",\n";
    out << "  \"render\": {\n";
    out << "    \"api\": \"" << EscapeJson(rep.render.apiName) << "\",\n";
    out << "    \"label\": \"" << EscapeJson(rep.render.apiLabel) << "\",\n";
    out << "    \"confidence\": " << rep.render.confidence << ",\n";
    out << "    \"cmdline_api\": \"" << EscapeJson(rep.render.commandLineApi) << "\",\n";
    out << "    \"config_api\": \"" << EscapeJson(rep.render.configFileApi) << "\",\n";
    out << "    \"config_path\": \"" << EscapeJson(rep.render.configFilePath) << "\",\n";
    out << "    \"compiled_backends\": [";
    for (std::size_t i = 0; i < rep.compiledBackends.size(); ++i) {
        out << (i ? ", " : "") << "\"" << EscapeJson(rep.compiledBackends[i]) << "\"";
    }
    out << "],\n";
    out << "    \"signals\": [";
    for (std::size_t i = 0; i < rep.render.signals.size(); ++i) {
        out << (i ? ", " : "") << "\"" << EscapeJson(rep.render.signals[i]) << "\"";
    }
    out << "]\n";
    out << "  },\n";

    out << "  \"pe\": {\n";
    out << "    \"image_base\": \"" << HexStr(rep.imageBase) << "\",\n";
    out << "    \"size_of_image\": \"" << HexStr(rep.sizeOfImage) << "\",\n";
    out << "    \"timestamp\": \"" << HexStr(rep.timeDateStamp) << "\",\n";
    out << "    \"entry_point_rva\": \"" << HexStr(rep.entryPointRva) << "\",\n";
    out << "    \"sha256\": \"" << EscapeJson(rep.peSha256) << "\",\n";
    out << "    \"pdb_name\": \"" << EscapeJson(rep.pdbName) << "\",\n";
    out << "    \"pdb_guid\": \"" << EscapeJson(rep.pdbGuid) << "\",\n";
    out << "    \"pdb_age\": " << rep.pdbAge << ",\n";
    out << "    \"build_version\": \"" << EscapeJson(rep.buildVersion) << "\",\n";
    out << "    \"pdata_functions\": " << rep.pdataFunctionCount << "\n";
    out << "  },\n";

    out << "  \"wgsl_uniforms\": [\n";
    for (std::size_t i = 0; i < rep.wgslUniforms.size(); ++i) {
        const auto& u = rep.wgslUniforms[i];
        out << "    { \"struct\": \"" << EscapeJson(u.structName)
            << "\", \"rdata_rva\": \"" << HexStr(u.rdataRva)
            << "\", \"binding\": \"" << EscapeJson(u.groupBinding)
            << "\", \"body\": \"" << EscapeJson(u.body) << "\" }"
            << (i + 1 < rep.wgslUniforms.size() ? "," : "") << "\n";
    }
    out << "  ],\n";

    out << "  \"protos\": {\n";
    out << "    \"stats\": [";
    for (std::size_t i = 0; i < rep.protosStats.size(); ++i) {
        out << (i ? ", " : "") << "\"" << EscapeJson(rep.protosStats[i]) << "\"";
    }
    out << "],\n";
    out << "    \"packets\": [";
    for (std::size_t i = 0; i < rep.protosPackets.size(); ++i) {
        out << (i ? ", " : "") << "\"" << EscapeJson(rep.protosPackets[i]) << "\"";
    }
    out << "]\n";
    out << "  },\n";

    out << "  \"anchors\": [\n";
    for (std::size_t i = 0; i < rep.anchors.size(); ++i) {
        const auto& a = rep.anchors[i];
        out << "    { \"role\": \"" << EscapeJson(a.roleKey)
            << "\", \"rdata_rva\": \"" << HexStr(a.rdataRva)
            << "\", \"insn_rva\": \"" << HexStr(a.insnRva)
            << "\", \"func_begin_rva\": \"" << HexStr(a.funcBeginRva)
            << "\", \"func_end_rva\": \"" << HexStr(a.funcEndRva)
            << "\", \"via_slice\": " << (a.viaSliceTable ? "true" : "false")
            << ", \"evidence\": \"" << EscapeJson(a.evidence) << "\" }"
            << (i + 1 < rep.anchors.size() ? "," : "") << "\n";
    }
    out << "  ],\n";

    out << "  \"crates\": [\n";
    for (std::size_t i = 0; i < rep.crates.size(); ++i) {
        const auto& c = rep.crates[i];
        out << "    { \"name\": \"" << EscapeJson(c.crateName)
            << "\", \"files\": " << c.fileCount << " }"
            << (i + 1 < rep.crates.size() ? "," : "") << "\n";
    }
    out << "  ]\n";
    out << "}\n";
    return out.good();
}

bool NativeAnalyzer::WriteTextReport(const std::string& path, std::uint32_t pid, const NativeAnalysisReport& rep) {
    if (path.empty()) return false;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;

    out << "====================================================================\n";
    out << "  STALZONE EXTERNAL NATIVE CLIENT & RENDER DUMP REPORT (sz_dumper)\n";
    out << "====================================================================\n";
    out << "Source Mode   : " << rep.sourceMode << "\n";
    if (pid != 0) out << "PID           : " << pid << "\n";
    out << "Target        : " << rep.targetPath << "\n";
    out << "Engine        : " << rep.render.engineName << " (" << rep.render.engineEvidence << ")\n";
    out << "Render API    : " << rep.render.apiLabel << " [" << rep.render.apiName
        << "] (conf=" << rep.render.confidence << "%)\n";
    if (!rep.render.clientEdition.empty()) out << "Client Edition: " << rep.render.clientEdition << "\n";
    out << "ImageBase     : " << HexStr(rep.imageBase) << "  Size=" << HexStr(rep.sizeOfImage)
        << "  TimeStamp=" << HexStr(rep.timeDateStamp) << "\n";
    if (!rep.peSha256.empty()) out << "SHA256        : " << rep.peSha256 << "\n";
    if (!rep.pdbName.empty()) {
        out << "PDB (RSDS)    : " << rep.pdbName << "  GUID=" << rep.pdbGuid << "  Age=" << rep.pdbAge << "\n";
    }
    if (!rep.buildVersion.empty()) out << "Build         : " << rep.buildVersion << "\n";
    out << ".pdata Funcs  : " << rep.pdataFunctionCount << "\n";

    out << "\n[RENDER DETECTION SIGNALS]\n";
    for (const auto& s : rep.render.signals) {
        out << "  * " << s << "\n";
    }
    if (!rep.render.graphicsModules.empty()) {
        out << "\n[GRAPHICS MODULES (" << rep.render.graphicsModules.size() << ")]\n";
        for (const auto& m : rep.render.graphicsModules) {
            out << "  " << m.name << "  base=" << HexStr(m.base) << "  size=" << HexStr(m.imageSize) << "\n";
        }
    }

    out << "\n[WGSL CAMERA / UNIFORM SHADER BLOCKS (" << rep.wgslUniforms.size() << ")]\n";
    for (const auto& u : rep.wgslUniforms) {
        out << "  @rdata+" << HexStr(u.rdataRva) << " " << u.groupBinding << "\n";
        out << "  " << u.body << "\n";
    }

    out << "\n[PROTOS UDP TRANSPORT & PACKETS]\n";
    out << "  Stats/Symbols (" << rep.protosStats.size() << "):\n";
    for (const auto& s : rep.protosStats) {
        out << "    " << s << "\n";
    }
    out << "  Packets (" << rep.protosPackets.size() << "):\n";
    for (const auto& p : rep.protosPackets) {
        out << "    " << p << "\n";
    }

    out << "\n[RESOLVED NATIVE XREF ANCHORS (" << rep.anchors.size() << ")]\n";
    for (const auto& a : rep.anchors) {
        out << "  " << a.roleKey << " -> rdata=" << HexStr(a.rdataRva);
        if (a.funcBeginRva != 0) {
            out << " fn=[" << HexStr(a.funcBeginRva) << ".." << HexStr(a.funcEndRva)
                << "] insn=" << HexStr(a.insnRva);
        }
        out << " (" << a.evidence << ")\n";
    }

    out << "\n[RUST CRATES (" << rep.crates.size() << " crates / " << rep.allCrateFiles.size() << " files)]\n";
    for (const auto& c : rep.crates) {
        out << "  " << c.crateName << " (" << c.fileCount << " files)\n";
        for (const auto& sf : c.sampleFiles) {
            out << "    - " << sf << "\n";
        }
    }
    return out.good();
}

bool NativeAnalyzer::WriteCppSdkHeader(const std::string& path, const NativeAnalysisReport& rep) {
    if (path.empty()) return false;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;

    out << "// Auto-generated by sz_dumper (Native Rust Client Mode, no JVM)\n";
    out << "// Target: " << rep.targetPath << "\n";
    out << "#pragma once\n\n";
    out << "#include <cstdint>\n\n";
    out << "namespace sz_sdk::native {\n\n";
    out << "enum class RenderApi : std::uint32_t {\n";
    out << "    Unknown = 0,\n";
    out << "    DirectX12 = 1,\n";
    out << "    DirectX11 = 2,\n";
    out << "    Vulkan = 3,\n";
    out << "    OpenGL = 4\n";
    out << "};\n\n";

    const char* enumVal = "RenderApi::Unknown";
    if (rep.render.api == RenderApi::DirectX12) enumVal = "RenderApi::DirectX12";
    else if (rep.render.api == RenderApi::DirectX11) enumVal = "RenderApi::DirectX11";
    else if (rep.render.api == RenderApi::Vulkan) enumVal = "RenderApi::Vulkan";
    else if (rep.render.api == RenderApi::OpenGL) enumVal = "RenderApi::OpenGL";

    out << "inline constexpr RenderApi kDetectedRenderApi = " << enumVal << ";\n";
    out << "inline constexpr const char* kDetectedRenderApiName = \"" << EscapeJson(rep.render.apiName) << "\";\n";
    out << "inline constexpr const char* kPdbName = \"" << EscapeJson(rep.pdbName) << "\";\n";
    out << "inline constexpr const char* kPdbGuid = \"" << EscapeJson(rep.pdbGuid) << "\";\n";
    out << "inline constexpr std::uint32_t kPdbAge = " << rep.pdbAge << "U;\n";
    out << "inline constexpr std::uint32_t kTimeDateStamp = " << HexStr(rep.timeDateStamp) << "U;\n";
    out << "inline constexpr std::uint32_t kEntryPointRva = " << HexStr(rep.entryPointRva) << "U;\n\n";

    out << "// Camera uniform layout extracted from WGSL shader definitions in .rdata\n";
    out << "struct CameraUniform {\n";
    out << "    float view_projection[16];\n";
    out << "    float gl_view_projection[16];\n";
    out << "};\n\n";

    out << "namespace rva {\n";
    for (const auto& a : rep.anchors) {
        const std::string ident = SanitizeIdent(a.roleKey);
        out << "    inline constexpr std::uint32_t " << ident << "_Rdata = " << HexStr(a.rdataRva) << "U;\n";
        if (a.funcBeginRva != 0) {
            out << "    inline constexpr std::uint32_t " << ident << "_Func = " << HexStr(a.funcBeginRva) << "U;\n";
        }
    }
    out << "} // namespace rva\n\n";
    out << "} // namespace sz_sdk::native\n";
    return out.good();
}

bool NativeAnalyzer::WriteStringsFile(const std::string& path, const NativeAnalysisReport& rep) {
    if (path.empty() || rep.interestingStrings.empty()) return false;
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;
    out << "# STALZONE native extracted strings (crates, Protos, exbo packets, sr_* symbols, WGSL)\n";
    out << "# Target: " << rep.targetPath << " | Count: " << rep.interestingStrings.size() << "\n";
    for (std::size_t i = 0; i < rep.interestingStrings.size(); ++i) {
        out << "[" << i << "] " << rep.interestingStrings[i] << "\n";
    }
    return out.good();
}

std::size_t NativeAnalyzer::RunGrep(const NativeAnalysisReport& rep, std::string_view needle, std::size_t maxHits) {
    std::size_t hits = 0;
    const std::string lowNeedle = ToLowerAscii(needle);
    for (const auto& s : rep.interestingStrings) {
        if (ToLowerAscii(s).find(lowNeedle) != std::string::npos) {
            std::printf("  [GREP-NATIVE] %s\n", s.c_str());
            if (++hits >= maxHits) break;
        }
    }
    for (const auto& a : rep.anchors) {
        if (hits >= maxHits) break;
        if (ToLowerAscii(a.roleKey).find(lowNeedle) != std::string::npos ||
            ToLowerAscii(a.anchorText).find(lowNeedle) != std::string::npos) {
            std::printf("  [GREP-ANCHOR] %-22s rdata=0x%08X fn=0x%08X (%s)\n",
                        a.roleKey.c_str(), a.rdataRva, a.funcBeginRva, a.anchorText.c_str());
            ++hits;
        }
    }
    return hits;
}

bool NativeAnalyzer::RunVerify(const NativeAnalysisReport& rep) {
    struct Check {
        const char* name;
        bool pass;
        std::string detail;
    };
    std::vector<Check> checks;
    checks.push_back({ "PE & Sections", rep.ok && !rep.sections.empty(), std::to_string(rep.sections.size()) + " sections" });
    checks.push_back({ "PDB CodeView RSDS", !rep.pdbName.empty(), rep.pdbName + " (" + rep.pdbGuid + ")" });
    checks.push_back({ "Engine Classification", rep.render.engine == ClientEngine::NativeRust, rep.render.engineName });
    checks.push_back({ "Render API Auto-Detect", rep.render.api != RenderApi::Unknown, rep.render.apiLabel + " (" + std::to_string(rep.render.confidence) + "%)" });
    checks.push_back({ ".pdata Function Table", rep.pdataFunctionCount > 1000, std::to_string(rep.pdataFunctionCount) + " funcs" });
    checks.push_back({ "WGSL Camera Uniforms", !rep.wgslUniforms.empty(), std::to_string(rep.wgslUniforms.size()) + " struct(s)" });
    checks.push_back({ "Protos Transport & Packets", !rep.protosPackets.empty() || !rep.protosStats.empty(),
                       std::to_string(rep.protosPackets.size()) + " packets / " + std::to_string(rep.protosStats.size()) + " stats" });
    std::size_t resolvedFns = 0;
    for (const auto& a : rep.anchors) {
        if (a.funcBeginRva != 0) ++resolvedFns;
    }
    checks.push_back({ "RIP-Relative XREF Functions", resolvedFns > 0, std::to_string(resolvedFns) + "/" + std::to_string(rep.anchors.size()) + " anchors" });

    std::printf("\n---------------------- NATIVE SELF-VERIFICATION ----------------------\n");
    std::size_t passed = 0;
    for (const auto& c : checks) {
        if (c.pass) ++passed;
        std::printf("  [%s] %-28s %s\n", c.pass ? "PASS" : "FAIL", c.name, c.detail.c_str());
    }
    std::printf("Summary: %zu/%zu checks passed\n", passed, checks.size());
    std::printf("---------------------------------------------------------------------\n");
    return passed == checks.size();
}

std::string FindDefaultNativeBinaryOnDisk() {
    static constexpr const char* kCandidates[] = {
        "C:\\Program Files (x86)\\Steam\\steamapps\\common\\STALZONE\\stalzone_rust\\stalzoner.exe",
        "C:\\Program Files (x86)\\Steam\\steamapps\\common\\STALCRAFT\\stalcraft_rust\\stalcraftr.exe",
        "D:\\SteamLibrary\\steamapps\\common\\STALZONE\\stalzone_rust\\stalzoner.exe",
        "E:\\SteamLibrary\\steamapps\\common\\STALZONE\\stalzone_rust\\stalzoner.exe"
    };
    std::error_code ec;
    for (const char* p : kCandidates) {
        if (std::filesystem::is_regular_file(p, ec)) {
            return p;
        }
    }
    return {};
}

} // namespace szd
