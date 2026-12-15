#include "core/ProcessReader.hpp"
#include "core/DmaBackend.hpp"
#include "core/RenderDetector.hpp"
#include "common/StringUtil.hpp"
#include "emu/RemoteEmulator.hpp"
#include "jvm/JvmLayout.hpp"
#include "jvm/JvmRuntime.hpp"
#include "native/NativeAnalyzer.hpp"
#include "resolver/ClassExporter.hpp"
#include "resolver/SdkExporter.hpp"
#include "resolver/StalzoneResolver.hpp"
#include "resolver/StaticAnalyzer.hpp"

#include <Windows.h>
#include <io.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::string ExeDir() {
    char buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return ".";
    return std::filesystem::path(buf).parent_path().string();
}

std::string ResolveExeRelative(const std::string& p) {
    if (p.empty()) return p;
    std::filesystem::path fp(p);
    if (fp.is_absolute()) return p;
    return (std::filesystem::path(ExeDir()) / fp).string();
}

struct CliOptions {
    bool useDma = false;
    bool modeExplicit = false;
    std::string dmaDevice = "auto";
    std::string dmaMemmap;
    std::string procName;
    std::string offlineBinPath;
    bool forceNative = false;
    std::uint32_t pid = 0;
    std::string classFilter;
    bool listClasses = false;
    std::string inspectClass;
    std::string disasmClass;
    std::string disasmMethod;
    std::vector<std::uintptr_t> inspectObjs;
    std::string grepNeedle;
    bool dumpStrings = true;
    std::string outStringsPath = "sz_strings.txt";
    bool dumpClasses = true;
    bool dumpAllClasses = false;
    std::string dumpClassesDir = "sz_classes";
    std::string dumpClassesFilter;
    bool watch = false;
    bool verify = false;
    bool diag = false;
    std::string outDiagPath = "sz_diag.txt";
    bool collect = false;
    std::uint32_t collectSec = 5;
    std::string collectCachePath = "sz_collect_cache.txt";
    bool allowCache = true;
    std::string cachePath = "jvm_layout_cache.json";
    std::string outReportPath = "sz_dump_report.json";
    std::string outTextPath = "sz_dump.txt";
    std::string outHppPath = "sz_sdk.hpp";
    bool noReport = false;
    bool verbose = true;
    bool showHelp = false;
};

void PauseIfOwnConsole() noexcept {
    DWORD pids[2]{};
    if (GetConsoleProcessList(pids, 2) == 1) {
        std::printf("\nPress Enter to exit...");
        std::fflush(stdout);
        (void)std::getchar();
    }
}

void PrintHelp(const char* argv0) {
    std::printf(
        "sz_dumper v3.3.0 - External Dual-Engine (JVM + Native Rust) STALZONE Dumper (CLI)\n"
        "Usage: %s [options]\n\n"
        "Access backend (dual-mode + offline PE):\n"
        "  --rpm                 Standard local ReadProcessMemory mode (default with CLI flags)\n"
        "  --dma [device]        Universal DMA mode via MemProcFS/LeechCore (default: auto-probe\n"
        "                        CaptainDMA 35T/75T/100T, ScreamerM2, Squirrel, Enigma X1, ZDMA,\n"
        "                        StarkDMA, RaptorDMA, SP605/AC701, FT2232H, USB3380; aliases:\n"
        "                        fpga, algo0..3, ft2232h, usb3380, rawudp://<ip>:<port>, etc.)\n"
        "  --device <arg>        Explicit LeechCore/MemProcFS device string (implies --dma)\n"
        "  --memmap <path|auto>  Physical memory map file (mmap.txt) or 'auto' for MemProcFS\n"
        "  --bin [path|auto]     Offline PE analysis of native client (e.g. stalzoner.exe without EAC/process)\n"
        "  --native              Force native non-JVM analyzer mode (auto-detected by default)\n\n"
        "Target selection:\n"
        "  --proc <name.exe>     Process name to attach (default: auto stalzonew.exe / stalzone.exe / stalzoner.exe)\n"
        "  --pid <pid>           Attach directly by decimal or hex PID\n\n"
        "Modes & inspection:\n"
        "  --classes [substr]    List all loaded classes across ClassLoaders (optional case-insensitive filter)\n"
        "  --class <name>        Dump SuperChain, CP strings, declared fields, and decoded methods\n"
        "  --disasm <cls> [m]    Disassemble decoded bytecode instructions for class / method\n"
        "  --obj <hex[,hex..]>   Inspect live heap object(s): class chain, fields, sub-objects, arrays\n"
        "  --grep <substr>       Search all loaded classes CP UTF-8 strings for substring\n"
        "  --strings [path]      Dump full decrypted strings.dat table (default: auto -> sz_strings.txt)\n"
        "  --dump-classes [dir]  Custom output dir for full decrypted game classes dump (default: auto -> sz_classes)\n"
        "  --dump-classes-filter <s>  Only export classes whose name matches substring\n"
        "  --dump-all-classes    Include JDK & third-party library classes in class dump\n"
        "  --no-classes          Skip writing sz_classes/ stubs, JSON, and sz_internal_sdk.hpp\n"
        "  --collect [sec]       Poll live ClassLoaders for dynamically/temporarily loaded classes (default: 5s)\n"
        "  --collect-cache <p>   Accumulated dynamic classes file (default: sz_collect_cache.txt)\n"
        "  --verify              Run live verification checks (XYZ/yaw/pitch/HP/World/Matrices) after resolving\n"
        "  --diag [path]         Run environment/attach/JVM/decoder diagnostics (default: sz_diag.txt)\n"
        "  --watch               Live terminal watch loop for LocalPlayer/World/Entities/Matrices (Ctrl+C exits)\n\n"
        "Cache & output (relative paths resolve next to sz_dumper.exe):\n"
        "  --cache <path>        HotSpot layout cache JSON (default: jvm_layout_cache.json)\n"
        "  --no-cache            Force fresh dynamic HotSpot + Unicorn layout discovery\n"
        "  --out <path>          Write resolved hybrid JSON report (default: sz_dump_report.json)\n"
        "  --out-txt <path>      Write human-readable dump report (default: sz_dump.txt)\n"
        "  --out-hpp <path>      Write C++20 SDK offsets header (default: sz_sdk.hpp)\n"
        "  --no-report           Do not write report files\n"
        "  --quiet               Minimal logs\n"
        "  -h, --help            Show this help\n",
        argv0 ? argv0 : "sz_dumper.exe");
}

bool ContainsInsensitive(std::string_view hay, std::string_view needle) {
    if (needle.empty()) {
        return true;
    }
    auto toLower = [](unsigned char c) -> unsigned char {
        return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + 32) : c;
    };
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
                          [&](char a, char b) {
                              return toLower(static_cast<unsigned char>(a)) ==
                                     toLower(static_cast<unsigned char>(b));
                          });
    return it != hay.end();
}

std::string NormalizeClassName(std::string s) {
    std::replace(s.begin(), s.end(), '.', '/');
    return s;
}

bool ParseArgs(int argc, char** argv, CliOptions& opts, std::string& outErr) {
    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            opts.showHelp = true;
            return true;
        }
        if (arg == "--proc") {
            if (i + 1 >= argc) {
                outErr = "--proc requires an argument";
                return false;
            }
            opts.procName = argv[++i];
        } else if (arg == "--bin") {
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                opts.offlineBinPath = argv[++i];
            } else {
                opts.offlineBinPath = "auto";
            }
        } else if (arg == "--native") {
            opts.forceNative = true;
        } else if (arg == "--pid") {
            if (i + 1 >= argc) {
                outErr = "--pid requires an argument";
                return false;
            }
            char* endp = nullptr;
            unsigned long val = std::strtoul(argv[++i], &endp, 0);
            if (!endp || *endp != '\0' || val == 0) {
                outErr = "invalid --pid value";
                return false;
            }
            opts.pid = static_cast<std::uint32_t>(val);
        } else if (arg == "--classes") {
            opts.listClasses = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                opts.classFilter = argv[++i];
            }
        } else if (arg == "--class") {
            if (i + 1 >= argc) {
                outErr = "--class requires a class name";
                return false;
            }
            opts.inspectClass = NormalizeClassName(argv[++i]);
        } else if (arg == "--disasm") {
            if (i + 1 >= argc) {
                outErr = "--disasm requires a class name";
                return false;
            }
            opts.disasmClass = NormalizeClassName(argv[++i]);
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                opts.disasmMethod = argv[++i];
            }
        } else if (arg == "--obj") {
            if (i + 1 >= argc) {
                outErr = "--obj requires hex address(es)";
                return false;
            }
            std::string raw = argv[++i];
            std::size_t pos = 0;
            while (pos < raw.size()) {
                std::size_t comma = raw.find(',', pos);
                std::string tok = raw.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
                if (!tok.empty()) {
                    char* endp = nullptr;
                    unsigned long long va = std::strtoull(tok.c_str(), &endp, 16);
                    if (!endp || *endp != '\0' || va == 0) {
                        outErr = "invalid --obj address: " + tok;
                        return false;
                    }
                    opts.inspectObjs.push_back(static_cast<std::uintptr_t>(va));
                }
                if (comma == std::string::npos) break;
                pos = comma + 1;
            }
        } else if (arg == "--grep") {
            if (i + 1 >= argc) {
                outErr = "--grep requires a substring";
                return false;
            }
            opts.grepNeedle = argv[++i];
        } else if (arg == "--strings") {
            opts.dumpStrings = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                opts.outStringsPath = argv[++i];
            }
        } else if (arg == "--dump-classes") {
            opts.dumpClasses = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                opts.dumpClassesDir = argv[++i];
            }
        } else if (arg == "--dump-classes-filter") {
            if (i + 1 >= argc) {
                outErr = "--dump-classes-filter requires a substring";
                return false;
            }
            opts.dumpClasses = true;
            opts.dumpClassesFilter = argv[++i];
        } else if (arg == "--dump-all-classes") {
            opts.dumpClasses = true;
            opts.dumpAllClasses = true;
        } else if (arg == "--no-classes") {
            opts.dumpClasses = false;
        } else if (arg == "--watch") {
            opts.watch = true;
        } else if (arg == "--verify") {
            opts.verify = true;
        } else if (arg == "--diag") {
            opts.diag = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                opts.outDiagPath = argv[++i];
            }
        } else if (arg == "--collect") {
            opts.collect = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                char* endp = nullptr;
                unsigned long sec = std::strtoul(argv[++i], &endp, 10);
                if (!endp || *endp != '\0') {
                    outErr = "invalid --collect seconds";
                    return false;
                }
                opts.collectSec = static_cast<std::uint32_t>(sec);
            }
        } else if (arg == "--collect-cache") {
            if (i + 1 >= argc) {
                outErr = "--collect-cache requires a path";
                return false;
            }
            opts.collectCachePath = argv[++i];
        } else if (arg == "--no-cache") {
            opts.allowCache = false;
        } else if (arg == "--cache") {
            if (i + 1 >= argc) {
                outErr = "--cache requires a path";
                return false;
            }
            opts.cachePath = argv[++i];
        } else if (arg == "--out") {
            if (i + 1 >= argc) {
                outErr = "--out requires a path";
                return false;
            }
            opts.outReportPath = argv[++i];
        } else if (arg == "--out-txt") {
            if (i + 1 >= argc) {
                outErr = "--out-txt requires a path";
                return false;
            }
            opts.outTextPath = argv[++i];
        } else if (arg == "--out-hpp") {
            if (i + 1 >= argc) {
                outErr = "--out-hpp requires a path";
                return false;
            }
            opts.outHppPath = argv[++i];
        } else if (arg == "--rpm") {
            opts.useDma = false;
            opts.modeExplicit = true;
        } else if (arg == "--dma") {
            opts.useDma = true;
            opts.modeExplicit = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                opts.dmaDevice = argv[++i];
            }
        } else if (arg == "--device") {
            if (i + 1 >= argc) {
                outErr = "--device requires an argument (e.g. auto, fpga, fpga://algo=2, usb3380)";
                return false;
            }
            opts.useDma = true;
            opts.modeExplicit = true;
            opts.dmaDevice = argv[++i];
        } else if (arg == "--memmap") {
            if (i + 1 >= argc) {
                outErr = "--memmap requires a file path or 'auto'";
                return false;
            }
            opts.dmaMemmap = argv[++i];
        } else if (arg == "--no-report") {
            opts.noReport = true;
        } else if (arg == "--quiet") {
            opts.verbose = false;
        } else {
            outErr = std::string("unknown option: ") + std::string(arg);
            return false;
        }
    }
    return true;
}

void PrintClassInspection(szd::JvmRuntime& rt, const szd::LoadedClass& cls) {
    std::printf("\n=== CLASS %s (klass=0x%llX%s) ===\n",
                cls.internalName.c_str(),
                static_cast<unsigned long long>(cls.klassVa),
                cls.isArray ? ", array" : "");

    const std::uintptr_t mirrorVa = rt.ReadMirrorVa(cls.klassVa);
    std::printf("  mirror : 0x%llX\n", static_cast<unsigned long long>(mirrorVa));

    const auto supers = rt.SuperChain(cls.klassVa);
    std::printf("  supers (%zu):", supers.size());
    for (std::uintptr_t sk : supers) {
        const auto* scls = rt.FindClassByKlassVa(sk);
        if (scls) {
            std::printf(" -> %s", scls->internalName.c_str());
        } else {
            std::printf(" -> 0x%llX", static_cast<unsigned long long>(sk));
        }
    }
    std::printf("\n");

    const auto fields = rt.ReadDeclaredFields(cls.klassVa);
    std::printf("  declared fields (%zu):\n", fields.size());
    for (const auto& f : fields) {
        std::printf("    %-7s %-4s +0x%04X  %-28s %s",
                    f.IsStatic() ? "static" : "inst",
                    f.IsFinal() ? "fin" : "-",
                    f.offset,
                    f.name.c_str(),
                    f.descriptor.c_str());
        if (f.IsStatic() && mirrorVa != 0) {
            if (!f.descriptor.empty() && (f.descriptor[0] == 'L' || f.descriptor[0] == '[')) {
                if (auto v = rt.ReadOopField(mirrorVa, f.offset)) {
                    std::printf("  = 0x%llX", static_cast<unsigned long long>(*v));
                }
            } else if (f.descriptor == "I") {
                if (auto v = rt.ReadIntField(mirrorVa, f.offset)) {
                    std::printf("  = %d", *v);
                }
            } else if (f.descriptor == "J") {
                if (auto v = rt.ReadLongField(mirrorVa, f.offset)) {
                    std::printf("  = %lld (0x%llX)", static_cast<long long>(*v),
                                static_cast<unsigned long long>(*v));
                }
            } else if (f.descriptor == "F") {
                if (auto v = rt.ReadFloatField(mirrorVa, f.offset)) {
                    std::printf("  = %.4f", *v);
                }
            } else if (f.descriptor == "D") {
                if (auto v = rt.ReadDoubleField(mirrorVa, f.offset)) {
                    std::printf("  = %.6f", *v);
                }
            }
        }
        std::printf("\n");
    }

    const auto cpStrings = rt.ReadConstantPoolStrings(cls.klassVa);
    std::printf("  cp utf8 entries (%zu):", cpStrings.size());
    const std::size_t previewCount = std::min<std::size_t>(cpStrings.size(), 40);
    std::printf(" (showing %zu)\n", previewCount);
    for (std::size_t i = 0; i < previewCount; ++i) {
        if (!cpStrings[i].empty()) {
            std::printf("    [%zu] %s\n", i, cpStrings[i].c_str());
        }
    }
    const auto methods = rt.ReadDeclaredMethods(cls.klassVa, true);
    const auto* cpData = rt.ReadConstantPoolData(cls.klassVa);
    szd::BytecodeDecoder decoder;
    const bool decOk = decoder.Calibrate(rt);
    std::printf("  declared methods (%zu):\n", methods.size());
    for (std::size_t mi = 0; mi < methods.size(); ++mi) {
        const auto& m = methods[mi];
        std::printf("    [m#%zu] %-7s flags=0x%04X span=%-4u %s%s%s",
                    mi,
                    m.IsStatic() ? "static" : "inst",
                    m.flags,
                    m.codeSpan,
                    m.name.c_str(),
                    m.descriptor.c_str(),
                    m.IsCompiled() ? " [JIT]" : "");
        if (m.IsCompiled()) {
            std::printf(" (nmethod=0x%llX)", static_cast<unsigned long long>(m.nmethodVa));
        }
        std::printf("\n");
        if (decOk && !m.bytecodes.empty()) {
            const auto insns = decoder.Decode(m, cpData);
            std::size_t shownRefs = 0;
            for (const auto& ins : insns) {
                if (shownRefs >= 6) break;
                if (ins.memberRef.valid) {
                    std::printf("        -> %s.%s%s\n", ins.memberRef.owner.c_str(),
                                ins.memberRef.name.c_str(), ins.memberRef.descriptor.c_str());
                    ++shownRefs;
                } else if (!ins.stringVal.empty()) {
                    std::printf("        -> ldc \"%s\"\n", ins.stringVal.c_str());
                    ++shownRefs;
                }
            }
        }
    }
}

void PrintObjectInspection(szd::JvmRuntime& rt, std::uintptr_t objVa) {
    const std::uintptr_t klassVa = rt.ReadObjectKlass(objVa);
    const auto* cls = rt.FindClassByKlassVa(klassVa);
    std::printf("\n=== OBJECT 0x%llX (klass=0x%llX %s) ===\n",
                static_cast<unsigned long long>(objVa),
                static_cast<unsigned long long>(klassVa),
                cls ? cls->internalName.c_str() : "<unknown>");
    if (klassVa == 0) return;

    const auto supers = rt.SuperChain(klassVa);
    for (auto it = supers.rbegin(); it != supers.rend(); ++it) {
        const auto* scls = rt.FindClassByKlassVa(*it);
        const auto fields = rt.ReadDeclaredFields(*it);
        bool anyInst = false;
        for (const auto& f : fields) if (!f.IsStatic()) { anyInst = true; break; }
        if (!anyInst) continue;
        std::printf("  -- %s --\n", scls ? scls->internalName.c_str() : "?");
        for (const auto& f : fields) {
            if (f.IsStatic()) continue;
            std::printf("    +0x%04X  %-18s %-28s", f.offset, f.name.c_str(), f.descriptor.c_str());
            if (f.descriptor == "D") {
                if (auto v = rt.ReadLongField(objVa, f.offset)) {
                    double dv = 0.0;
                    const std::uint64_t bits = static_cast<std::uint64_t>(*v);
                    std::memcpy(&dv, &bits, sizeof(dv));
                    std::printf(" = %.6f  (bits=0x%016llX)", dv, static_cast<unsigned long long>(bits));
                }
            } else if (f.descriptor == "F") {
                if (auto v = rt.ReadFloatField(objVa, f.offset)) {
                    std::uint32_t bits = 0;
                    std::memcpy(&bits, &*v, sizeof(bits));
                    std::printf(" = %.6f  (bits=0x%08X)", *v, bits);
                }
            } else if (f.descriptor == "J") {
                if (auto v = rt.ReadLongField(objVa, f.offset)) {
                    std::printf(" = %lld (0x%016llX)", static_cast<long long>(*v),
                                static_cast<unsigned long long>(*v));
                }
            } else if (f.descriptor == "I") {
                if (auto v = rt.ReadIntField(objVa, f.offset)) {
                    std::printf(" = %d (0x%08X)", *v, static_cast<std::uint32_t>(*v));
                }
            } else if (f.descriptor == "Z") {
                if (auto b = rt.Proc().Read<std::uint8_t>(objVa + f.offset)) {
                    std::printf(" = %s", *b ? "true" : "false");
                }
            } else if (f.descriptor == "Ljava/lang/String;") {
                if (auto v = rt.ReadOopField(objVa, f.offset)) {
                    std::printf(" = 0x%llX", static_cast<unsigned long long>(*v));
                    if (*v != 0) {
                        if (auto s = rt.ReadJavaString(*v)) std::printf(" (\"%s\")", s->c_str());
                    }
                }
            } else if (!f.descriptor.empty() && (f.descriptor[0] == 'L' || f.descriptor[0] == '[')) {
                if (auto v = rt.ReadOopField(objVa, f.offset)) {
                    std::printf(" = 0x%llX", static_cast<unsigned long long>(*v));
                    if (*v != 0) {
                        const std::uintptr_t subK = rt.ReadObjectKlass(*v);
                        if (const auto* sc = rt.FindClassByKlassVa(subK)) {
                            std::printf(" [klass=%s]", sc->internalName.c_str());
                        }
                        if (f.descriptor == "[J") {
                            if (auto slots = rt.ReadArraySlots(*v, 32)) {
                                std::printf(" len=%zu [", slots->size());
                                for (std::size_t k = 0; k < std::min<std::size_t>(slots->size(), 6); ++k) {
                                    std::printf("%s0x%llX", k ? ", " : "", static_cast<unsigned long long>((*slots)[k]));
                                }
                                std::printf("]");
                            }
                        } else if (f.descriptor[0] == '[') {
                            if (auto len = rt.Proc().Read<std::uint32_t>(*v + 0x0C)) std::printf(" len=%u", *len);
                        }
                    }
                }
            }
            std::printf("\n");
        }
    }
}

std::string RedactUserPath(std::string p) {
    const std::string low = szd::ToLowerAscii(p);
    const std::size_t pos = low.find("\\users\\");
    if (pos != std::string::npos) {
        const std::size_t start = pos + 7;
        const std::size_t end = p.find_first_of("\\/", start);
        if (end != std::string::npos) {
            p.replace(start, end - start, "<user>");
        }
    }
    return p;
}

bool IsCurrentProcessElevated() noexcept {
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok) == FALSE) {
        return false;
    }
    TOKEN_ELEVATION elev{};
    DWORD sz = 0;
    const BOOL ok = GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &sz);
    CloseHandle(tok);
    return ok != FALSE && elev.TokenIsElevated != 0;
}

void ResolveOutputPaths(CliOptions& opts) {
    opts.cachePath = ResolveExeRelative(opts.cachePath);
    opts.outReportPath = ResolveExeRelative(opts.outReportPath);
    opts.outTextPath = ResolveExeRelative(opts.outTextPath);
    opts.outHppPath = ResolveExeRelative(opts.outHppPath);
    opts.outStringsPath = ResolveExeRelative(opts.outStringsPath);
    opts.dumpClassesDir = ResolveExeRelative(opts.dumpClassesDir);
    opts.collectCachePath = ResolveExeRelative(opts.collectCachePath);
}

int ExecuteNativePipeline(
    const CliOptions& opts,
    std::uint32_t pid,
    const szd::NativeAnalysisReport& nativeRep
) {
    if (!opts.grepNeedle.empty()) {
        const std::size_t hits = szd::NativeAnalyzer::RunGrep(nativeRep, opts.grepNeedle, 120);
        std::printf("[grep] native matches=%zu (capped at 120)\n", hits);
        return 0;
    }

    szd::NativeAnalyzer::PrintSummary(nativeRep);

    if (!opts.noReport) {
        if (szd::NativeAnalyzer::WriteJsonReport(opts.outReportPath, nativeRep)) {
            std::printf("[out] wrote %s\n", opts.outReportPath.c_str());
        } else {
            std::fprintf(stderr, "[out] failed to write %s\n", opts.outReportPath.c_str());
        }
        if (szd::NativeAnalyzer::WriteTextReport(opts.outTextPath, pid, nativeRep)) {
            std::printf("[out] wrote %s\n", opts.outTextPath.c_str());
        } else {
            std::fprintf(stderr, "[out] failed to write %s\n", opts.outTextPath.c_str());
        }
        if (szd::NativeAnalyzer::WriteCppSdkHeader(opts.outHppPath, nativeRep)) {
            std::printf("[out] wrote %s\n", opts.outHppPath.c_str());
        } else {
            std::fprintf(stderr, "[out] failed to write %s\n", opts.outHppPath.c_str());
        }
    }

    if (!opts.noReport && opts.dumpStrings && !nativeRep.interestingStrings.empty()) {
        if (szd::NativeAnalyzer::WriteStringsFile(opts.outStringsPath, nativeRep)) {
            std::printf("[out] wrote %s (%zu strings)\n",
                        opts.outStringsPath.c_str(), nativeRep.interestingStrings.size());
        }
    }

    bool verifyOk = true;
    if (opts.verify) {
        verifyOk = szd::NativeAnalyzer::RunVerify(nativeRep);
    }
    return verifyOk ? 0 : 7;
}

int RunDiagnosticsMode(const CliOptions& opts) {
    std::ostringstream rep;
    auto logLine = [&](const std::string& line) {
        std::printf("%s\n", line.c_str());
        rep << line << "\n";
    };
    auto flushDiag = [&]() {
        if (!opts.noReport) {
            const std::string diagPath = ResolveExeRelative(opts.outDiagPath);
            std::ofstream out(diagPath, std::ios::trunc);
            if (out) {
                out << rep.str();
                std::printf("[diag] wrote %s\n", diagPath.c_str());
            }
        }
    };

    logLine("==================== sz_dumper v3.3.0 DIAGNOSTICS ====================");
    logLine(std::string("ElevatedToken    : ") + (IsCurrentProcessElevated() ? "YES" : "NO"));
    logLine(std::string("DmaRuntimeReady  : ") + (szd::IsDmaRuntimeAvailable() ? "YES" : "NO (DLLs missing)"));

    if (!opts.offlineBinPath.empty()) {
        std::string binPath = opts.offlineBinPath;
        if (binPath == "auto" || binPath == "AUTO") {
            binPath = szd::FindDefaultNativeBinaryOnDisk();
        }
        logLine("RequestedBackend : Offline PE (" + (binPath.empty() ? std::string("<not found>") : RedactUserPath(binPath)) + ")");
        szd::NativeAnalysisReport nrep{};
        std::string err;
        if (binPath.empty() || !szd::NativeAnalyzer::AnalyzeOfflineFile(binPath, nrep, err, true)) {
            logLine("OfflinePeAnalyze : FAIL -> " + (err.empty() ? std::string("stalzoner.exe not found on disk") : err));
            flushDiag();
            return 2;
        }
        logLine("EngineDetect     : " + nrep.render.engineName + " (" + nrep.render.engineEvidence + ")");
        logLine("RenderAutoDetect : " + nrep.render.apiLabel + " [" + nrep.render.apiName + "] conf=" +
                std::to_string(nrep.render.confidence) + "%");
        if (!nrep.pdbName.empty()) {
            logLine("PdbCodeView      : " + nrep.pdbName + " GUID=" + nrep.pdbGuid);
        }
        logLine("PdataFunctions   : " + std::to_string(nrep.pdataFunctionCount));
        logLine("WgslCameraBlocks : " + std::to_string(nrep.wgslUniforms.size()));
        logLine("ProtosAnchors    : packets=" + std::to_string(nrep.protosPackets.size()) +
                " stats=" + std::to_string(nrep.protosStats.size()));
        logLine("======================================================================");
        flushDiag();
        return 0;
    }

    logLine(std::string("RequestedBackend : ") + (opts.useDma ? ("DMA (" + opts.dmaDevice + ")") : "RPM (Local PC)"));

    szd::ProcessReader proc;
    std::string err;
    if (opts.useDma) {
        std::string resolvedMemmap;
        if (!opts.dmaMemmap.empty()) {
            resolvedMemmap = (opts.dmaMemmap == "auto" || opts.dmaMemmap == "AUTO")
                                 ? opts.dmaMemmap
                                 : ResolveExeRelative(opts.dmaMemmap);
        }
        if (!proc.EnableDmaMode(opts.dmaDevice, err, false, resolvedMemmap)) {
            logLine("DmaConnect       : FAIL -> " + err);
            flushDiag();
            return 2;
        }
        logLine("DmaConnect       : OK (" + proc.ModeLabel() + ")");
    }

    bool attached = false;
    if (opts.pid != 0) attached = proc.AttachByPid(opts.pid, err);
    else if (!opts.procName.empty()) attached = proc.AttachByName(opts.procName, err);
    else attached = proc.AttachAutoStalzone(err);

    if (!attached) {
        logLine("ProcessAttach    : FAIL -> " + err);
        if (const std::string fallbackBin = szd::FindDefaultNativeBinaryOnDisk(); !fallbackBin.empty()) {
            logLine("OfflineFallback  : Available -> --bin \"" + RedactUserPath(fallbackBin) + "\"");
        }
        flushDiag();
        return 2;
    }

    logLine("ProcessAttach    : OK pid=" + std::to_string(proc.Pid()) +
            " path=" + RedactUserPath(proc.ProcessPath()));

    const auto renderInfo = szd::DetectLiveEngineAndRender(proc);
    logLine("EngineDetect     : " + renderInfo.engineName + " (" + renderInfo.engineEvidence + ")");
    logLine("RenderAutoDetect : " + renderInfo.apiLabel + " [" + renderInfo.apiName + "] conf=" +
            std::to_string(renderInfo.confidence) + "%");
    if (!renderInfo.commandLineApi.empty()) {
        logLine("CmdLineApi       : --graphics-api " + renderInfo.commandLineApi);
    }
    if (!renderInfo.configFileApi.empty()) {
        logLine("ConfigRenderApi  : " + renderInfo.configFileApi + " (" + RedactUserPath(renderInfo.configFilePath) + ")");
    }

    const auto jvmOpt = proc.FindModule("jvm.dll");
    if (!jvmOpt.has_value() || opts.forceNative) {
        const auto ntdllOpt = proc.FindModule("ntdll.dll");
        if (!ntdllOpt.has_value()) {
            logLine("MemoryAccess     : FAIL -> module enumeration failed (handle may be stripped by anti-cheat/OS)");
            flushDiag();
            return 3;
        }
        std::uint16_t mz = 0;
        if (!proc.ReadRaw(ntdllOpt->base, &mz, sizeof(mz)) || mz != IMAGE_DOS_SIGNATURE) {
            logLine("MemoryAccess     : FAIL -> ntdll.dll enumerated, but ReadRaw failed (handle rights stripped by protection/EAC; use --dma or --bin)");
            flushDiag();
            return 3;
        }
        szd::NativeAnalysisReport nrep{};
        if (!szd::NativeAnalyzer::AnalyzeLiveProcess(proc, nrep, err, true)) {
            logLine("NativeAnalyze    : FAIL -> " + err);
            flushDiag();
            return 3;
        }
        logLine("NativeAnalyze    : OK (pdb=" + (nrep.pdbName.empty() ? std::string("<none>") : nrep.pdbName) +
                ", pdata_funcs=" + std::to_string(nrep.pdataFunctionCount) +
                ", wgsl_camera=" + std::to_string(nrep.wgslUniforms.size()) +
                ", protos_pkts=" + std::to_string(nrep.protosPackets.size()) +
                ", crates=" + std::to_string(nrep.crates.size()) + ")");
        logLine("======================================================================");
        flushDiag();
        return 0;
    }

    const std::string sha = proc.ComputeModuleFileSha256(*jvmOpt);
    const std::string peId = proc.ComputeModulePeFingerprint(*jvmOpt);
    {
        char buf[256]{};
        std::snprintf(buf, sizeof(buf),
            "JvmModule        : OK base=0x%llX size=0x%zX text=0x%llX..0x%llX rdata=0x%llX..0x%llX",
            static_cast<unsigned long long>(jvmOpt->base), jvmOpt->imageSize,
            static_cast<unsigned long long>(jvmOpt->textStart), static_cast<unsigned long long>(jvmOpt->textEnd),
            static_cast<unsigned long long>(jvmOpt->rdataStart), static_cast<unsigned long long>(jvmOpt->rdataEnd));
        logLine(buf);
    }
    logLine("JvmSha256        : " + (sha.empty() ? std::string("<unavailable>") : sha));
    logLine("JvmPeFingerprint : " + (peId.empty() ? std::string("<unavailable>") : peId));

    szd::RemoteEmulator emu(proc);
    szd::JvmLayout layout{};
    const std::string cachePath = ResolveExeRelative(opts.cachePath);
    if (!szd::DiscoverJvmLayout(proc, emu, layout, err, cachePath, opts.allowCache, opts.verbose)) {
        logLine("LayoutDiscovery  : FAIL -> " + err);
        flushDiag();
        return 4;
    }
    logLine("LayoutDiscovery  : OK (shift=" + std::to_string(layout.narrowShift) +
            ", field_stride=" + std::to_string(layout.fieldStride) +
            ", klass_field_count=0x" + szd::HexStr(layout.klassFieldCount).substr(2) +
            ", cm_code_off=0x" + szd::HexStr(layout.cmCodeOffset).substr(2) + ")");

    szd::JvmRuntime rt(proc, emu, layout);
    if (!rt.Initialize(err)) {
        logLine("JvmRuntimeInit   : FAIL -> " + err);
        flushDiag();
        return 5;
    }
    logLine("JvmRuntimeInit   : OK (classes=" + std::to_string(rt.Classes().size()) + ")");

    szd::BytecodeDecoder decoder;
    const bool decOk = decoder.Calibrate(rt);
    logLine(std::string("BytecodeCalibrate: ") + (decOk ? "OK" : "FAIL") +
            (decOk ? (decoder.IsUsingStandardOpcodes() ? " (standard JVM opcodes)" : " (STALZONE permuted opcodes)") : ""));
    logLine("======================================================================");

    flushDiag();
    return decOk ? 0 : 6;
}

} // namespace

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);

    CliOptions opts;
    std::string err;
    if (!ParseArgs(argc, argv, opts, err)) {
        std::fprintf(stderr, "[cli] error: %s\n\n", err.c_str());
        PrintHelp(argc > 0 ? argv[0] : "sz_dumper.exe");
        return 1;
    }

    if (opts.showHelp) {
        PrintHelp(argc > 0 ? argv[0] : "sz_dumper.exe");
        return 0;
    }

    if (opts.diag) {
        const int rc = RunDiagnosticsMode(opts);
        PauseIfOwnConsole();
        return rc;
    }

    // Bare launch in an interactive console offers a quick choice between Standard (RPM), DMA, and Offline PE.
    if (argc == 1 && !opts.modeExplicit && opts.offlineBinPath.empty() && _isatty(_fileno(stdin)) != 0) {
        const bool dmaReady = szd::IsDmaRuntimeAvailable();
        std::printf(
            "====================================================================\n"
            "  sz_dumper v3.3.0 - Dual-Engine STALZONE Dumper (JVM + Native)\n"
            "====================================================================\n"
            "  [1] Standard   (Local PC / ReadProcessMemory, auto JVM/Native)\n"
            "  [2] DMA        (2nd PC / Universal FPGA & LeechCore Boards) [%s]\n"
            "      Boards: CaptainDMA 35T/75T/100T, ScreamerM2, PCIeSquirrel,\n"
            "              Enigma X1, ZDMA, StarkDMA, RaptorDMA, FT2232H, USB3380\n"
            "  [3] Offline PE (Analyze native stalzoner.exe on disk, no EAC needed)\n"
            "Select mode [1/2/3, Enter=1]: ",
            dmaReady ? "runtime: ready" : "runtime: DLLs missing");
        std::fflush(stdout);
        std::string line;
        if (std::getline(std::cin, line)) {
            if (!line.empty() && line.front() == '2') {
                opts.useDma = true;
                std::printf(
                    "Presets: Enter=auto (all boards), fpga, algo0..3, ft2232h, usb3380, rawudp://..., or custom\n"
                    "DMA device [Enter = auto]: ");
                std::fflush(stdout);
                std::string devLine;
                if (std::getline(std::cin, devLine) && !devLine.empty()) {
                    opts.dmaDevice = devLine;
                }
            } else if (!line.empty() && line.front() == '3') {
                opts.offlineBinPath = "auto";
            }
        }
        std::printf("\n");
    }

    ResolveOutputPaths(opts);

    if (!opts.offlineBinPath.empty()) {
        std::string binPath = opts.offlineBinPath;
        if (binPath == "auto" || binPath == "AUTO") {
            binPath = szd::FindDefaultNativeBinaryOnDisk();
        }
        if (binPath.empty()) {
            std::fprintf(stderr, "[bin] stalzoner.exe not found automatically; pass --bin <path_to_exe>.\n");
            PauseIfOwnConsole();
            return 2;
        }
        if (opts.verbose) {
            std::printf("[bin] Analyzing offline PE: %s\n", binPath.c_str());
        }
        szd::NativeAnalysisReport nativeRep{};
        if (!szd::NativeAnalyzer::AnalyzeOfflineFile(binPath, nativeRep, err, true)) {
            std::fprintf(stderr, "[bin] native analysis failed: %s\n", err.c_str());
            PauseIfOwnConsole();
            return 3;
        }
        const int rc = ExecuteNativePipeline(opts, 0, nativeRep);
        PauseIfOwnConsole();
        return rc;
    }

    szd::ProcessReader proc;
    if (opts.useDma) {
        std::string resolvedMemmap;
        if (!opts.dmaMemmap.empty()) {
            resolvedMemmap = (opts.dmaMemmap == "auto" || opts.dmaMemmap == "AUTO")
                                 ? opts.dmaMemmap
                                 : ResolveExeRelative(opts.dmaMemmap);
        }
        if (opts.verbose) {
            std::printf("[dma] Initializing MemProcFS backend (device=%s%s%s)...\n",
                        opts.dmaDevice.c_str(),
                        resolvedMemmap.empty() ? "" : ", memmap=",
                        resolvedMemmap.empty() ? "" : resolvedMemmap.c_str());
        }
        if (!proc.EnableDmaMode(opts.dmaDevice, err, false, resolvedMemmap)) {
            std::fprintf(stderr, "[dma] init failed: %s\n", err.c_str());
            PauseIfOwnConsole();
            return 2;
        }
        if (opts.verbose) {
            std::printf("[dma] Connected via %s\n", proc.ModeLabel().c_str());
        }
    } else if (opts.verbose) {
        std::printf("[mode] backend=%s\n", proc.ModeLabel().c_str());
    }

    bool attached = false;
    if (opts.pid != 0) {
        attached = proc.AttachByPid(opts.pid, err);
    } else if (!opts.procName.empty()) {
        attached = proc.AttachByName(opts.procName, err);
    } else {
        attached = proc.AttachAutoStalzone(err);
    }

    if (!attached) {
        std::fprintf(stderr, "[proc] attach failed: %s\n", err.c_str());
        if (const std::string fallbackBin = szd::FindDefaultNativeBinaryOnDisk(); !fallbackBin.empty()) {
            std::fprintf(stderr, "[hint] Native client found on disk: run with --bin \"%s\" for offline PE/Render/Protos analysis, or --dma for live memory.\n",
                         fallbackBin.c_str());
        }
        PauseIfOwnConsole();
        return 2;
    }

    std::printf("[proc] attached pid=%u path=%s\n", proc.Pid(), proc.ProcessPath().c_str());
    const auto renderInfo = szd::DetectLiveEngineAndRender(proc);
    std::printf("[detect] engine=%s (%s) | render=%s [%s] (conf=%d%%)\n",
                renderInfo.engineName.c_str(),
                renderInfo.engineEvidence.c_str(),
                renderInfo.apiLabel.c_str(),
                renderInfo.apiName.c_str(),
                renderInfo.confidence);

    std::string jvmFullPath;
    if (auto jvm = (!opts.forceNative ? proc.FindModule("jvm.dll") : std::nullopt)) {
        jvmFullPath = jvm->fullPath;
        std::printf("[proc] jvm.dll base=0x%llX size=0x%zX (.text=0x%llX..0x%llX .rdata=0x%llX..0x%llX)\n",
                    static_cast<unsigned long long>(jvm->base),
                    jvm->imageSize,
                    static_cast<unsigned long long>(jvm->textStart),
                    static_cast<unsigned long long>(jvm->textEnd),
                    static_cast<unsigned long long>(jvm->rdataStart),
                    static_cast<unsigned long long>(jvm->rdataEnd));
    } else {
        const auto ntdllOpt = proc.FindModule("ntdll.dll");
        std::uint16_t mz = 0;
        const bool canReadMem = ntdllOpt.has_value() && proc.ReadRaw(ntdllOpt->base, &mz, sizeof(mz)) && mz == IMAGE_DOS_SIGNATURE;
        if (!canReadMem) {
            std::fflush(stdout);
            if (!opts.useDma && !proc.ProcessPath().empty()) {
                std::error_code ec;
                if (std::filesystem::is_regular_file(proc.ProcessPath(), ec)) {
                    std::printf("[native] Live memory read blocked by protection/EAC (use --dma for live memory); "
                                "analyzing '%s' on disk with live cmdline/render signals...\n",
                                proc.ProcessPath().c_str());
                    szd::NativeAnalysisReport nativeRep{};
                    if (szd::NativeAnalyzer::AnalyzeDiskPeWithLiveRender(proc.ProcessPath(), renderInfo, nativeRep, err, true)) {
                        const int rc = ExecuteNativePipeline(opts, proc.Pid(), nativeRep);
                        PauseIfOwnConsole();
                        return rc;
                    }
                    std::fprintf(stderr, "[native] disk fallback failed: %s\n", err.c_str());
                    PauseIfOwnConsole();
                    return 3;
                }
            }
            if (!ntdllOpt.has_value()) {
                std::fprintf(stderr, "[proc] module enumeration failed (handle may be stripped by protection/EAC; use --dma or --bin).\n");
            } else {
                std::fprintf(stderr, "[proc] memory read failed (handle rights stripped by protection/EAC; use --dma from 2nd PC or --bin).\n");
            }
            PauseIfOwnConsole();
            return 3;
        }
        if (opts.verbose) {
            std::printf("[native] jvm.dll absent -> switching automatically to Native Rust Client Analyzer...\n");
        }
        szd::NativeAnalysisReport nativeRep{};
        if (!szd::NativeAnalyzer::AnalyzeLiveProcess(proc, nativeRep, err, true)) {
            std::fprintf(stderr, "[native] analysis failed: %s\n", err.c_str());
            PauseIfOwnConsole();
            return 3;
        }
        const int rc = ExecuteNativePipeline(opts, proc.Pid(), nativeRep);
        PauseIfOwnConsole();
        return rc;
    }

    szd::RemoteEmulator emu(proc);
    szd::JvmLayout layout{};
    if (!szd::DiscoverJvmLayout(proc, emu, layout, err, opts.cachePath, opts.allowCache, opts.verbose)) {
        std::fprintf(stderr, "[layout] discovery failed: %s\n", err.c_str());
        PauseIfOwnConsole();
        return 4;
    }
    szd::PrintJvmLayout(layout);

    auto tryInitRuntime = [&](std::unique_ptr<szd::JvmRuntime>& outRt) -> bool {
        outRt = std::make_unique<szd::JvmRuntime>(proc, emu, layout);
        if (!outRt->Initialize(err)) return false;
        return outRt->Classes().size() >= 100;
    };
    std::unique_ptr<szd::JvmRuntime> rtPtr;
    if (!tryInitRuntime(rtPtr)) {
        if (opts.allowCache) {
            std::printf("[LAYOUT] Cached layout failed live sanity check (%zu classes); rediscovering...\n",
                        rtPtr ? rtPtr->Classes().size() : 0);
            std::error_code ec;
            std::filesystem::remove(opts.cachePath, ec);
            layout = szd::JvmLayout{};
            err.clear();
            if (!szd::DiscoverJvmLayout(proc, emu, layout, err, opts.cachePath, true, opts.verbose)) {
                std::fprintf(stderr, "[layout] rediscovery failed: %s\n", err.c_str());
                PauseIfOwnConsole();
                return 4;
            }
            if (!tryInitRuntime(rtPtr)) {
                std::fprintf(stderr, "[jvm] runtime init failed: %s\n", err.c_str());
                PauseIfOwnConsole();
                return 5;
            }
        } else {
            std::fprintf(stderr, "[jvm] runtime init failed: %s\n", err.c_str());
            PauseIfOwnConsole();
            return 5;
        }
    }
    szd::JvmRuntime& rt = *rtPtr;
    {
        std::size_t dynCount = 0;
        for (const auto& c : rt.Classes()) {
            if (!c.isBootstrap && !c.isSystemLoader && !c.isArray) ++dynCount;
        }
        std::printf("[jvm] Total loaded classes (all ClassLoaders): %zu (dynamic/child-loader non-array: %zu)\n",
                    rt.Classes().size(), dynCount);
    }

    if (!opts.grepNeedle.empty()) {
        std::size_t hits = 0;
        for (const auto& c : rt.Classes()) {
            if (c.isArray) continue;
            const auto strs = rt.ReadConstantPoolStrings(c.klassVa);
            for (const auto& s : strs) {
                if (ContainsInsensitive(s, opts.grepNeedle)) {
                    std::printf("  [GREP] %-40s : %s\n", c.internalName.c_str(), s.c_str());
                    ++hits;
                    if (hits >= 120) break;
                }
            }
            if (hits >= 120) break;
        }
        std::printf("[grep] matches=%zu (capped at 120)\n", hits);
        return 0;
    }

    if (opts.listClasses) {
        std::size_t shown = 0;
        for (const auto& c : rt.Classes()) {
            if (ContainsInsensitive(c.internalName, opts.classFilter)) {
                const char* tag = c.isSystemLoader ? "sys " : (c.isBootstrap ? "boot" : "dyn ");
                std::printf("  [%s] 0x%012llX  %s%s\n",
                            tag,
                            static_cast<unsigned long long>(c.klassVa),
                            c.internalName.c_str(),
                            c.isArray ? " []" : "");
                ++shown;
            }
        }
        std::printf("[classes] matched=%zu / total=%zu\n", shown, rt.Classes().size());
        return 0;
    }

    if (!opts.inspectClass.empty()) {
        const auto allMatches = rt.FindAllClasses(opts.inspectClass);
        if (allMatches.empty()) {
            std::fprintf(stderr, "[class] not found: %s\n", opts.inspectClass.c_str());
            return 6;
        }
        for (const auto* cls : allMatches) {
            PrintClassInspection(rt, *cls);
        }
        return 0;
    }

    if (!opts.disasmClass.empty()) {
        const auto* cls = rt.FindClass(opts.disasmClass);
        if (!cls) {
            std::fprintf(stderr, "[disasm] not found: %s\n", opts.disasmClass.c_str());
            return 6;
        }
        szd::BytecodeDecoder decoder;
        if (!decoder.Calibrate(rt)) {
            std::fprintf(stderr, "[disasm] decoder calibrate failed\n");
            return 6;
        }
        const auto* cpData = rt.ReadConstantPoolData(cls->klassVa);
        for (const auto& m : rt.ReadDeclaredMethods(cls->klassVa, true)) {
            if (!opts.disasmMethod.empty() && m.name != opts.disasmMethod) continue;
            std::printf("\n[method] %s.%s%s (span=%u nmethod=0x%llX)\n",
                        cls->internalName.c_str(), m.name.c_str(), m.descriptor.c_str(),
                        m.codeSpan, static_cast<unsigned long long>(m.nmethodVa));
            if (!opts.disasmMethod.empty() && !m.bytecodes.empty()) {
                std::printf("  [raw %zu]:", m.bytecodes.size());
                for (std::size_t ri = 0; ri < m.bytecodes.size() && ri < 256; ++ri) {
                    std::printf(" %02X", m.bytecodes[ri]);
                }
                std::printf("\n");
            }
            const auto decInsns = decoder.Decode(m, cpData);
            std::uint32_t maxEndPc = 0;
            for (const auto& ins : decInsns) {
                if (ins.pc + ins.length > maxEndPc) maxEndPc = ins.pc + ins.length;
                std::printf("  pc=%-3u raw=0x%02X std=0x%02X num=%d int=%d flt=%.4g",
                            ins.pc, ins.rawOp, ins.stdOp, ins.isNumericConst ? 1 : 0, ins.intVal, ins.floatVal);
                if (ins.memberRef.valid) {
                    std::printf(" ref=%s.%s%s", ins.memberRef.owner.c_str(), ins.memberRef.name.c_str(), ins.memberRef.descriptor.c_str());
                }
                if (!ins.stringVal.empty()) std::printf(" str=\"%s\"", ins.stringVal.c_str());
                if (ins.switchDefaultPc >= 0 || !ins.switchCases.empty()) {
                    std::printf(" sw_def=%d cases(%zu):", ins.switchDefaultPc, ins.switchCases.size());
                    for (std::size_t ci = 0; ci < ins.switchCases.size() && ci < 20; ++ci) {
                        std::printf(" [%d->%d]", ins.switchCases[ci].first, ins.switchCases[ci].second);
                    }
                }
                std::printf("\n");
            }
            if (!m.bytecodes.empty() && maxEndPc < m.bytecodes.size()) {
                std::printf("  [stopped at pc=%u / %zu] next bytes:", maxEndPc, m.bytecodes.size());
                for (std::size_t k = maxEndPc; k < m.bytecodes.size() && k < maxEndPc + 16; ++k) {
                    std::printf(" %02X", m.bytecodes[k]);
                }
                std::printf("\n");
            }
        }
        return 0;
    }

    if (!opts.inspectObjs.empty()) {
        for (std::uintptr_t va : opts.inspectObjs) {
            PrintObjectInspection(rt, va);
        }
        return 0;
    }

    szd::StalzoneResolvedMap resolved{};
    {
        auto detectEdition = [](std::string p) -> std::string {
            for (char& ch : p) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            if (p.find("bin_global") != std::string::npos) return "global";
            if (p.find("bin_ru") != std::string::npos) return "ru";
            return {};
        };
        std::string ed = detectEdition(proc.ProcessPath());
        if (ed.empty()) ed = detectEdition(jvmFullPath);
        if (!ed.empty()) resolved.clientEdition = ed;
    }
    if (opts.collect) {
        std::printf("[collect] Watching live ClassLoaderDataGraph for %u s...\n", opts.collectSec);
        const std::size_t newly = szd::SdkExporter::RunLiveCollector(
            rt, opts.collectSec, opts.collectCachePath, resolved, opts.verbose);
        std::printf("[collect] Captured %zu newly loaded class(es); saved cache -> %s\n",
                    newly, opts.collectCachePath.c_str());
    }

    szd::StalzoneResolver resolver(rt);
    const bool ok = resolver.ResolveAll(resolved, opts.verbose);
    resolver.PrintSummary(resolved);
    szd::SdkExporter::PrintSdkSummary(resolved);

    if (!opts.noReport) {
        if (szd::SdkExporter::WriteFullJsonReport(opts.outReportPath, layout, resolved)) {
            std::printf("[out] wrote %s\n", opts.outReportPath.c_str());
        } else {
            std::fprintf(stderr, "[out] failed to write %s\n", opts.outReportPath.c_str());
        }
        if (szd::SdkExporter::WriteFullTextReport(opts.outTextPath, proc.Pid(), proc.ProcessPath(), layout, resolved, rt)) {
            std::printf("[out] wrote %s\n", opts.outTextPath.c_str());
        } else {
            std::fprintf(stderr, "[out] failed to write %s\n", opts.outTextPath.c_str());
        }
        if (szd::SdkExporter::WriteCppSdkHeader(opts.outHppPath, layout, resolved)) {
            std::printf("[out] wrote %s\n", opts.outHppPath.c_str());
        } else {
            std::fprintf(stderr, "[out] failed to write %s\n", opts.outHppPath.c_str());
        }
    }

    if (!opts.noReport && opts.dumpStrings) {
        if (resolver.WriteStringTableFile(opts.outStringsPath, resolved)) {
            std::printf("[out] wrote %s (%zu strings)\n", opts.outStringsPath.c_str(), resolved.stringTable.size());
        } else {
            std::fprintf(stderr, "[out] failed to write string table to %s\n", opts.outStringsPath.c_str());
        }
    }

    if (!opts.noReport && opts.dumpClasses) {
        szd::ClassDumpOptions cdOpts{};
        cdOpts.outputDir = opts.dumpClassesDir;
        cdOpts.filterSubstr = opts.dumpClassesFilter;
        cdOpts.includeLibraries = opts.dumpAllClasses;
        cdOpts.decodeMethods = true;
        szd::ClassDumpSummary cdSum{};
        if (!szd::ClassExporter::ExportAll(rt, layout, &resolved, cdOpts, cdSum, opts.verbose)) {
            std::fprintf(stderr, "[classes-dump] failed to export classes to %s\n", cdOpts.outputDir.c_str());
        }
    }

    bool verifyOk = true;
    if (opts.verify) {
        verifyOk = szd::SdkExporter::RunLiveVerification(rt, resolver, resolved);
    }

    if (opts.watch) {
        resolver.WatchLiveLoop(resolved);
    } else {
        PauseIfOwnConsole();
    }

    return (ok && verifyOk) ? 0 : 7;
}
