#include "core/ProcessReader.hpp"
#include "emu/RemoteEmulator.hpp"
#include "jvm/JvmLayout.hpp"
#include "jvm/JvmRuntime.hpp"
#include "resolver/StalzoneResolver.hpp"

#include <Windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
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
    std::string procName;
    std::uint32_t pid = 0;
    std::string classFilter;
    bool listClasses = false;
    std::string inspectClass;
    std::vector<std::uintptr_t> inspectObjs;
    std::string grepNeedle;
    bool dumpStrings = false;
    std::string outStringsPath = "sz_strings.txt";
    bool watch = false;
    bool allowCache = true;
    std::string cachePath = "jvm_layout_cache.json";
    std::string outReportPath = "sz_dump_report.json";
    std::string outTextPath = "sz_dump.txt";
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
        "sz_dumper - External Universal Non-Static STALZONE JVM Dumper & Resolver (CLI)\n"
        "Usage: %s [options]\n\n"
        "Target selection:\n"
        "  --proc <name.exe>     Process name to attach (default: auto stalzonew.exe / stalzone.exe / jvm.dll)\n"
        "  --pid <pid>           Attach directly by decimal or hex PID\n\n"
        "Modes & inspection:\n"
        "  --classes [substr]    List loaded SystemClassLoader classes (optional case-insensitive filter)\n"
        "  --class <name>        Dump SuperChain, CP strings, and declared fields for class (dot or slash)\n"
        "  --obj <hex[,hex..]>   Inspect live heap object(s): class chain, fields, sub-objects, arrays\n"
        "  --grep <substr>       Search all loaded classes CP UTF-8 strings for substring\n"
        "  --strings [path]      Dump full decrypted strings.dat table (default: sz_strings.txt)\n"
        "  --watch               Live terminal watch loop for LocalPlayer/World/Entities/Matrices (Ctrl+C exits)\n\n"
        "Cache & output (relative paths resolve next to sz_dumper.exe):\n"
        "  --cache <path>        HotSpot layout cache JSON (default: jvm_layout_cache.json)\n"
        "  --no-cache            Force fresh dynamic HotSpot + Unicorn layout discovery\n"
        "  --out <path>          Write resolved JSON report (default: sz_dump_report.json)\n"
        "  --out-txt <path>      Write human-readable dump report (default: sz_dump.txt)\n"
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
        } else if (arg == "--watch") {
            opts.watch = true;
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
    const auto mptrs = rt.ReadClassMethodPtrs(cls.klassVa);
    std::printf("  methods (%zu):\n", mptrs.size());
    for (std::size_t mi = 0; mi < mptrs.size(); ++mi) {
        std::uintptr_t m = mptrs[mi];
        auto cm = rt.Proc().Read<std::uintptr_t>(m + rt.Layout().methodConstMethod, true).value_or(0);
        std::uint64_t q[14]{};
        (void)rt.Proc().ReadCached(m, q, sizeof(q));
        if (mptrs.size() > 24 && q[4] == 0) continue;
        std::uint8_t jit[192]{};
        bool hasJit = (q[4] != 0 && q[7] >= (1ULL << 30) && rt.Proc().ReadCached(static_cast<std::uintptr_t>(q[7]), jit, sizeof(jit)));
        if (mptrs.size() > 24) {
            if (!hasJit) continue;
            // Filter to small getter/coord-like methods or ones touching +0x18..+0x90
            bool interesting = false;
            for (std::size_t k = 0; k + 3 < sizeof(jit); ++k) {
                if ((jit[k] == 0xB8 && jit[k+1] == 0xF0 && jit[k+2] == 0x7E) || // 182612 Klass* low?
                    (jit[k] == 0x8B && jit[k+1] == 0x82 && jit[k+2] == 0x90 && jit[k+3] == 0x00) ||
                    (jit[k] == 0x42 && (jit[k+1] == 0x18 || jit[k+1] == 0x20 || jit[k+1] == 0x28 || jit[k+1] == 0x30))) {
                    interesting = true;
                    break;
                }
            }
            if (!interesting) continue;
        }
        std::printf("    [m#%zu] Method*=0x%llX CM=0x%llX q4=0x%llX q7=0x%llX\n",
                    mi,
                    static_cast<unsigned long long>(m),
                    static_cast<unsigned long long>(cm),
                    static_cast<unsigned long long>(q[4]),
                    static_cast<unsigned long long>(q[7]));
        if (hasJit) {
            std::printf("       JIT@q7=0x%llX:", static_cast<unsigned long long>(q[7]));
            for (std::size_t k = 0; k < sizeof(jit); ++k) std::printf(" %02X", jit[k]);
            std::printf("\n");
            for (std::size_t k = 0; k + 5 <= sizeof(jit); ++k) {
                if (jit[k] == 0xB8 && jit[k+1] == 0x50 && jit[k+2] == 0xB3 && jit[k+3] == 0x32 && jit[k+4] == 0xC0) {
                    for (std::size_t j = k + 5; j + 5 <= sizeof(jit) && j < k + 24; ++j) {
                        if (jit[j] == 0xE8) {
                            std::int32_t rel = 0;
                            std::memcpy(&rel, &jit[j + 1], 4);
                            std::uintptr_t dst = static_cast<std::uintptr_t>(q[7] + j + 5 + rel);
                            std::uint8_t stub[64]{};
                            (void)rt.Proc().ReadCached(dst, stub, sizeof(stub));
                            std::printf("       CALL stub@0x%llX:", static_cast<unsigned long long>(dst));
                            for (std::size_t s = 0; s < sizeof(stub); ++s) std::printf(" %02X", stub[s]);
                            std::printf("\n");
                            break;
                        }
                    }
                    break;
                }
            }
        }
    }
    const auto methodsCode = rt.ReadClassMethodBytecodes(cls.klassVa);
    std::printf("  methods bytecodes (%zu):\n", methodsCode.size());
    for (std::size_t mi = 0; mi < (std::min<std::size_t>)(methodsCode.size(), 16); ++mi) {
        std::printf("    [m#%zu len=%zu]", mi, methodsCode[mi].size());
        const std::size_t cap = (std::min<std::size_t>)(methodsCode[mi].size(), 64);
        for (std::size_t bi = 0; bi < cap; ++bi) {
            std::printf(" %02X", methodsCode[mi][bi]);
        }
        std::printf("\n");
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

    szd::ProcessReader proc;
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
        PauseIfOwnConsole();
        return 2;
    }

    std::printf("[proc] attached pid=%u path=%s\n", proc.Pid(), proc.ProcessPath().c_str());
    if (auto jvm = proc.FindModule("jvm.dll")) {
        std::printf("[proc] jvm.dll base=0x%llX size=0x%zX (.text=0x%llX..0x%llX .rdata=0x%llX..0x%llX)\n",
                    static_cast<unsigned long long>(jvm->base),
                    jvm->imageSize,
                    static_cast<unsigned long long>(jvm->textStart),
                    static_cast<unsigned long long>(jvm->textEnd),
                    static_cast<unsigned long long>(jvm->rdataStart),
                    static_cast<unsigned long long>(jvm->rdataEnd));
    } else {
        std::fprintf(stderr, "[proc] jvm.dll not loaded in target process\n");
        PauseIfOwnConsole();
        return 3;
    }

    opts.cachePath = ResolveExeRelative(opts.cachePath);
    opts.outReportPath = ResolveExeRelative(opts.outReportPath);
    opts.outTextPath = ResolveExeRelative(opts.outTextPath);
    opts.outStringsPath = ResolveExeRelative(opts.outStringsPath);

    szd::RemoteEmulator emu(proc);
    szd::JvmLayout layout{};
    if (!szd::DiscoverJvmLayout(proc, emu, layout, err, opts.cachePath, opts.allowCache, opts.verbose)) {
        std::fprintf(stderr, "[layout] discovery failed: %s\n", err.c_str());
        PauseIfOwnConsole();
        return 4;
    }
    szd::PrintJvmLayout(layout);

    szd::JvmRuntime rt(proc, emu, layout);
    if (!rt.Initialize(err)) {
        std::fprintf(stderr, "[jvm] runtime init failed: %s\n", err.c_str());
        PauseIfOwnConsole();
        return 5;
    }
    std::printf("[jvm] SystemClassLoader classes discovered: %zu\n", rt.Classes().size());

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
                std::printf("  0x%012llX  %s%s\n",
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
        const auto* cls = rt.FindClass(opts.inspectClass);
        if (!cls) {
            std::fprintf(stderr, "[class] not found: %s\n", opts.inspectClass.c_str());
            return 6;
        }
        PrintClassInspection(rt, *cls);
        return 0;
    }

    if (!opts.inspectObjs.empty()) {
        for (std::uintptr_t va : opts.inspectObjs) {
            PrintObjectInspection(rt, va);
        }
        return 0;
    }

    szd::StalzoneResolver resolver(rt);
    szd::StalzoneResolvedMap resolved{};
    const bool ok = resolver.ResolveAll(resolved, opts.verbose);
    resolver.PrintSummary(resolved);

    if (!opts.noReport) {
        if (resolver.WriteJsonReport(opts.outReportPath, layout, resolved)) {
            std::printf("[out] wrote %s\n", opts.outReportPath.c_str());
        } else {
            std::fprintf(stderr, "[out] failed to write %s\n", opts.outReportPath.c_str());
        }
        if (resolver.WriteTextReport(opts.outTextPath, proc.Pid(), proc.ProcessPath(), layout, resolved)) {
            std::printf("[out] wrote %s\n", opts.outTextPath.c_str());
        } else {
            std::fprintf(stderr, "[out] failed to write %s\n", opts.outTextPath.c_str());
        }
    }

    if (opts.dumpStrings) {
        if (resolver.WriteStringTableFile(opts.outStringsPath, resolved)) {
            std::printf("[out] wrote %s (%zu strings)\n", opts.outStringsPath.c_str(), resolved.stringTable.size());
        } else {
            std::fprintf(stderr, "[out] failed to write string table to %s\n", opts.outStringsPath.c_str());
        }
    }

    if (opts.watch) {
        resolver.WatchLiveLoop(resolved);
    } else {
        PauseIfOwnConsole();
    }

    return ok ? 0 : 7;
}
