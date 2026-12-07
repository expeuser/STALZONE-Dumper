#include "core/ProcessReader.hpp"
#include "jvm/JvmLayout.hpp"
#include "resolver/ClassExporter.hpp"
#include "resolver/SdkExporter.hpp"
#include "resolver/StalzoneResolver.hpp"
#include "resolver/StaticAnalyzer.hpp"

#include <Windows.h>
#include <bit>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

int gPassed = 0;
int gFailed = 0;

void Check(bool cond, const char* name) {
    if (cond) {
        ++gPassed;
        std::printf("  [PASS] %s\n", name);
    } else {
        ++gFailed;
        std::fprintf(stderr, "  [FAIL] %s\n", name);
    }
}

szd::DecodedInsn MakeOp(std::uint8_t stdOp, std::int32_t intVal = 0, bool isNum = false) {
    szd::DecodedInsn ins{};
    ins.stdOp = stdOp;
    ins.rawOp = stdOp;
    ins.intVal = intVal;
    ins.isNumericConst = isNum;
    return ins;
}

szd::DecodedInsn MakeLoad(std::int32_t slot) {
    szd::DecodedInsn ins{};
    ins.stdOp = 0x15; // iload
    ins.isLocalLoad = true;
    ins.intVal = slot;
    return ins;
}

szd::DecodedInsn MakeStore(std::int32_t slot) {
    szd::DecodedInsn ins{};
    ins.stdOp = 0x36; // istore
    ins.isLocalStore = true;
    ins.intVal = slot;
    return ins;
}

void TestCodecVmAndCompiler() {
    // 1. Compile and run a 32-bit float bit-rotation + XOR codec: ((v ^ key) + 5) >>> 5 | (((v ^ key) + 5) << -5)
    std::vector<szd::DecodedInsn> insns;
    insns.push_back(MakeLoad(1));                 // value
    insns.push_back(MakeLoad(2));                 // key
    insns.push_back(MakeOp(0x82));                // ixor
    insns.push_back(MakeOp(0x10, 5, true));       // bipush 5
    insns.push_back(MakeOp(0x60));                // iadd
    insns.push_back(MakeStore(3));                // istore tmp
    insns.push_back(MakeLoad(3));                 // iload tmp
    insns.push_back(MakeOp(0x10, 5, true));       // bipush 5
    insns.push_back(MakeOp(0x7C));                // iushr
    insns.push_back(MakeLoad(3));                 // iload tmp
    insns.push_back(MakeOp(0x10, 5, true));       // bipush 5
    insns.push_back(MakeOp(0x74));                // ineg
    insns.push_back(MakeOp(0x78));                // ishl
    insns.push_back(MakeOp(0x80));                // ior
    insns.push_back(MakeOp(0xAC));                // ireturn

    szd::CodecProgram prog{};
    const bool compiled = szd::BytecodeDecoder::CompileCodecProgram(insns, 'F', 0x12345678, false, prog);
    Check(compiled && prog.valid && !prog.insns.empty(), "CompileCodecProgram compiles bit-rotation float cipher");

    const float expectedFloat = 42.5f;
    const std::uint32_t expectedBits = std::bit_cast<std::uint32_t>(expectedFloat);
    const std::uint32_t invRot = std::rotl(expectedBits, 5);
    const std::uint32_t rawBits = (invRot - 5U) ^ 0x12345678U;

    std::uint64_t decodedBits = 0;
    const bool evalOk = szd::EvalCodecProgram(prog, rawBits, 0x12345678, decodedBits);
    const float decodedFloat = std::bit_cast<float>(static_cast<std::uint32_t>(decodedBits & 0xFFFFFFFFULL));
    Check(evalOk && decodedFloat == expectedFloat, "EvalCodecProgram round-trips compiled float cipher");

    // 2. Reject malformed stack underflow / overflow programs safely
    szd::CodecProgram badUnderflow{};
    badUnderflow.valid = true;
    badUnderflow.type = 'I';
    badUnderflow.insns = { szd::CodecInsn{ szd::CodecOp::IAdd, 0 } };
    std::uint64_t out = 0;
    Check(!szd::EvalCodecProgram(badUnderflow, 1, 2, out), "EvalCodecProgram rejects stack underflow");

    szd::CodecProgram badOverflow{};
    badOverflow.valid = true;
    badOverflow.type = 'I';
    badOverflow.insns.assign(65, szd::CodecInsn{ szd::CodecOp::IConst, 1 });
    Check(!szd::EvalCodecProgram(badOverflow, 1, 2, out), "EvalCodecProgram rejects stack overflow");
}

void TestDescriptorHelpers() {
    Check(szd::ReturnDescriptorOf("(L1187527270;ID)Ljava/lang/String;") == "Ljava/lang/String;",
          "ReturnDescriptorOf parses complex method descriptor");
    const auto args = szd::ArgDescriptorsOf("([IJDLjava/lang/String;)V");
    Check(args.size() == 4 && args[0] == "[I" && args[1] == "J" && args[2] == "D" && args[3] == "Ljava/lang/String;",
          "ArgDescriptorsOf splits array/primitive/object params");
    Check(szd::DescriptorInternalName("L736076972;") == "736076972",
          "DescriptorInternalName strips L and ;");
}

void TestClassExporterHelpers() {
    Check(szd::ClassExporter::IsLibraryClass("java/lang/Object"), "IsLibraryClass detects java/");
    Check(szd::ClassExporter::IsLibraryClass("[L736076972;"), "IsLibraryClass detects arrays");
    Check(!szd::ClassExporter::IsLibraryClass("736076972"), "IsLibraryClass keeps obfuscated game class");
    Check(!szd::ClassExporter::IsLibraryClass("net/stalzone/EntityPlayer"), "IsLibraryClass keeps game package class");

    Check(szd::ClassExporter::JvmDescriptorToJavaType("[Ljava/lang/String;") == "String[]",
          "JvmDescriptorToJavaType formats String[]");
    Check(szd::ClassExporter::JvmDescriptorToJavaType("[[D") == "double[][]",
          "JvmDescriptorToJavaType formats 2D double array");
    Check(szd::ClassExporter::FormatMethodJavaSignature("get", "(ILjava/lang/String;)Z", 0x0009U) ==
              "public static boolean get(int arg0, String arg1)",
          "FormatMethodJavaSignature formats public static method");
    Check(szd::ClassExporter::SanitizeStubRelPath("../../evil:cls*name") == "evil_cls_name.java",
          "SanitizeStubRelPath strips traversal and illegal chars");
}

void TestProcessReaderSelfAndCache() {
    szd::ProcessReader proc;
    std::string err;
    const bool attached = proc.AttachByPid(GetCurrentProcessId(), err);
    Check(attached && proc.Pid() == GetCurrentProcessId(), "ProcessReader attaches to self PID");

    const auto k32 = proc.FindModule("kernel32.dll");
    Check(k32.has_value() && k32->base != 0, "ProcessReader finds kernel32.dll");
    if (k32.has_value()) {
        const std::string peId = proc.ComputeModulePeFingerprint(*k32);
        Check(peId.size() == 64, "ComputeModulePeFingerprint produces 64-char SHA-256 hex");
    }

    const std::uint64_t magicValue = 0xCAFEBABEDEADBEEFULL;
    std::uint64_t readBack = 0;
    const bool readOk = proc.ReadCached(reinterpret_cast<std::uintptr_t>(&magicValue), &readBack, sizeof(readBack));
    Check(readOk && readBack == magicValue && proc.CachedPageCount() == 1,
          "ProcessReader ReadCached reads self stack page and caches 1 page");

    const std::size_t beforeFail = proc.CachedPageCount();
    const auto badOpt = proc.Read<std::uint64_t>(0x10000ULL, true);
    Check(!badOpt.has_value() && proc.CachedPageCount() == beforeFail,
          "ProcessReader does not permanently cache failed pages");
}

void TestSdkHeaderGeneration() {
    szd::JvmLayout layout{};
    layout.jvmSha256 = "0123456789abcdef";
    layout.narrowShift = 3;

    szd::StalzoneResolvedMap map{};
    map.clientEdition = "ru";
    map.PutSdkClass("Minecraft", "736076972", 0x7C007B028ULL, 96, "static", "test");
    map.PutSdkField("Minecraft.instance", "Minecraft", "736076972", "g", "L736076972;", 0x74U, true, 96, "static", "test");

    const auto tmpPath = std::filesystem::temp_directory_path() / "sz_dumper_test_sdk.hpp";
    const bool wrote = szd::SdkExporter::WriteCppSdkHeader(tmpPath.string(), layout, map);
    Check(wrote, "SdkExporter::WriteCppSdkHeader writes header");

    std::ifstream in(tmpPath);
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::error_code ec;
    std::filesystem::remove(tmpPath, ec);

    Check(content.find("Minecraft_instance_name  = \"g\";") != std::string::npos ||
              content.find("Minecraft_instance_name   = \"g\";") != std::string::npos,
          "Generated header emits JNI field name metadata");
    Check(content.find("Minecraft_instance_desc   = \"L736076972;\";") != std::string::npos,
          "Generated header emits JNI field descriptor metadata");
    Check(content.find("if (sp >= 64) return rawBits;") != std::string::npos &&
              content.find("if (sp < 2) return rawBits;") != std::string::npos,
          "Generated RunCodec includes stack overflow and underflow guards");

    // Verify WriteSharedSdkBody works for sz_internal_sdk.hpp reuse too
    std::string sharedBody;
    {
        const auto tmpShared = std::filesystem::temp_directory_path() / "sz_dumper_test_shared.hpp";
        {
            std::ofstream sharedOut(tmpShared, std::ios::trunc);
            szd::SdkExporter::WriteSharedSdkBody(sharedOut, layout, map);
        }
        std::ifstream sharedIn(tmpShared);
        sharedBody.assign((std::istreambuf_iterator<char>(sharedIn)), std::istreambuf_iterator<char>());
        std::filesystem::remove(tmpShared, ec);
    }
    Check(sharedBody.find("namespace sz_sdk") != std::string::npos &&
              sharedBody.find("namespace codec_vm") != std::string::npos,
          "WriteSharedSdkBody emits full sz_sdk + codec_vm namespaces");
}

void TestMacroOpcodesAndMultiHolderExport() {
    szd::BytecodeDecoder dec;
    dec.LoadStaticDefaults();
    auto decodeMacroPair = [&](std::uint8_t opFwd, std::uint8_t selFwd,
                               std::uint8_t opRev, std::uint8_t selRev,
                               char kind, std::uint64_t val, std::uint64_t mask = ~0ULL) -> bool {
        szd::JavaMethod mf{}, mr{};
        mf.bytecodes = { opFwd, selFwd };
        mr.bytecodes = { opRev, selRev };
        const auto dFwd = dec.Decode(mf, nullptr);
        const auto dRev = dec.Decode(mr, nullptr);
        if (dFwd.empty() || dRev.empty()) return false;

        const bool wide = (kind == 'D' || kind == 'J');
        const std::uint8_t ldOp = wide ? 0x18 : 0x15;
        const std::uint8_t retOp = wide ? 0xAF : 0xAC;

        auto makeProg = [&](const std::vector<szd::DecodedInsn>& body, szd::CodecProgram& outProg) -> bool {
            std::vector<szd::DecodedInsn> full;
            full.push_back(MakeOp(ldOp, 1));
            full.back().isLocalLoad = true;
            for (const auto& di : body) full.push_back(di);
            full.push_back(MakeOp(retOp));
            return szd::BytecodeDecoder::CompileCodecProgram(full, kind, 0, false, outProg);
        };

        szd::CodecProgram pFwd{}, pRev{};
        if (!makeProg(dFwd, pFwd) || !makeProg(dRev, pRev)) return false;
        std::uint64_t mid = 0, back = 0;
        if (!szd::EvalCodecProgram(pFwd, val, 0, mid)) return false;
        if (!szd::EvalCodecProgram(pRev, mid, 0, back)) return false;
        return (back & mask) == (val & mask);
    };

    Check(decodeMacroPair(0xD0, 0xE3, 0xD0, 0x37, 'D', 0x40BC9C43126E978DULL),
          "Macro 0xD0 sel=0xE3 / 0x37 round-trips 64-bit double bits");
    Check(decodeMacroPair(0x51, 0x16, 0x94, 0x1A, 'D', 0x4050400000000000ULL),
          "Macro 0x51 sel=0x16 / 0x94 sel=0x1A round-trips 64-bit double bits");
    Check(decodeMacroPair(0x51, 0x44, 0x94, 0xD0, 'D', 0xC0A39F5395810625ULL),
          "Macro 0x51 sel=0x44 / 0x94 sel=0xD0 round-trips 64-bit double bits");
    Check(decodeMacroPair(0x7D, 0x63, 0x7D, 0xC0, 'F', 0xC317D7A9ULL, 0xFFFFFFFFULL),
          "Macro 0x7D sel=0x63 / 0xC0 round-trips 32-bit int bits");
    Check(decodeMacroPair(0x7D, 0x98, 0x7D, 0xD6, 'F', 0x40066671ULL, 0xFFFFFFFFULL),
          "Macro 0x7D sel=0x98 / 0xD6 round-trips 32-bit int bits");
    Check(decodeMacroPair(0x4F, 0x3A, 0x4F, 0xC3, 'I', 0xBEEF0123ULL, 0xFFFFULL),
          "Macro 0x4F sel=0x3A / 0xC3 round-trips 16-bit int bits");
    Check(decodeMacroPair(0x36, 0x3A, 0x36, 0x45, 'I', 0x123456ABULL, 0xFFULL),
          "Macro 0x36 sel=0x3A / 0x45 round-trips 8-bit int bits");

    // Multi-holder coordinate export (holder 0x64 for X/prevX, holder 0x78 for Y/Z, direct for prevY/prevZ)
    szd::JvmLayout layout{};
    layout.jvmSha256 = "0123456789abcdef";
    layout.narrowShift = 3;
    szd::StalzoneResolvedMap map{};
    auto fillCodec = [](szd::CoordAxisCodec& c, const char* name, bool viaH, std::uint32_t entOff, std::uint32_t inOff) {
        c.valid = true;
        c.axisName = name;
        c.viaHolder = viaH;
        c.entityFieldOff = entOff;
        c.holderInnerOff = inOff;
        c.program.valid = true;
        c.program.type = 'D';
        c.program.insns = { szd::CodecInsn{ szd::CodecOp::Value, 0LL } };
    };
    fillCodec(map.coordX, "posX", true, 0x64U, 0x20U);
    fillCodec(map.coordY, "posY", true, 0x78U, 0x10U);
    fillCodec(map.coordZ, "posZ", true, 0x78U, 0x18U);
    fillCodec(map.coordPrevX, "prevX", true, 0x64U, 0x10U);
    fillCodec(map.coordPrevY, "prevY", false, 0x20U, 0x0U);
    fillCodec(map.coordPrevZ, "prevZ", false, 0x18U, 0x0U);

    const auto tmpPath = std::filesystem::temp_directory_path() / "sz_dumper_test_multiholder.hpp";
    const bool wrote = szd::SdkExporter::WriteCppSdkHeader(tmpPath.string(), layout, map);
    std::ifstream in(tmpPath);
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::error_code ec;
    std::filesystem::remove(tmpPath, ec);
    Check(wrote &&
              content.find("kPosXEntityOff = 0x64U;") != std::string::npos &&
              content.find("kPosYEntityOff = 0x78U;") != std::string::npos &&
              content.find("kPosZEntityOff = 0x78U;") != std::string::npos &&
              content.find("kPosZInnerOff  = 0x18U;") != std::string::npos &&
              content.find("kPosPrevXEntityOff = 0x64U;") != std::string::npos &&
              content.find("kPosPrevYEntityOff = 0x20U;") != std::string::npos &&
              content.find("kPosPrevZEntityOff = 0x18U;") != std::string::npos,
          "SdkExporter emits multi-holder PosX/Y/Z and PrevX/Y/Z offsets");
}

} // namespace

int main() {
    std::printf("Running sz_dumper unit tests...\n");
    TestCodecVmAndCompiler();
    TestDescriptorHelpers();
    TestClassExporterHelpers();
    TestProcessReaderSelfAndCache();
    TestSdkHeaderGeneration();
    TestMacroOpcodesAndMultiHolderExport();
    std::printf("Summary: %d passed, %d failed\n", gPassed, gFailed);
    return gFailed == 0 ? 0 : 1;
}
