#include "MockMemoryAccessor.hpp"
#include "common/JsonUtil.hpp"
#include "common/StringUtil.hpp"
#include "core/DmaInternal.hpp"
#include "core/ProcessReader.hpp"
#include "emu/RemoteEmulator.hpp"
#include "jvm/JvmLayout.hpp"
#include "jvm/JvmRuntime.hpp"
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

void TestCommonJsonAndStrings() {
    const std::string escaped = szd::EscapeJson("line1\n\"quoted\"\\tab\t");
    Check(escaped == "line1\\n\\\"quoted\\\"\\\\tab\\t", "EscapeJson escapes quotes, slashes, and controls");

    std::unordered_map<std::string, szd::JsonFlatValue> parsed;
    const bool okJson = szd::ParseFlatJsonObject(
        "{ \"b\": 42, \"a\": \"hello\\nworld\", \"big\": 33285996544, \"flag\": true }", parsed);
    std::uint32_t u32 = 0;
    std::uint64_t u64 = 0;
    const auto strVal = szd::JsonGetString(parsed, "a");
    Check(okJson && strVal.has_value() && *strVal == "hello\nworld" &&
              szd::JsonGetU32(parsed, "b", u32) && u32 == 42U &&
              szd::JsonGetU64(parsed, "big", u64) && u64 == 33285996544ULL,
          "ParseFlatJsonObject handles unordered keys, escapes, and 64-bit ints");

    Check(!szd::ParseFlatJsonObject("{ \"broken\": 123 ", parsed),
          "ParseFlatJsonObject rejects truncated JSON");

    std::uint64_t hx = 0;
    Check(szd::ParseHexU64("0x7FFE1234", hx) && hx == 0x7FFE1234ULL &&
              !szd::ParseHexU64("0xZZ", hx),
          "ParseHexU64 parses hex strings and rejects invalid digits");
    Check(szd::EqualsIgnoreCaseAscii("Jvm.DLL", "jvm.dll") &&
              szd::IsLibraryOrJdkClass("org/lwjgl/opengl/GL11") &&
              !szd::IsLibraryOrJdkClass("net/stalzone/Game"),
          "StringUtil helpers match ASCII case-insensitively and filter JDK libs");
}

void TestMockMemoryAndCrossPageReads() {
    auto mock = std::make_shared<szd::test::MockMemoryAccessor>();
    mock->ReserveSpace(0x100000ULL, 0x2000ULL);
    const std::uint64_t crossVal = 0x1122334455667788ULL;
    mock->WriteBytes(0x100FFCULL, &crossVal, sizeof(crossVal));

    IMAGE_DOS_HEADER dos{};
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = 0x80;
    IMAGE_NT_HEADERS64 nt{};
    nt.Signature = IMAGE_NT_SIGNATURE;
    nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt.FileHeader.TimeDateStamp = 0x6789ABCDU;
    nt.OptionalHeader.SizeOfImage = 0x200000U;
    mock->ReserveSpace(0x7FF00000ULL, 0x1000ULL, MEM_IMAGE, PAGE_READONLY);
    mock->WriteBytes(0x7FF00000ULL, &dos, sizeof(dos));
    mock->WriteBytes(0x7FF00080ULL, &nt, sizeof(nt));
    mock->modules.push_back(szd::RemoteModuleInfo{ "jvm.dll", "C:\\jvm.dll", 0x7FF00000ULL, 0x200000ULL, 0x6789ABCDU, 0, 0, 0, 0 });

    szd::ProcessReader reader(mock);
    Check(reader.IsAttached() && reader.Pid() == 1337 && reader.Mode() == szd::AccessMode::Custom,
          "ProcessReader attaches to MockMemoryAccessor");

    const auto readCross = reader.Read<std::uint64_t>(0x100FFCULL, true);
    Check(readCross.has_value() && *readCross == crossVal && reader.CachedPageCount() == 2,
          "ProcessReader ReadCached crosses 4KB page boundary and caches 2 pages");

    const auto mod = reader.FindModule("JVM.DLL");
    const std::string peFp = mod.has_value() ? reader.ComputeModulePeFingerprint(*mod) : std::string{};
    Check(mod.has_value() && mod->base == 0x7FF00000ULL && peFp.size() == 64,
          "ProcessReader resolves mock module and computes 64-char PE fingerprint");
}

void TestDmaMemoryMapParsers() {
    const std::string pteSample =
        "00000007c0000000-00000007c00fffff rw  Private\n"
        "00000007c0200000-00000007c020ffff rx  Private\n";
    const auto ptes = szd::dma_detail::ParsePteText(pteSample);
    Check(ptes.size() == 2 && ptes[0].start == 0x7C0000000ULL && ptes[0].end == 0x7C0100000ULL &&
              ptes[0].protect == PAGE_READWRITE && ptes[1].protect == PAGE_EXECUTE_READ,
          "DmaMemoryMap ParsePteText parses hex ranges and protections");

    szd::dma_detail::VadSpan largeVad{};
    largeVad.start = 0x7C0000000ULL;
    largeVad.end = 0x800000000ULL; // 1 GB
    largeVad.type = MEM_PRIVATE;
    largeVad.protect = PAGE_READWRITE;
    largeVad.isLargePriv = true;
    const auto regions = szd::dma_detail::BuildMergedRegions({ largeVad }, ptes);
    Check(regions.size() == 4 &&
              regions[0].state == MEM_COMMIT && regions[0].size == 0x100000ULL &&
              regions[1].state == MEM_RESERVE && regions[1].base == 0x7C0100000ULL &&
              regions[2].state == MEM_COMMIT && regions[2].base == 0x7C0200000ULL &&
              regions[3].state == MEM_RESERVE && regions[3].allocBase == 0x7C0000000ULL,
          "DmaMemoryMap BuildMergedRegions splits 1GB private VAD around committed PTEs");

    std::vector<std::uintptr_t> tebs;
    std::unordered_set<std::uintptr_t> seen;
    szd::dma_detail::ParseThreadsTextTebs(
        "# header\n  1 1234 -- 000000a1b2c30000 : state\n  2 1235 -- 000000a1b2c32000 : state\n",
        tebs, seen);
    Check(tebs.size() == 2 && tebs[0] == 0xA1B2C30000ULL && tebs[1] == 0xA1B2C32000ULL,
          "DmaMemoryMap ParseThreadsTextTebs extracts page-aligned TEBs");
}

void TestJvmLayoutCacheAndRuntimeMock() {
    szd::JvmLayout layout{};
    layout.jvmSha256 = "aaaa1111";
    layout.jvmPeId = "bbbb2222";
    layout.version = 4;
    layout.narrowShift = 3;
    layout.narrowKlassBase = 0;
    layout.klassNext = 16;
    layout.klassLoaderData = 48;
    layout.klassMirror = 152;
    layout.klassSuper = 192;
    layout.klassArrayElement = 232;
    layout.klassFieldCount = 448;
    layout.klassMethodCount = 304;
    layout.mirrorKlass = 80;
    layout.mirrorName = 20;
    layout.mirrorClassLoader = 28;
    layout.stringValue = 12;
    layout.stringCoder = 20;
    layout.loaderDataClasses = 48;
    layout.classLoaderData = 64;
    layout.classLoaderScl = 116;
    layout.cpTags = 16;
    layout.cpHolder = 40;
    layout.cpSymbols = 80;
    layout.cpCache = 64;
    layout.cpUtf8Tag = 10;
    layout.symbolHeader = 6;
    layout.slotConstantPool = 9;
    layout.slotFieldArray = 20;
    layout.slotMethodArray = 21;
    layout.methodNameDecoderRva = 0x1000;
    layout.methodSigDecoderRva = 0x2000;
    layout.methodConstMethod = 40;
    layout.methodFlags = 16;
    layout.cmConstants = 64;
    layout.cmSizeWords = 12;
    layout.cmSizeOfParameters = 32;
    layout.cmCodeOffset = 72;
    layout.fieldStride = 9;
    layout.fieldFlags = 0;
    layout.fieldName = 4;
    layout.fieldSignature = 1;
    layout.fieldOffset = 5;
    layout.fieldInitval = 3;
    layout.classSpaceStart = 0x7C0000000ULL;
    layout.classSpaceEnd = 0x800000000ULL;

    const auto cacheFile = std::filesystem::temp_directory_path() / "sz_dumper_test_layout_cache.json";
    const bool saved = szd::SaveJvmLayoutCache(cacheFile.string(), layout);
    szd::JvmLayout loaded{};
    const bool hitExact = szd::TryLoadJvmLayoutCache(cacheFile.string(), "aaaa1111", "bbbb2222", loaded);
    const bool missSha = szd::TryLoadJvmLayoutCache(cacheFile.string(), "cccc3333", "bbbb2222", loaded);
    std::error_code ec;
    std::filesystem::remove(cacheFile, ec);

    Check(saved && hitExact && loaded.klassFieldCount == 448 &&
              loaded.ClassSpaceEnd() == 0x800000000ULL && !missSha,
          "JvmLayoutCache saves/loads layout and invalidates on SHA mismatch");

    // Mock JVM heap objects: ReadObjectKlass, ReadArraySlots, and Latin1/UTF-16 ReadJavaString
    auto mock = std::make_shared<szd::test::MockMemoryAccessor>();
    mock->ReserveSpace(0x200000ULL, 0x4000ULL);
    // Compressed Klass* at +8: 0x00100000 -> << 3 = 0x800000
    mock->WriteVal<std::uint32_t>(0x200108ULL, 0x00100000U);

    // Latin1 string at 0x201000, byte[] at 0x202000 (narrow ref = 0x202000 >> 3 = 0x40400)
    mock->WriteVal<std::uint32_t>(0x201000ULL + layout.stringValue, 0x40400U);
    mock->WriteVal<std::uint8_t>(0x201000ULL + layout.stringCoder, 0);
    mock->WriteVal<std::uint32_t>(0x202000ULL + 12, 5U);
    mock->WriteBytes(0x202000ULL + 16, "Hello", 5);

    // UTF-16 string with surrogate pair U+1F600 (D83D DE00 -> F0 9F 98 80) at 0x201200, byte[] at 0x202200
    mock->WriteVal<std::uint32_t>(0x201200ULL + layout.stringValue, 0x40440U);
    mock->WriteVal<std::uint8_t>(0x201200ULL + layout.stringCoder, 1);
    mock->WriteVal<std::uint32_t>(0x202200ULL + 12, 4U);
    const std::uint8_t utf16Bytes[4] = { 0x3D, 0xD8, 0x00, 0xDE };
    mock->WriteBytes(0x202200ULL + 16, utf16Bytes, 4);

    // Object[] at 0x203000 pointing to both strings
    mock->WriteVal<std::uint32_t>(0x203000ULL + 12, 2U);
    mock->WriteVal<std::uint32_t>(0x203000ULL + 16, static_cast<std::uint32_t>(0x201000ULL >> 3));
    mock->WriteVal<std::uint32_t>(0x203000ULL + 20, static_cast<std::uint32_t>(0x201200ULL >> 3));

    szd::ProcessReader proc(mock);
    szd::RemoteEmulator emu(proc);
    szd::JvmRuntime rt(proc, emu, layout);

    const std::uintptr_t decodedKlass = rt.ReadObjectKlass(0x200100ULL);
    const auto sLatin1 = rt.ReadJavaString(0x201000ULL);
    const auto sUtf16 = rt.ReadJavaString(0x201200ULL);
    const auto arrSlots = rt.ReadArraySlots(0x203000ULL, 16);
    Check(decodedKlass == 0x800000ULL &&
              sLatin1.has_value() && *sLatin1 == "Hello" &&
              sUtf16.has_value() && *sUtf16 == "\xF0\x9F\x98\x80" &&
              arrSlots.has_value() && arrSlots->size() == 2 &&
              (*arrSlots)[0] == 0x201000ULL && (*arrSlots)[1] == 0x201200ULL,
          "JvmRuntime decodes compressed Klass, Latin1/UTF-16 strings, and Object[] slots");
}

void TestBytecodeDecoderModes() {
    szd::BytecodeDecoder dec;
    dec.LoadStandardJvmDefaults();
    szd::ConstantPoolData cp{};
    cp.classes[5] = "java/lang/StringBuilder";
    cp.strings[10] = "@";
    cp.memberRefs[15] = szd::CpMemberRef{ true, true, false, "java/lang/Integer", "toHexString", "(I)Ljava/lang/String;" };

    szd::JavaMethod m{};
    // new #5; ldc #10; invokestatic #15; areturn
    m.bytecodes = { 0xBB, 0x00, 0x05, 0x12, 0x0A, 0xB8, 0x00, 0x0F, 0xB0 };
    const auto insns = dec.Decode(m, &cp);
    Check(dec.IsUsingStandardOpcodes() && insns.size() == 4 &&
              insns[0].stdOp == 0xBB && insns[0].typeName == "java/lang/StringBuilder" &&
              insns[1].stdOp == 0x12 && insns[1].stringVal == "@" &&
              insns[2].stdOp == 0xB8 && insns[2].memberRef.name == "toHexString" &&
              insns[3].stdOp == 0xB0,
          "BytecodeDecoder decodes standard unpermuted JVM bytecodes cleanly");

    dec.LoadStaticDefaults();
    szd::ConstantPoolData cpPerm{};
    cpPerm.hasCache = true;
    cpPerm.cache.resize(2);
    cpPerm.cache[1].cpIndex = 7;
    cpPerm.memberRefs[7] = szd::CpMemberRef{ true, false, false, "Entity", "posX", "D" };
    cpPerm.referenceMap = { 3 };
    cpPerm.strings[3] = "anchor";

    szd::JavaMethod mp{};
    // fused aload_0+getfield (0xE0, unused, LE idx=1,0) + fast_aldc (0xE6, ridx=0) + return (0x7C)
    mp.bytecodes = { 0xE0, 0x00, 0x01, 0x00, 0xE6, 0x00, 0x7C };
    const auto pInsns = dec.Decode(mp, &cpPerm);
    Check(!dec.IsUsingStandardOpcodes() && pInsns.size() == 4 &&
              pInsns[0].stdOp == 0x2A && pInsns[0].isFusedAload0Getfield &&
              pInsns[1].stdOp == 0xB4 && pInsns[1].memberRef.name == "posX" &&
              pInsns[2].stdOp == 0x13 && pInsns[2].stringVal == "anchor" &&
              pInsns[3].stdOp == 0xB1,
          "BytecodeDecoder decodes fused aload_0+getfield and fast_aldc in permuted mode");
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
    TestCommonJsonAndStrings();
    TestMockMemoryAndCrossPageReads();
    TestDmaMemoryMapParsers();
    TestJvmLayoutCacheAndRuntimeMock();
    TestBytecodeDecoderModes();
    std::printf("Summary: %d passed, %d failed\n", gPassed, gFailed);
    return gFailed == 0 ? 0 : 1;
}
