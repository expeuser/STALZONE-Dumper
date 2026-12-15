# Changelog

## v3.3.0 (2026-12-15)

### Added
- **Dual-Engine Auto-Detection (JVM HotSpot + Native Rust):** `sz_dumper` no longer aborts when `jvm.dll` is absent (such as the updated native Rust client `stalzoner.exe`). Automatically detects `JvmHotSpot` vs `NativeRust` across live `--rpm` / `--dma` processes and offline binaries.
- **Graphics Render API Auto-Detector (`RenderDetector`):** Automatically identifies active **DirectX 12**, **Vulkan**, **DirectX 11**, or **OpenGL** using weighted multi-signal analysis: loaded runtime modules (`d3d12.dll`/`d3d12core.dll`, `vulkan-1.dll`, `d3d11.dll`, `opengl32.dll`, `lwjgl_*.dll`, with reduced weight for static IAT `opengl32.dll` on native builds), process command-line `--graphics-api`, and `sc_render_backend` config discovery.
- **Native Rust, WGSL & `Protos` Analyzer (`NativeAnalyzer`):**
  - Extracts PE32+ metadata, CodeView `RSDS` PDB (`sr_client.pdb`, GUID/Age), `.pdata` `RUNTIME_FUNCTION` table, and compiled `wgpu-hal` backends (`Dx12`, `Vulkan`, `Gl`).
  - Extracts WGSL `Camera` uniform buffer layouts (`view_projection`, `gl_view_projection`, `@group/@binding`).
  - Indexes `Protos` UDP transport & stats anchors (`Using the Protos UDP transport`, `ProtosStreamStats`, `PacketRoxyProtosStats`) and `exbo.*` network packets.
  - Resolves 2-level RIP-relative `LEA`/`MOV` XREFs from `.text` into `.pdata` function boundaries `[begin..end]`.
  - Exports `sz_dump_report.json`, `sz_dump.txt`, `sz_sdk.hpp` (`sz_sdk::native`), and `sz_strings.txt`, plus supports `--grep`, `--diag`, and 8-step `--verify`.
- **Offline PE & EAC Fallback (`--bin`, `--native`, Menu `[3]`):** Added `--bin [path|auto]` and `--native`. In `--rpm` mode when live `VM_READ` is stripped by anti-cheat/EAC on `stalzoner.exe`, falls back cleanly to disk PE analysis while preserving live `PID`, command line, and render detection.
- **Unit Tests:** Expanded `sz_dumper_tests` from 48 to 58 tests covering `RenderDetector`, `NativeAnalyzer`, `wide` local flags, and `CodecVm` regression guards.

### Fixed
- **CodecVm (`ExtractCoordCodecSteps` / `ExtractFloatCipherSteps`):** Added missing `shl.lhs != shr.lhs` check when matching `Rol`, eliminated vector reference hazard before `push_back`, and rejected unrecognized `lor`/`ior`/`iand` instead of silently misclassifying them as `LShr`.
- **BytecodeDecoder:** Set `isLocalLoad` / `isLocalStore` flags for `wide` (`0xC4`) load/store instructions.
- **ProcessReader & DmaBackend:** Added `EnumerateModules()` and `ReadCommandLine()` (`NtQueryInformationProcess` / PEB fallback for RPM; VFS `modules.txt` + direct module probe for DMA), fixed `AttachByName` to continue past inaccessible duplicate PIDs, guarded `PrefetchRange` against integer wrap-around, and handled `Ctrl+C` cleanly in `--watch`.

## v3.2.0 (2026-12-09)
- Modular architecture split (`common/`, `core/`, `emu/`, `jvm/`, `resolver/`), `--diag` mode, JVM update hardening (`ComputeModulePeFingerprint`), and 48 unit tests with `MockMemoryAccessor`.

## v3.1.0 (2026-12-07)
- Full decrypted class dumper (`sz_classes/`), `sz_internal_sdk.hpp`, C2 macro opcodes, and cold layout fixes.

## v3.0.0-beta (2026-12-06)
- Universal Dual-Mode (`--rpm` + MemProcFS/LeechCore `--dma` with embedded runtime DLLs), codec, and `ldc` fixes.

## v2.4.0
- `CodecProgram` VM, concrete holder codec read, `World.players` tag, `prevXYZ`, and parity improvements.

## v2.3.0
- Tier-5 static+runtime coord/matrix/player/telemetry resolvers.
