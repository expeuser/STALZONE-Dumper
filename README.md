# sz_dumper

Внешний универсальный CLI-дампер и гибридный рантайм + статический резолвер JVM SDK и нативного Rust-клиента STALZONE на C++20 (Windows x64, без GUI и без захардкоженных оффсетов/RVA).

Поддерживает как классический JVM-клиент (`stalzonew.exe` / `stalzone.exe` с `jvm.dll`), так и обновлённый нативный Rust-клиент (`stalzoner.exe`, `sr_client.pdb`, без JVM, транспорт `Protos` UDP и `wgpu` рендер) с автоматическим определением движка (`jvm` / `native`) и графического API (**DirectX 12**, **Vulkan**, **DirectX 11**, **OpenGL**).

Для JVM-клиента структуры HotSpot (включая динамический поиск декодеров имён и сигнатур `Method`/`ConstMethod`) измеряются на живом процессе через эмуляцию в Unicorn 2.1.4 и кэшируются по SHA-256 `jvm.dll`, а игровые классы, методы, поля (включая holder-цепочки), кодеки координат и матрицы восстанавливаются одновременно из живой кучи/JIT и перекрёстного статического графа байткода. Для нативного клиента без JVM извлекаются PDB/RSDS, таблица функций `.pdata`, WGSL-шейдеры (`Camera` / `view_projection`), якоря `Protos` и пакеты `exbo.*`, крейты `crates/sr-*` и RIP-relative XREF-функции (вживую через `--dma`/`--rpm` или оффлайн через `--bin`).

## Возможности

- **Dual-Engine (`v3.3.0`, JVM + Native Rust) & Render Auto-Detect:** автоматическое распознавание движка клиента (`jvm.dll` HotSpot vs нативный `stalzoner.exe` без JVM) и активного графического бэкенда (**DirectX 12**, **Vulkan**, **DirectX 11**, **OpenGL**) по загруженным модулям процесса (`d3d12.dll`/`d3d12core.dll`, `vulkan-1.dll`, `d3d11.dll`, `opengl32.dll`), аргументам командной строки (`--graphics-api`), файлу конфигурации `sc_render_backend` и `wgpu-hal` маркерам.
- **Native Rust / Protos / WGSL Analyzer (`--bin` / live):** при отсутствии `jvm.dll` (включая обновлённый `stalzoner.exe` с `Protos` UDP) `sz_dumper` автоматически переключается в нативный режим: извлекает PDB (`RSDS`), 64k+ `.pdata` функций, WGSL-структуры `Camera` (`view_projection` / `gl_view_projection`), транспортные и пакетные якоря `Protos` (`exbo.*`), каталог крейтов `crates/sr-*` и разрешает RIP-relative XREF-функции из `.text` (работает как в живой памяти через `--dma`/`--rpm`, так и оффлайн по бинарнику через `--bin [path|auto]`).
- **Dual-Mode (`v3.2.0`, RPM + Universal DMA):** один и тот же движок работает как с основного ПК через `ReadProcessMemory` (`--rpm`, без внешних DLL), так и со второго ПК через универсальный MemProcFS/LeechCore DMA (`--dma [device]` / `--device` / `--memmap`) со встроенными `vmm.dll`/`leechcore.dll`/`FTD3XX*.dll`, автопробингом популярных плат (**CaptainDMA 35T/75T/100T**, **ScreamerM2/R1/R2/M2x4**, **PCIeSquirrel**, **Enigma X1**, **ZDMA**, **StarkDMA**, **RaptorDMA**, **Xilinx SP605/AC701**, **FT2232H**, **USB3380**, **RawUDP** и кастомных `leechcore_device_*.dll`), `4 КБ` page cache + `VMMDLL_Scatter` батчингом и TEB-сканом через VAD/VFS без WinAPI. При запуске двойным кликом без флагов появляется выбор режима `[1] Standard / [2] DMA / [3] Offline PE`.
- **Dynamic HotSpot Layout (`v4`) + All-ClassLoader Discovery:** автоматическое определение `narrow_shift`, `Klass` / `oop` / `ConstantPool` / `ConstantPoolCache` / `Method` / `ConstMethod` (декодеры `name`/`sig` находятся через эмуляцию без RVA), сбор классов по **всем `ClassLoaderData`** (`Bootstrap`, `SystemClassLoader` и динамические/временные child-лоадеры) с режимом добора `--collect` и автоматической самопроверкой кэша (`>= 100` классов) с переоткрытием при устаревании.
- **Live Bytecode Decoder & Postfix Codec VM (`v2.4.0`):** декодирование перестановленных живых опкодов байткода STALZONE (`ConstMethod`), прямых `ldc`/`ldc_w`, quickened `ConstantPoolCache` / `resolved_references`, свёртывания расшифрованных строк, `(II)`-трассировщик полиморфных холдер-методов с захватом `this.codec` поля и `key`-аргументов, а также полноценная стековая **VM `CodecProgram`** (`CompileCodecProgram` / `EvalCodecProgram` / `sz_sdk::codec_vm::RunCodec`) с поддержкой `imul`, `ishr`, `ineg`, `l*`, `i2l`/`l2i`/`i2*` для произвольных `double`/`float`/`int`/`long` шифров.
- **Hybrid Static + Runtime Resolvers (`v2.4.0`):** объединение живого обхода кучи/JIT и перекрёстного статического графа байткода (с полем `variants[]` в JSON-отчёте и автоопределением сборки `kClientEdition` `global`/`ru`):
  - **Core & World:** `Minecraft` (`instance`, `getInstance`, `player`, `getPlayer`, `world`, `getWorld`, `timer`), `Timer` (`getPartialTicks`, `partialTicks`), `LocalPlayer`, `WorldClient`, `World` (`players` с гарантированной статической привязкой через `World.getPlayerByName`, `rayTraceBlocks*`, `snapshotEntityPosition`, контейнеры с ролями `"players"`/`"entities"`/`"other"`), `EntityPlayer` (`name` включая 1-hop holder-цепочки, `inventory`, `getInventory`, `getName`), `LivingEntity` (`getHealth`, `healthEntry`, `DataEntry`, `canSeeEntity`), `LivingBase`, `EntityBase`, `Entity`.
  - **Coordinates:** `Entity.rawX/Y/Z`, `Entity.rawPrevX/Y/Z`, `Entity.xorCoordKey` / `Entity.positionKey`, `Entity.getInterpolatedPosition`, `Vector3d`, `Vector3dc`; истинная раскладка `(X, Y, Z)` выравнивается по строке `Entity.toString` (`"x=%.2f, y=%.2f, z=%.2f"`), а `DecodeAxisValue` / `sz_sdk::codecs` поддерживают pure-RPM фоллбэк и полные `CodecProgram`-ы для всех 6 осей (`PosX/Y/Z` + `PosPrevX/Y/Z`).
  - **Inventory, Items & Detectors:** `InventoryPlayer` (`mainInventory`, `armorMap`, `currentItem`, `getCurrentItem`, `getStackInSlot`), `ItemStack` (`getItem`, `getDisplayName`, `stackSize`, `damageOrMeta`), `Item` (`id`, `getId`, `registryArray`), `DetectorManager`, `MetalDetectorInfo` (и опциональные якоря `EntityItem`/`SignalDetectorItem`).
  - **Matrices & Camera:** `Matrix4f` (`m00..m33`, col-major раскладка с поддержкой прямых `putfield` в `<init>(16F)` и post-static переклассификацией `staticMatrices`), `ProjectionStack.current`, `ModelViewStack.current`, `ViewCapture.viewProjection`, все 4 поля поворота `LivingBase.yaw` / `pitch` / `prevYaw` / `prevPitch` (прямые, holder+`this.codec` с чтением конкретного runtime `Klass`, JIT и pure-RPM `CodecProgram` `DecodeYaw`/`DecodePrevYaw`/`DecodePitch`/`DecodePrevPitch`) и `getEyeHeight`.
  - **Visibility, Factions & Skeleton/Animation:** `Raycast`, `BlockRayHit`, `PlayerPartyComponent` (`idEntry`), `PlayerAllianceComponent`, `Alliance` (`id`, `name`, `color`, `getId`, `getDisplayName`, `getRelation`, `getRelationToPlayer`), `AllianceRelation` (`betweenPlayers`), `Npc` (`factionInfo`, `animation`, `isSneaking`, `NpcFactionDefinition`, `NpcFactionInfo`, `NpcFactionInfo.getLocalDisposition`, `NpcFactionDisposition`), `NpcAnimation`, `Skeleton`, `SkeletonState`, `SkeletonPoseSource` (`getPose`), `Bone`, `Vector3f`, `Quaternionf`, `AnimationContext` (`skeleton`, `skeletonState`, `poseSource`), `AnimationPoseSource` (`getSkeleton`), `DynamicAnimationContext`, `PlayerAnimationLookup`, `PlayerAnimation`, `CharacterAnimation`, `BodyModel` (`isReady`, `getController`, `controller`), `CharacterAnimationController`, `Mutant`, `MutantAnimationHandler` (`getAnimationHandler`, `context`), `EntityPositionSource`, `MutantBonePositionSource`, `ItemAnimationHandler`, `SkeletonDebugRenderer`.
- **SDK Exports, Full Decrypted Class Dumper & Self-Test (`--verify`):** при каждом обычном прогоне автоматически создаются: подробный `sz_dump.txt`, JSON `sz_dump_report.json`, единый C++20 header `sz_sdk.hpp` (`sz_sdk::classes`, `sz_sdk::fields` с именами/дескрипторами для JNI, `sz_sdk::methods`, `sz_sdk::codec_vm`, `sz_sdk::codecs`, `sz_sdk::telemetry`, `sz_sdk::matrix`, `sz_sdk::world`), полная расшифрованная таблица строк `sz_strings.txt`, а также папка **`sz_classes/` со всеми классами игры** (`.java`-стабы с расшифрованными строками и вызовами внутри каждого метода, `classes.json`, `index.txt` и all-in-one заголовок `sz_internal_sdk.hpp` с `FieldChainMeta` и готовыми JNI-хелперами). Доступна 11-шаговая живая самопроверка `--verify`.

## Сборка из исходников

Требования:
- Windows 10/11 (x64)
- Visual Studio 2022/2026 (MSVC x64, C++20)
- CMake `>= 3.24` (Ninja или MSBuild; Unicorn `2.1.4` скачивается автоматически через `FetchContent`)
- Для встроенного DMA-рантайма (опционально): положите `vmm.dll`, `leechcore.dll`, `FTD3XX.dll` и `FTD3XXWU.dll` в `runtime/` перед сборкой (либо рядом с `sz_dumper.exe` после сборки; без них сборка тоже проходит и работает в `--rpm` режиме).

```bat
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
ctest --test-dir build --output-on-failure
```

Готовый статический бинарник собирается в `build\sz_dumper.exe` (`/MT`, без внешних DLL).

## Быстрый старт и флаги CLI

1. Запустите STALZONE (`stalzonew.exe` / `stalzone.exe`).
2. Запустите `sz_dumper.exe` — процесс игры и `jvm.dll` определяются автоматически.
3. Рядом с `sz_dumper.exe` автоматически создадутся отчёты и классы:
   - `sz_dump.txt` — подробный текстовый отчёт (layout HotSpot, SDK-классы/методы/поля, варианты, кодеки координат, телеметрия, раскладка `Matrix4f`, матрицы, динамические классы).
   - `sz_dump_report.json` — машиночитаемый JSON (`sdk_classes`, `sdk_methods`, `sdk_fields`, `variants[]`, `dynamic_classes`).
   - `sz_sdk.hpp` — готовый C++20 заголовок с оффсетами, декодерами и именами/дескрипторами для внешнего и внутреннего ридера.
   - `sz_strings.txt` — полная расшифрованная таблица строк.
   - `sz_classes/` — автоматический дамп всех классов игры (`stubs/*.java` с расшифрованными строками/вызовами, `classes.json`, `index.txt` и `sz_internal_sdk.hpp` с готовыми JNI-структурами и кодеками).
   - `jvm_layout_cache.json` — кэш измеренного layout по `jvm.dll`.

```text
--rpm                 Принудительно локальный режим ReadProcessMemory (без меню выбора)
--dma [device]        Универсальный DMA-режим (по умолчанию auto: FT601 fpga / algo=0,2,3,1 / ft2232h / usb3380; алиасы: captain, screamer, squirrel, enigma, zdma, algo0..3)
--device <arg>        Явная строка устройства LeechCore/MemProcFS (включает --dma)
--memmap <path|auto>  Файл карты физической памяти (mmap.txt) или 'auto' для MemProcFS
--bin [path|auto]     Оффлайн PE-анализ нативного клиента (например, stalzoner.exe без запуска/EAC)
--native              Принудительно использовать нативный анализатор без JVM (по умолчанию авто-детект)
--proc <name.exe>     Указать имя процесса вручную (по умолчанию автопоиск stalzonew.exe / stalzone.exe / stalzoner.exe)
--pid <pid>           Подключиться по PID (dec или hex)
--classes [substr]    Список всех загруженных классов по всем ClassLoaderData (с фильтром и тегом [sys]/[dyn]/[boot])
--class <name>        Подробный дамп класса (SuperChain, CP strings, поля, декодированные методы и вызовы)
--disasm <cls> [m]    Дизассемблер декодированного байткода класса или отдельного метода
--obj <hex[,hex..]>   Инспекция живых JVM-объектов по VA в куче (классы, поля, вложенные объекты, массивы)
--grep <substr>       Поиск подстроки в ConstantPool всех загруженных классов
--strings [path]      Сохранить всю расшифрованную таблицу строк (по умолчанию авто -> sz_strings.txt)
--dump-classes [dir]  Свой путь для дампа всех классов игры (по умолчанию авто -> sz_classes)
--dump-classes-filter <s> Фильтр имён классов для дампа классов
--dump-all-classes    Включить JDK и библиотечные классы в дамп классов
--no-classes          Не выгружать папку sz_classes/
--collect [sec]       Сбор динамически/временно подгружаемых классов за N сек (по умолчанию 5s)
--collect-cache <p>   Файл накопительного кэша динамических классов (по умолчанию sz_collect_cache.txt)
--watch               Живой мониторинг XYZ / Yaw-Pitch / HP / Entities / ViewMatrix в одной строке консоли
--verify              Самопроверка (11/11): декодеры, игрок, имя, XYZ, углы, HP, мир, матрицы, SDK и CodecVM
--diag [path]         Диагностика окружения, прав, attach, jvm.dll, HotSpot layout и калибровки байткода (по умолчанию sz_diag.txt)
--cache <path>        Путь к JSON-кэшу layout (по умолчанию jvm_layout_cache.json)
--no-cache            Перемерить HotSpot layout заново без использования кэша
--out <path>          Путь для JSON-отчёта (по умолчанию sz_dump_report.json)
--out-txt <path>      Путь для текстового отчёта (по умолчанию sz_dump.txt)
--out-hpp <path>      Путь для C++20 SDK-хедера (по умолчанию sz_sdk.hpp)
--no-report           Не записывать файлы отчётов
--quiet               Минимальный вывод в консоль
-h, --help            Показать справку
```
