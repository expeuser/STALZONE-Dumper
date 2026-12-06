# sz_dumper

Внешний универсальный CLI-дампер и гибридный рантайм + статический резолвер JVM SDK для STALZONE на C++20 (Windows x64, без GUI и без захардкоженных оффсетов/RVA).

Все структуры HotSpot (включая динамический поиск декодеров имён и сигнатур `Method`/`ConstMethod`) измеряются на живом процессе через эмуляцию в Unicorn 2.1.4 и кэшируются по SHA-256 `jvm.dll`, а игровые классы, методы, поля (включая holder-цепочки), кодеки координат и матрицы восстанавливаются одновременно из живой кучи/JIT и перекрёстного статического графа байткода.

## Возможности

- **Dual-Mode (`v3.0.0-beta`, RPM + Universal DMA):** один и тот же движок работает как с основного ПК через `ReadProcessMemory` (`--rpm`, без внешних DLL), так и со второго ПК через универсальный MemProcFS/LeechCore DMA (`--dma [device]` / `--device` / `--memmap`) со встроенными `vmm.dll`/`leechcore.dll`/`FTD3XX*.dll`, автопробингом популярных плат (**CaptainDMA 35T/75T/100T**, **ScreamerM2/R1/R2/M2x4**, **PCIeSquirrel**, **Enigma X1**, **ZDMA**, **StarkDMA**, **RaptorDMA**, **Xilinx SP605/AC701**, **FT2232H**, **USB3380**, **RawUDP** и кастомных `leechcore_device_*.dll`), `4 КБ` page cache + `VMMDLL_Scatter` батчингом и TEB-сканом через VAD/VFS без WinAPI. При запуске двойным кликом без флагов появляется выбор режима `[1] Standard / [2] DMA`.
- **Dynamic HotSpot Layout (`v4`) + All-ClassLoader Discovery:** автоматическое определение `narrow_shift`, `Klass` / `oop` / `ConstantPool` / `ConstantPoolCache` / `Method` / `ConstMethod` (декодеры `name`/`sig` находятся через эмуляцию без RVA), сбор классов по **всем `ClassLoaderData`** (`Bootstrap`, `SystemClassLoader` и динамические/временные child-лоадеры) с режимом добора `--collect` и автоматической самопроверкой кэша (`>= 100` классов) с переоткрытием при устаревании.
- **Live Bytecode Decoder & Postfix Codec VM (`v2.4.0`):** декодирование перестановленных живых опкодов байткода STALZONE (`ConstMethod`), прямых `ldc`/`ldc_w`, quickened `ConstantPoolCache` / `resolved_references`, свёртывания расшифрованных строк, `(II)`-трассировщик полиморфных холдер-методов с захватом `this.codec` поля и `key`-аргументов, а также полноценная стековая **VM `CodecProgram`** (`CompileCodecProgram` / `EvalCodecProgram` / `sz_sdk::codec_vm::RunCodec`) с поддержкой `imul`, `ishr`, `ineg`, `l*`, `i2l`/`l2i`/`i2*` для произвольных `double`/`float`/`int`/`long` шифров.
- **Hybrid Static + Runtime Resolvers (`v2.4.0`):** объединение живого обхода кучи/JIT и перекрёстного статического графа байткода (с полем `variants[]` в JSON-отчёте и автоопределением сборки `kClientEdition` `global`/`ru`):
  - **Core & World:** `Minecraft` (`instance`, `getInstance`, `player`, `getPlayer`, `world`, `getWorld`, `timer`), `Timer` (`getPartialTicks`, `partialTicks`), `LocalPlayer`, `WorldClient`, `World` (`players` с гарантированной статической привязкой через `World.getPlayerByName`, `rayTraceBlocks*`, `snapshotEntityPosition`, контейнеры с ролями `"players"`/`"entities"`/`"other"`), `EntityPlayer` (`name` включая 1-hop holder-цепочки, `inventory`, `getInventory`, `getName`), `LivingEntity` (`getHealth`, `healthEntry`, `DataEntry`, `canSeeEntity`), `LivingBase`, `EntityBase`, `Entity`.
  - **Coordinates:** `Entity.rawX/Y/Z`, `Entity.rawPrevX/Y/Z`, `Entity.xorCoordKey` / `Entity.positionKey`, `Entity.getInterpolatedPosition`, `Vector3d`, `Vector3dc`; истинная раскладка `(X, Y, Z)` выравнивается по строке `Entity.toString` (`"x=%.2f, y=%.2f, z=%.2f"`), а `DecodeAxisValue` / `sz_sdk::codecs` поддерживают pure-RPM фоллбэк и полные `CodecProgram`-ы для всех 6 осей (`PosX/Y/Z` + `PosPrevX/Y/Z`).
  - **Inventory, Items & Detectors:** `InventoryPlayer` (`mainInventory`, `armorMap`, `currentItem`, `getCurrentItem`, `getStackInSlot`), `ItemStack` (`getItem`, `getDisplayName`, `stackSize`, `damageOrMeta`), `Item` (`id`, `getId`, `registryArray`), `DetectorManager`, `MetalDetectorInfo` (и опциональные якоря `EntityItem`/`SignalDetectorItem`).
  - **Matrices & Camera:** `Matrix4f` (`m00..m33`, col-major раскладка с поддержкой прямых `putfield` в `<init>(16F)` и post-static переклассификацией `staticMatrices`), `ProjectionStack.current`, `ModelViewStack.current`, `ViewCapture.viewProjection`, все 4 поля поворота `LivingBase.yaw` / `pitch` / `prevYaw` / `prevPitch` (прямые, holder+`this.codec` с чтением конкретного runtime `Klass`, JIT и pure-RPM `CodecProgram` `DecodeYaw`/`DecodePrevYaw`/`DecodePitch`/`DecodePrevPitch`) и `getEyeHeight`.
  - **Visibility, Factions & Skeleton/Animation:** `Raycast`, `BlockRayHit`, `PlayerPartyComponent` (`idEntry`), `PlayerAllianceComponent`, `Alliance` (`id`, `name`, `color`, `getId`, `getDisplayName`, `getRelation`, `getRelationToPlayer`), `AllianceRelation` (`betweenPlayers`), `Npc` (`factionInfo`, `animation`, `isSneaking`, `NpcFactionDefinition`, `NpcFactionInfo`, `NpcFactionInfo.getLocalDisposition`, `NpcFactionDisposition`), `NpcAnimation`, `Skeleton`, `SkeletonState`, `SkeletonPoseSource` (`getPose`), `Bone`, `Vector3f`, `Quaternionf`, `AnimationContext` (`skeleton`, `skeletonState`, `poseSource`), `AnimationPoseSource` (`getSkeleton`), `DynamicAnimationContext`, `PlayerAnimationLookup`, `PlayerAnimation`, `CharacterAnimation`, `BodyModel` (`isReady`, `getController`, `controller`), `CharacterAnimationController`, `Mutant`, `MutantAnimationHandler` (`getAnimationHandler`, `context`), `EntityPositionSource`, `MutantBonePositionSource`, `ItemAnimationHandler`, `SkeletonDebugRenderer`.
- **SDK Exports & Self-Test (`--verify`):** подробный `sz_dump.txt` (с `[WORLD CONTAINERS]` и `[COORD CODECS & TELEMETRY]`), JSON `sz_dump_report.json` (`client_edition`, `variants[]`, `entity_codecs`, `static_matrices`), готовый C++20 header `sz_sdk.hpp` (`sz_sdk::codec_vm`, `sz_sdk::codecs`, `sz_sdk::telemetry`, `sz_sdk::matrix`, `sz_sdk::world`) и 11-шаговая живая самопроверка `--verify`.

## Сборка из исходников

Требования:
- Windows 10/11 (x64)
- Visual Studio 2022/2026 (MSVC x64, C++20)
- CMake `>= 3.24` (Ninja или MSBuild; Unicorn `2.1.4` скачивается автоматически через `FetchContent`)

```bat
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
```

Готовый статический бинарник собирается в `build\sz_dumper.exe` (`/MT`, без внешних DLL).

## Быстрый старт и флаги CLI

1. Запустите STALZONE (`stalzonew.exe` / `stalzone.exe`).
2. Запустите `sz_dumper.exe` — процесс игры и `jvm.dll` определяются автоматически.
3. Рядом с `sz_dumper.exe` создадутся отчёты:
   - `sz_dump.txt` — подробный текстовый отчёт (layout HotSpot, SDK-классы/методы/поля, варианты, кодеки координат, телеметрия, раскладка `Matrix4f`, матрицы, динамические классы).
   - `sz_dump_report.json` — машиночитаемый JSON (`sdk_classes`, `sdk_methods`, `sdk_fields`, `variants[]`, `dynamic_classes`).
   - `sz_sdk.hpp` — готовый C++20 заголовок с оффсетами и именами для внешнего ридера.
   - `jvm_layout_cache.json` — кэш измеренного layout по SHA-256 `jvm.dll`.

```text
--rpm                 Принудительно локальный режим ReadProcessMemory (без меню выбора)
--dma [device]        Универсальный DMA-режим (по умолчанию auto: FT601 fpga / algo=0,2,3,1 / ft2232h / usb3380; алиасы: captain, screamer, squirrel, enigma, zdma, algo0..3)
--device <arg>        Явная строка устройства LeechCore/MemProcFS (включает --dma)
--memmap <path|auto>  Файл карты физической памяти (mmap.txt) или 'auto' для MemProcFS
--proc <name.exe>     Указать имя процесса вручную (по умолчанию автопоиск stalzonew.exe / stalzone.exe / jvm.dll)
--pid <pid>           Подключиться по PID (dec или hex)
--classes [substr]    Список всех загруженных классов по всем ClassLoaderData (с фильтром и тегом [sys]/[dyn]/[boot])
--class <name>        Подробный дамп класса (SuperChain, CP strings, поля, декодированные методы и вызовы)
--disasm <cls> [m]    Дизассемблер декодированного байткода класса или отдельного метода
--obj <hex[,hex..]>   Инспекция живых JVM-объектов по VA в куче (классы, поля, вложенные объекты, массивы)
--grep <substr>       Поиск подстроки в ConstantPool всех загруженных классов
--strings [path]      Сохранить всю расшифрованную таблицу строк (по умолчанию sz_strings.txt)
--collect [sec]       Сбор динамически/временно подгружаемых классов за N сек (по умолчанию 5s)
--collect-cache <p>   Файл накопительного кэша динамических классов (по умолчанию sz_collect_cache.txt)
--watch               Живой мониторинг XYZ / Yaw-Pitch / HP / Entities / ViewMatrix в одной строке консоли
--verify              Самопроверка (11/11): декодеры, игрок, имя, XYZ, углы, HP, мир, матрицы, SDK и CodecVM
--cache <path>        Путь к JSON-кэшу layout (по умолчанию jvm_layout_cache.json)
--no-cache            Перемерить HotSpot layout заново без использования кэша
--out <path>          Путь для JSON-отчёта (по умолчанию sz_dump_report.json)
--out-txt <path>      Путь для текстового отчёта (по умолчанию sz_dump.txt)
--out-hpp <path>      Путь для C++20 SDK-хедера (по умолчанию sz_sdk.hpp)
--no-report           Не записывать файлы отчётов
--quiet               Минимальный вывод в консоль
-h, --help            Показать справку
```
