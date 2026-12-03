# sz_dumper

Внешний универсальный CLI-дампер и поведенческий рантайм-резолвер JVM для STALZONE на C++20 (Windows x64, без GUI и без захардкоженных оффсетов/RVA).

Все структуры HotSpot измеряются на живом процессе через эмуляцию в Unicorn 2.1.4 и кэшируются по SHA-256 `jvm.dll`, а игровые классы, шифрованные координаты, телеметрия и матрицы восстанавливаются динамически из байткода, пула констант и JIT-кода.

## Возможности

- **Dynamic HotSpot Layout:** автоматическое определение `narrow_shift`, смещений `Klass` / `oop` / `ConstantPool` / `ConstantPoolCache` / `Method` / `ConstMethod` / `FieldInfo` под любую сборку `jvm.dll`.
- **String Decryptor & Opcode Learning:** поиск расшифрованной таблицы строк в куче, чтение `String` (`coder=0` Latin-1 и `coder=1` UTF-16LE с суррогатными парами -> UTF-8) и обучение опкодов байткода на живых вызовах.
- **Авто-расшифровка координат `Entity` (`posX`, `posY`, `posZ`):** эмуляция JIT-геттеров `Entity` в Unicorn и символьный анализ конвейеров `add`/`sub`/`xor`/`rol`/`ror` с мульти-сущностной проверкой по объектам `World`.
- **Телеметрия игрока и мира:** `Minecraft`, `LocalPlayer`, `EntityPlayer` (реальный никнейм), `LivingEntity` (`DataEntry -> Float` здоровье), `LivingBase` (`yaw`/`pitch`), контейнеры `World` (`[arr, size, keys]`).
- **Авто-раскладка `Matrix4f` `[m00..m33]`:** восстановление всех 16 оффсетов column-major без хардкода и семантическая классификация статических матриц (`ViewMatrix`, `PerspectiveProjection`, `ObliqueProjection`, `GuiOrtho`, `Transform`, `Rotation`).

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
   - `sz_dump.txt` — подробный текстовый отчёт (layout HotSpot, классы, поля, кодеки координат, телеметрия, раскладка `Matrix4f`, список сущностей с координатами и матрицы).
   - `sz_dump_report.json` — машиночитаемый JSON.
   - `jvm_layout_cache.json` — кэш измеренного layout по SHA-256 `jvm.dll`.

```text
--proc <name.exe>     Указать имя процесса вручную (по умолчанию автопоиск stalzonew.exe / stalzone.exe / jvm.dll)
--pid <pid>           Подключиться по PID (dec или hex)
--classes [substr]    Список загруженных классов SystemClassLoader (с опциональным фильтром)
--class <name>        Подробный дамп класса (SuperChain, CP strings, объявленные поля)
--obj <hex[,hex..]>   Инспекция живых JVM-объектов по VA в куче (классы, поля, вложенные объекты, массивы)
--grep <substr>       Поиск подстроки в ConstantPool всех загруженных классов
--strings [path]      Сохранить всю расшифрованную таблицу строк (по умолчанию sz_strings.txt)
--watch               Живой мониторинг XYZ / Yaw-Pitch / HP / Entities / ViewMatrix в одной строке консоли
--cache <path>        Путь к JSON-кэшу layout (по умолчанию jvm_layout_cache.json)
--no-cache            Перемерить HotSpot layout заново без использования кэша
--out <path>          Путь для JSON-отчёта (по умолчанию sz_dump_report.json)
--out-txt <path>      Путь для текстового отчёта (по умолчанию sz_dump.txt)
--no-report           Не записывать файлы отчётов
--quiet               Минимальный вывод в консоль
-h, --help            Показать справку
```
