cmake_minimum_required(VERSION 3.24)
cmake_policy(SET CMP0091 NEW)

project(sz_dumper VERSION 3.3.0 LANGUAGES CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "sz_dumper targets Windows x64 only.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

include(FetchContent)

set(SZ_SAVED_BUILD_SHARED "${BUILD_SHARED_LIBS}")
set(BUILD_SHARED_LIBS OFF)
set(UNICORN_BUILD_TESTS OFF CACHE BOOL "Disable Unicorn tests" FORCE)
set(UNICORN_INSTALL OFF CACHE BOOL "Disable Unicorn install" FORCE)
set(UNICORN_ARCH "x86" CACHE STRING "Build only x86/x64 Unicorn backend" FORCE)

FetchContent_Declare(
    unicorn
    URL https://github.com/unicorn-engine/unicorn/archive/refs/tags/2.1.4.tar.gz
    URL_HASH SHA256=ea8863f095a0136388694e5a6063afd9bb7650e30243dd6251af59c5ce5601f4
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
FetchContent_MakeAvailable(unicorn)
set(BUILD_SHARED_LIBS "${SZ_SAVED_BUILD_SHARED}")

set(SZ_DUMPER_COMMON_SOURCES
    src/common/CryptoUtil.hpp
    src/common/CryptoUtil.cpp
    src/common/JsonUtil.hpp
    src/common/JsonUtil.cpp
    src/common/StringUtil.hpp
    src/common/StringUtil.cpp
    src/core/DmaBackend.hpp
    src/core/DmaBackend.cpp
    src/core/DmaInternal.hpp
    src/core/DmaMemoryMap.cpp
    src/core/DmaRuntimeLoader.cpp
    src/core/MemoryAccessor.hpp
    src/core/ProcessReader.hpp
    src/core/ProcessReader.cpp
    src/core/RenderDetector.hpp
    src/core/RenderDetector.cpp
    src/emu/RemoteEmulator.hpp
    src/emu/RemoteEmulator.cpp
    src/native/NativeAnalyzer.hpp
    src/native/NativeAnalyzer.cpp
    src/jvm/JvmConstantPool.cpp
    src/jvm/JvmLayout.hpp
    src/jvm/JvmLayoutCache.cpp
    src/jvm/JvmLayoutDiscovery.cpp
    src/jvm/JvmLayoutInternal.hpp
    src/jvm/JvmMethodLayout.cpp
    src/jvm/JvmRuntime.hpp
    src/jvm/JvmRuntime.cpp
    src/resolver/BytecodeDecoder.cpp
    src/resolver/ClassExporter.hpp
    src/resolver/ClassExporter.cpp
    src/resolver/CodecVm.cpp
    src/resolver/StalzoneLiveReader.cpp
    src/resolver/StalzoneReport.cpp
    src/resolver/StalzoneResolver.hpp
    src/resolver/StalzoneResolverInternal.hpp
    src/resolver/StalzoneResolver.cpp
    src/resolver/StaticAnalyzer.hpp
    src/resolver/StaticAnalyzer.cpp
    src/resolver/SdkResolverCommon.hpp
    src/resolver/SdkResolverCommon.cpp
    src/resolver/SdkResolvers.hpp
    src/resolver/SdkResolvers.cpp
    src/resolver/SdkResolversCore.cpp
    src/resolver/SdkResolversWorld.cpp
    src/resolver/SdkResolversAnim.cpp
    src/resolver/SdkExporter.hpp
    src/resolver/SdkExporter.cpp
    src/resources/ResourceIds.hpp
)

set(SZ_DUMPER_SOURCES
    src/main.cpp
    ${SZ_DUMPER_COMMON_SOURCES}
)

option(SZ_BUILD_TESTS "Build standalone sz_dumper unit tests" ON)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/runtime/vmm.dll" AND
   EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/runtime/leechcore.dll" AND
   EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/runtime/FTD3XX.dll" AND
   EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/runtime/FTD3XXWU.dll" AND
   EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/runtime/vcruntime140.dll")
    list(APPEND SZ_DUMPER_SOURCES src/resources/dma_runtime.rc)
    message(STATUS "Embedding Universal MemProcFS/LeechCore DMA runtime DLLs into sz_dumper resources")
endif()

add_executable(sz_dumper ${SZ_DUMPER_SOURCES})

target_include_directories(sz_dumper PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

target_compile_definitions(sz_dumper PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    UNICODE
    _UNICODE
)

if(MSVC)
    target_compile_options(sz_dumper PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:/W4>
        $<$<COMPILE_LANGUAGE:CXX>:/permissive->
        $<$<COMPILE_LANGUAGE:CXX>:/EHsc>
        $<$<COMPILE_LANGUAGE:CXX>:/utf-8>
    )
endif()

target_link_libraries(sz_dumper PRIVATE
    unicorn
    bcrypt
    psapi
)

set_target_properties(sz_dumper PROPERTIES
    OUTPUT_NAME "sz_dumper"
)

if(SZ_BUILD_TESTS)
    enable_testing()
    add_executable(sz_dumper_tests
        tests/sz_dumper_tests.cpp
        ${SZ_DUMPER_COMMON_SOURCES}
    )
    target_include_directories(sz_dumper_tests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )
    target_compile_definitions(sz_dumper_tests PRIVATE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        UNICODE
        _UNICODE
    )
    if(MSVC)
        target_compile_options(sz_dumper_tests PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:/W4>
            $<$<COMPILE_LANGUAGE:CXX>:/permissive->
            $<$<COMPILE_LANGUAGE:CXX>:/EHsc>
            $<$<COMPILE_LANGUAGE:CXX>:/utf-8>
        )
    endif()
    target_link_libraries(sz_dumper_tests PRIVATE
        unicorn
        bcrypt
        psapi
    )
    add_test(NAME sz_dumper_unit_tests COMMAND sz_dumper_tests)
endif()
