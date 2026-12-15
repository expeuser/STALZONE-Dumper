#pragma once

#include "core/MemoryAccessor.hpp"

#include <string>
#include <string_view>
#include <vector>

namespace szd {

class ProcessReader;

enum class ClientEngine {
    Unknown,
    JvmHotSpot,
    NativeRust
};

enum class RenderApi {
    Unknown,
    DirectX12,
    DirectX11,
    Vulkan,
    OpenGL
};

struct RenderDetectionResult {
    ClientEngine engine = ClientEngine::Unknown;
    std::string engineName = "unknown";
    std::string engineEvidence;

    RenderApi api = RenderApi::Unknown;
    std::string apiName = "unknown";     // "dx12", "dx11", "vulkan", "opengl", "unknown"
    std::string apiLabel = "Unknown";    // "DirectX 12", "DirectX 11", "Vulkan", "OpenGL", "Unknown"
    int confidence = 0;

    std::string commandLine;
    std::string commandLineApi;
    std::string configFilePath;
    std::string configFileApi;
    std::string clientEdition;           // "ru", "global", or ""

    std::vector<RemoteModuleInfo> graphicsModules;
    std::vector<std::string> compiledBackends; // e.g. "Dx12", "Vulkan", "Gl"
    std::vector<std::string> signals;
};

[[nodiscard]] const char* ClientEngineName(ClientEngine engine) noexcept;
[[nodiscard]] const char* RenderApiShortName(RenderApi api) noexcept;
[[nodiscard]] const char* RenderApiDisplayLabel(RenderApi api) noexcept;
[[nodiscard]] RenderApi ParseRenderApiToken(std::string_view token) noexcept;

// Searches up to 3 parent directories from gameFileOrDir for `sc_render_backend`.
[[nodiscard]] std::string FindRenderBackendConfigNear(
    std::string_view gameFileOrDir,
    std::string* outConfigPath = nullptr
);

// Pure signal-based engine and render API classifier (usable offline and in unit tests).
[[nodiscard]] RenderDetectionResult ClassifyEngineAndRender(
    const std::vector<RemoteModuleInfo>& modules,
    std::string_view processPath,
    std::string_view commandLine,
    std::string_view configFileApi = {},
    std::string_view configFilePath = {},
    const std::vector<std::string>& compiledBackends = {}
);

// Live process engine & render API auto-detection (RPM or DMA).
[[nodiscard]] RenderDetectionResult DetectLiveEngineAndRender(
    const ProcessReader& proc,
    const std::vector<std::string>& compiledBackends = {}
);

} // namespace szd
