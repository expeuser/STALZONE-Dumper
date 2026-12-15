#include "core/RenderDetector.hpp"
#include "core/ProcessReader.hpp"
#include "common/StringUtil.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>

namespace szd {

namespace {

[[nodiscard]] std::string ExtractGraphicsApiFromCmdLine(std::string_view cmdLine) {
    if (cmdLine.empty()) return {};
    const std::string low = ToLowerAscii(cmdLine);
    const std::string_view key = "--graphics-api";
    std::size_t pos = low.find(key);
    while (pos != std::string::npos) {
        std::size_t cur = pos + key.size();
        if (cur < low.size() && (low[cur] == '=' || low[cur] == ' ' || low[cur] == '\t')) {
            while (cur < low.size() && (low[cur] == '=' || low[cur] == ' ' || low[cur] == '\t' || low[cur] == '"')) {
                ++cur;
            }
            const std::size_t start = cur;
            while (cur < low.size() && low[cur] != ' ' && low[cur] != '\t' && low[cur] != '"' && low[cur] != '\r' && low[cur] != '\n') {
                ++cur;
            }
            if (cur > start) {
                return low.substr(start, cur - start);
            }
        }
        pos = low.find(key, pos + key.size());
    }
    return {};
}

[[nodiscard]] std::string DetectClientEditionFromPaths(std::string_view p1, std::string_view p2) {
    for (std::string_view sv : { p1, p2 }) {
        const std::string low = ToLowerAscii(sv);
        if (low.find("bin_global") != std::string::npos) return "global";
        if (low.find("bin_ru") != std::string::npos) return "ru";
    }
    return {};
}

[[nodiscard]] bool IsGraphicsRuntimeModuleName(std::string_view lowerName) noexcept {
    static constexpr std::string_view kGraphicsDlls[] = {
        "d3d12.dll", "d3d12core.dll", "d3d11.dll", "dxgi.dll",
        "dxcompiler.dll", "dxil.dll", "vulkan-1.dll", "opengl32.dll",
        "glfw3_64.dll", "lwjgl_opengl.dll", "lwjgl_vulkan.dll",
        "amdvlk64.dll", "nvoglv64.dll"
    };
    for (std::string_view dll : kGraphicsDlls) {
        if (lowerName == dll) return true;
    }
    return false;
}

} // namespace

const char* ClientEngineName(ClientEngine engine) noexcept {
    switch (engine) {
    case ClientEngine::JvmHotSpot: return "jvm";
    case ClientEngine::NativeRust: return "native";
    default: return "unknown";
    }
}

const char* RenderApiShortName(RenderApi api) noexcept {
    switch (api) {
    case RenderApi::DirectX12: return "dx12";
    case RenderApi::DirectX11: return "dx11";
    case RenderApi::Vulkan:    return "vulkan";
    case RenderApi::OpenGL:    return "opengl";
    default:                   return "unknown";
    }
}

const char* RenderApiDisplayLabel(RenderApi api) noexcept {
    switch (api) {
    case RenderApi::DirectX12: return "DirectX 12";
    case RenderApi::DirectX11: return "DirectX 11";
    case RenderApi::Vulkan:    return "Vulkan";
    case RenderApi::OpenGL:    return "OpenGL";
    default:                   return "Unknown";
    }
}

RenderApi ParseRenderApiToken(std::string_view token) noexcept {
    const std::string low = ToLowerAscii(TrimAscii(token));
    if (low == "dx12" || low == "d3d12" || low == "directx12" || low == "direct3d12") {
        return RenderApi::DirectX12;
    }
    if (low == "dx11" || low == "d3d11" || low == "directx11" || low == "direct3d11") {
        return RenderApi::DirectX11;
    }
    if (low == "vulkan" || low == "vk") {
        return RenderApi::Vulkan;
    }
    if (low == "gl" || low == "opengl" || low == "gles" || low == "angle") {
        return RenderApi::OpenGL;
    }
    return RenderApi::Unknown;
}

std::string FindRenderBackendConfigNear(std::string_view gameFileOrDir, std::string* outConfigPath) {
    if (outConfigPath) outConfigPath->clear();
    if (gameFileOrDir.empty()) return {};

    std::error_code ec;
    std::filesystem::path cur(gameFileOrDir);
    if (!std::filesystem::is_directory(cur, ec)) {
        cur = cur.parent_path();
    }

    for (int depth = 0; depth < 4 && !cur.empty(); ++depth) {
        const std::filesystem::path cfg = cur / "sc_render_backend";
        if (std::filesystem::is_regular_file(cfg, ec)) {
            std::ifstream in(cfg, std::ios::binary);
            if (in) {
                std::string content;
                std::getline(in, content);
                content = std::string(TrimAscii(content));
                if (!content.empty()) {
                    if (outConfigPath) *outConfigPath = cfg.string();
                    return ToLowerAscii(content);
                }
            }
        }
        const std::filesystem::path parent = cur.parent_path();
        if (parent == cur) break;
        cur = parent;
    }
    return {};
}

RenderDetectionResult ClassifyEngineAndRender(
    const std::vector<RemoteModuleInfo>& modules,
    std::string_view processPath,
    std::string_view commandLine,
    std::string_view configFileApi,
    std::string_view configFilePath,
    const std::vector<std::string>& compiledBackends
) {
    RenderDetectionResult res{};
    res.commandLine = std::string(commandLine);
    res.configFileApi = std::string(configFileApi);
    res.configFilePath = std::string(configFilePath);
    res.compiledBackends = compiledBackends;
    res.clientEdition = DetectClientEditionFromPaths(processPath, commandLine);

    bool hasJvm = false;
    bool hasD3d12 = false;
    bool hasD3d11 = false;
    bool hasDxgi = false;
    bool hasDxCompiler = false;
    bool hasVulkan1 = false;
    bool hasOpengl32 = false;
    bool hasLwjglGl = false;
    bool hasLwjglVk = false;
    bool hasGlfw = false;

    for (const auto& m : modules) {
        const std::string low = ToLowerAscii(m.name);
        if (low == "jvm.dll") hasJvm = true;
        else if (low == "d3d12.dll" || low == "d3d12core.dll") hasD3d12 = true;
        else if (low == "d3d11.dll") hasD3d11 = true;
        else if (low == "dxgi.dll") hasDxgi = true;
        else if (low == "dxcompiler.dll" || low == "dxil.dll") hasDxCompiler = true;
        else if (low == "vulkan-1.dll") hasVulkan1 = true;
        else if (low == "opengl32.dll") hasOpengl32 = true;
        else if (low == "lwjgl_opengl.dll") hasLwjglGl = true;
        else if (low == "lwjgl_vulkan.dll") hasLwjglVk = true;
        else if (low == "glfw3_64.dll") hasGlfw = true;

        if (IsGraphicsRuntimeModuleName(low)) {
            res.graphicsModules.push_back(m);
        }
    }

    const std::string procLow = ToLowerAscii(processPath);
    if (hasJvm) {
        res.engine = ClientEngine::JvmHotSpot;
        res.engineName = ClientEngineName(res.engine);
        res.engineEvidence = "jvm.dll loaded in target process";
    } else if (procLow.find("stalzoner") != std::string::npos ||
               procLow.find("stalzone_rust") != std::string::npos ||
               !compiledBackends.empty() ||
               hasGlfw || hasDxCompiler || hasD3d12 || hasVulkan1 || hasDxgi) {
        res.engine = ClientEngine::NativeRust;
        res.engineName = ClientEngineName(res.engine);
        if (procLow.find("stalzoner") != std::string::npos) {
            res.engineEvidence = "native Rust client (stalzoner.exe, no jvm.dll)";
        } else if (!compiledBackends.empty()) {
            res.engineEvidence = "native non-JVM binary with wgpu/sr_render backends";
        } else {
            res.engineEvidence = "non-JVM process with native graphics modules";
        }
    } else if (!modules.empty()) {
        res.engine = ClientEngine::NativeRust;
        res.engineName = ClientEngineName(res.engine);
        res.engineEvidence = "non-JVM process (jvm.dll absent)";
    }

    int scoreDx12 = 0;
    int scoreDx11 = 0;
    int scoreVk = 0;
    int scoreGl = 0;

    auto addScore = [&](RenderApi api, int pts, const std::string& reason) {
        if (api == RenderApi::Unknown || pts == 0) return;
        switch (api) {
        case RenderApi::DirectX12: scoreDx12 += pts; break;
        case RenderApi::DirectX11: scoreDx11 += pts; break;
        case RenderApi::Vulkan:    scoreVk += pts; break;
        case RenderApi::OpenGL:    scoreGl += pts; break;
        default: break;
        }
        res.signals.push_back(reason);
    };

    res.commandLineApi = ExtractGraphicsApiFromCmdLine(commandLine);
    if (!res.commandLineApi.empty()) {
        const RenderApi cmdApi = ParseRenderApiToken(res.commandLineApi);
        if (cmdApi != RenderApi::Unknown) {
            addScore(cmdApi, 60, "cmdline --graphics-api=" + res.commandLineApi);
        }
    }

    if (!configFileApi.empty()) {
        const RenderApi cfgApi = ParseRenderApiToken(configFileApi);
        if (cfgApi != RenderApi::Unknown) {
            addScore(cfgApi, 40, "config sc_render_backend=" + std::string(configFileApi));
        }
    }

    if (hasD3d12) {
        addScore(RenderApi::DirectX12, 45, "module d3d12.dll/d3d12core.dll loaded");
    }
    if (hasDxCompiler) {
        addScore(RenderApi::DirectX12, 15, "module dxcompiler.dll/dxil.dll loaded");
    }
    if (hasVulkan1 || hasLwjglVk) {
        addScore(RenderApi::Vulkan, 45, hasVulkan1 ? "module vulkan-1.dll loaded" : "module lwjgl_vulkan.dll loaded");
    }
    if (hasD3d11) {
        addScore(RenderApi::DirectX11, hasD3d12 ? 5 : 35, "module d3d11.dll loaded");
    }
    if (hasLwjglGl) {
        addScore(RenderApi::OpenGL, 40, "module lwjgl_opengl.dll loaded");
    } else if (hasOpengl32) {
        // stalzoner.exe statically imports both opengl32.dll and dxgi.dll (for hardware_info probe),
        // so opengl32.dll alone is a weaker signal when DX12/DX11/Vulkan or dxgi.dll are present.
        const bool weakNativeIat = (res.engine == ClientEngine::NativeRust) &&
                                   (hasDxgi || hasD3d12 || hasVulkan1 || hasD3d11);
        const int glPts = weakNativeIat ? 10 : 35;
        addScore(RenderApi::OpenGL, glPts,
                 weakNativeIat ? "module opengl32.dll present (static IAT/probe weight)"
                               : "module opengl32.dll loaded");
    }

    if (res.engine == ClientEngine::JvmHotSpot && scoreDx12 == 0 && scoreVk == 0 && scoreDx11 == 0 && scoreGl == 0) {
        addScore(RenderApi::OpenGL, 25, "JVM client default LWJGL/OpenGL pipeline");
    }

    struct Candidate {
        RenderApi api;
        int score;
    };
    const std::array<Candidate, 4> cands{{
        { RenderApi::DirectX12, scoreDx12 },
        { RenderApi::Vulkan,    scoreVk },
        { RenderApi::OpenGL,    scoreGl },
        { RenderApi::DirectX11, scoreDx11 }
    }};

    int bestScore = 0;
    int secondScore = 0;
    RenderApi bestApi = RenderApi::Unknown;
    for (const auto& c : cands) {
        if (c.score > bestScore) {
            secondScore = bestScore;
            bestScore = c.score;
            bestApi = c.api;
        } else if (c.score > secondScore) {
            secondScore = c.score;
        }
    }

    if (bestScore > 0 && bestApi != RenderApi::Unknown) {
        res.api = bestApi;
        res.apiName = RenderApiShortName(bestApi);
        res.apiLabel = RenderApiDisplayLabel(bestApi);
        const int margin = bestScore - secondScore;
        int conf = std::min(99, bestScore + (margin >= 25 ? 10 : 0));
        if (conf < 35) conf = 35;
        res.confidence = conf;
    }

    return res;
}

RenderDetectionResult DetectLiveEngineAndRender(
    const ProcessReader& proc,
    const std::vector<std::string>& compiledBackends
) {
    const std::vector<RemoteModuleInfo> modules = proc.EnumerateModules();
    const std::string procPath = proc.ProcessPath();
    const std::string cmdLine = proc.ReadCommandLine();

    std::string cfgPath;
    std::string cfgApi = FindRenderBackendConfigNear(procPath, &cfgPath);
    if (cfgApi.empty() && !cmdLine.empty()) {
        // If ProcessPath was unavailable or truncated, try scanning command line path tokens.
        const auto toks = SplitWhitespace(cmdLine);
        if (!toks.empty()) {
            std::string tok = toks.front();
            if (tok.size() >= 2 && tok.front() == '"' && tok.back() == '"') {
                tok = tok.substr(1, tok.size() - 2);
            }
            cfgApi = FindRenderBackendConfigNear(tok, &cfgPath);
        }
    }

    return ClassifyEngineAndRender(modules, procPath, cmdLine, cfgApi, cfgPath, compiledBackends);
}

} // namespace szd
