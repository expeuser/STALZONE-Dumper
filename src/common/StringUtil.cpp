#include "common/StringUtil.hpp"

#include <Windows.h>
#include <cctype>
#include <cstdio>

namespace szd {

std::string ToLowerAscii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string_view TrimAscii(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
        sv.remove_suffix(1);
    }
    return sv;
}

bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string WideToUtf8(std::wstring_view ws) {
    if (ws.empty()) {
        return {};
    }
    const int needed = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), needed);
    return out;
}

std::vector<std::string> SplitWhitespace(std::string_view text) {
    std::vector<std::string> toks;
    std::size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && (text[i] == ' ' || text[i] == '\t')) {
            ++i;
        }
        if (i >= text.size()) {
            break;
        }
        const std::size_t s = i;
        while (i < text.size() && text[i] != ' ' && text[i] != '\t') {
            ++i;
        }
        toks.emplace_back(text.substr(s, i - s));
    }
    return toks;
}

bool ParseHexU64(std::string_view sv, std::uint64_t& out) noexcept {
    if (sv.rfind("0x", 0) == 0 || sv.rfind("0X", 0) == 0) {
        sv.remove_prefix(2);
    }
    if (sv.empty() || sv.size() > 16) {
        return false;
    }
    std::uint64_t v = 0;
    for (char c : sv) {
        std::uint64_t d = 0;
        if (c >= '0' && c <= '9') d = static_cast<std::uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') d = 10ULL + static_cast<std::uint64_t>(c - 'a');
        else if (c >= 'A' && c <= 'F') d = 10ULL + static_cast<std::uint64_t>(c - 'A');
        else return false;
        v = (v << 4) | d;
    }
    out = v;
    return true;
}

std::string HexStr(std::uint64_t v) {
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(v));
    return buf;
}

std::string SanitizeIdent(std::string_view raw) {
    std::string out;
    out.reserve(raw.size() + 2);
    for (unsigned char c : raw) {
        out.push_back(std::isalnum(c) ? static_cast<char>(c) : '_');
    }
    if (out.empty() || std::isdigit(static_cast<unsigned char>(out.front()))) {
        out.insert(out.begin(), '_');
    }
    return out;
}

bool IsLibraryOrJdkClass(std::string_view internalName) noexcept {
    static constexpr std::string_view kPrefixes[] = {
        "java/", "javax/", "sun/", "jdk/", "com/sun/", "com/oracle/",
        "org/ietf/", "org/omg/", "org/w3c/", "org/xml/", "org/jcp/",
        "org/lwjgl/", "io/netty/", "com/google/", "org/apache/", "it/unimi/",
        "kotlin/", "kotlinx/", "org/tinylog/", "org/bytedeco/", "com/fasterxml/",
        "org/jgrapht/", "org/jctools/", "org/whispersystems/", "net/objecthunter/",
        "com/vladsch/", "com/squarespace/", "khttp/", "imgui/", "org/slf4j/",
        "oshi/", "com/mojang/brigadier/"
    };
    if (internalName.empty() || internalName.front() == '[') {
        return true;
    }
    for (auto p : kPrefixes) {
        if (internalName.size() >= p.size() && internalName.substr(0, p.size()) == p) {
            return true;
        }
    }
    return false;
}

} // namespace szd
