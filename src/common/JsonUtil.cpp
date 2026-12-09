#include "common/JsonUtil.hpp"

#include <cctype>
#include <charconv>
#include <cstdio>

namespace szd {

std::string EscapeJson(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\r') {
            out += "\\r";
        } else if (c == '\t') {
            out += "\\t";
        } else if (c < 0x20U) {
            char buf[8]{};
            std::snprintf(buf, sizeof(buf), "\\u%04x", c);
            out += buf;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

namespace {

void SkipWs(std::string_view s, std::size_t& pos) noexcept {
    while (pos < s.size() &&
           (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) {
        ++pos;
    }
}

bool ParseJsonString(std::string_view s, std::size_t& pos, std::string& out) {
    if (pos >= s.size() || s[pos] != '"') return false;
    ++pos;
    out.clear();
    while (pos < s.size()) {
        const char ch = s[pos++];
        if (ch == '"') {
            return true;
        }
        if (ch == '\\') {
            if (pos >= s.size()) return false;
            const char esc = s[pos++];
            switch (esc) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                if (pos + 4 > s.size()) return false;
                unsigned int code = 0;
                for (int i = 0; i < 4; ++i) {
                    const char h = s[pos++];
                    code <<= 4;
                    if (h >= '0' && h <= '9') code |= static_cast<unsigned int>(h - '0');
                    else if (h >= 'a' && h <= 'f') code |= static_cast<unsigned int>(10 + h - 'a');
                    else if (h >= 'A' && h <= 'F') code |= static_cast<unsigned int>(10 + h - 'A');
                    else return false;
                }
                if (code < 0x80U) {
                    out.push_back(static_cast<char>(code));
                } else if (code < 0x800U) {
                    out.push_back(static_cast<char>(0xC0U | (code >> 6)));
                    out.push_back(static_cast<char>(0x80U | (code & 0x3FU)));
                } else {
                    out.push_back(static_cast<char>(0xE0U | (code >> 12)));
                    out.push_back(static_cast<char>(0x80U | ((code >> 6) & 0x3FU)));
                    out.push_back(static_cast<char>(0x80U | (code & 0x3FU)));
                }
                break;
            }
            default:
                return false;
            }
        } else if (static_cast<unsigned char>(ch) < 0x20U) {
            return false;
        } else {
            out.push_back(ch);
        }
    }
    return false;
}

} // namespace

bool ParseFlatJsonObject(
    std::string_view text,
    std::unordered_map<std::string, JsonFlatValue>& outFields
) {
    outFields.clear();
    std::size_t pos = 0;
    SkipWs(text, pos);
    if (pos >= text.size() || text[pos] != '{') return false;
    ++pos;
    SkipWs(text, pos);
    if (pos < text.size() && text[pos] == '}') {
        ++pos;
        SkipWs(text, pos);
        return pos == text.size();
    }

    while (pos < text.size()) {
        SkipWs(text, pos);
        std::string key;
        if (!ParseJsonString(text, pos, key)) return false;

        SkipWs(text, pos);
        if (pos >= text.size() || text[pos] != ':') return false;
        ++pos;
        SkipWs(text, pos);
        if (pos >= text.size()) return false;

        JsonFlatValue val{};
        if (text[pos] == '"') {
            val.kind = JsonFlatValue::Kind::String;
            if (!ParseJsonString(text, pos, val.str)) return false;
        } else if (text.substr(pos, 4) == "true") {
            val.kind = JsonFlatValue::Kind::Bool;
            val.str = "true";
            pos += 4;
        } else if (text.substr(pos, 5) == "false") {
            val.kind = JsonFlatValue::Kind::Bool;
            val.str = "false";
            pos += 5;
        } else if (text.substr(pos, 4) == "null") {
            val.kind = JsonFlatValue::Kind::Null;
            val.str = "null";
            pos += 4;
        } else {
            const std::size_t numStart = pos;
            if (text[pos] == '-') ++pos;
            std::size_t digits = 0;
            while (pos < text.size() && std::isdigit(static_cast<unsigned char>(text[pos])) != 0) {
                ++pos;
                ++digits;
            }
            if (digits == 0) return false;
            if (pos < text.size() && text[pos] == '.') {
                ++pos;
                while (pos < text.size() && std::isdigit(static_cast<unsigned char>(text[pos])) != 0) {
                    ++pos;
                }
            }
            if (pos < text.size() && (text[pos] == 'e' || text[pos] == 'E')) {
                ++pos;
                if (pos < text.size() && (text[pos] == '+' || text[pos] == '-')) ++pos;
                std::size_t expDigits = 0;
                while (pos < text.size() && std::isdigit(static_cast<unsigned char>(text[pos])) != 0) {
                    ++pos;
                    ++expDigits;
                }
                if (expDigits == 0) return false;
            }
            val.kind = JsonFlatValue::Kind::Number;
            val.str = std::string(text.substr(numStart, pos - numStart));
        }

        outFields[std::move(key)] = std::move(val);
        SkipWs(text, pos);
        if (pos >= text.size()) return false;
        if (text[pos] == ',') {
            ++pos;
            continue;
        }
        if (text[pos] == '}') {
            ++pos;
            SkipWs(text, pos);
            return pos == text.size();
        }
        return false;
    }
    return false;
}

std::optional<std::string> JsonGetString(
    const std::unordered_map<std::string, JsonFlatValue>& fields,
    std::string_view key
) {
    const auto it = fields.find(std::string(key));
    if (it == fields.end() || it->second.kind != JsonFlatValue::Kind::String) {
        return std::nullopt;
    }
    return it->second.str;
}

bool JsonGetU32(
    const std::unordered_map<std::string, JsonFlatValue>& fields,
    std::string_view key,
    std::uint32_t& out
) noexcept {
    const auto it = fields.find(std::string(key));
    if (it == fields.end() || it->second.kind != JsonFlatValue::Kind::Number) {
        return false;
    }
    const auto& s = it->second.str;
    std::uint32_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v, 10);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        return false;
    }
    out = v;
    return true;
}

bool JsonGetU64(
    const std::unordered_map<std::string, JsonFlatValue>& fields,
    std::string_view key,
    std::uint64_t& out
) noexcept {
    const auto it = fields.find(std::string(key));
    if (it == fields.end() || it->second.kind != JsonFlatValue::Kind::Number) {
        return false;
    }
    const auto& s = it->second.str;
    std::uint64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v, 10);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        return false;
    }
    out = v;
    return true;
}

} // namespace szd
