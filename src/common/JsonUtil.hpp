#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace szd {

[[nodiscard]] std::string EscapeJson(std::string_view s);

struct JsonFlatValue {
    enum class Kind { String, Number, Bool, Null };
    Kind kind = Kind::Null;
    std::string str;
};

// Parses a flat JSON object (`{ "key": scalar, ... }`) regardless of whitespace or key order.
[[nodiscard]] bool ParseFlatJsonObject(
    std::string_view text,
    std::unordered_map<std::string, JsonFlatValue>& outFields
);

[[nodiscard]] std::optional<std::string> JsonGetString(
    const std::unordered_map<std::string, JsonFlatValue>& fields,
    std::string_view key
);

[[nodiscard]] bool JsonGetU32(
    const std::unordered_map<std::string, JsonFlatValue>& fields,
    std::string_view key,
    std::uint32_t& out
) noexcept;

[[nodiscard]] bool JsonGetU64(
    const std::unordered_map<std::string, JsonFlatValue>& fields,
    std::string_view key,
    std::uint64_t& out
) noexcept;

} // namespace szd
