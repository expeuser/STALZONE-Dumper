#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace szd {

[[nodiscard]] std::string ToLowerAscii(std::string_view sv);
[[nodiscard]] std::string_view TrimAscii(std::string_view sv) noexcept;
[[nodiscard]] bool EqualsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept;

[[nodiscard]] std::string WideToUtf8(std::wstring_view ws);
[[nodiscard]] std::wstring Utf8ToWide(std::string_view utf8);

[[nodiscard]] std::vector<std::string> SplitWhitespace(std::string_view text);
[[nodiscard]] bool ParseHexU64(std::string_view sv, std::uint64_t& out) noexcept;
[[nodiscard]] std::string HexStr(std::uint64_t v);
[[nodiscard]] std::string SanitizeIdent(std::string_view raw);

[[nodiscard]] bool IsLibraryOrJdkClass(std::string_view internalName) noexcept;

} // namespace szd
