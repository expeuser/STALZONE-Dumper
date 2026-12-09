#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace szd {

[[nodiscard]] std::string ComputeSha256Hex(const std::uint8_t* data, std::size_t size);
[[nodiscard]] std::string ComputeSha256Hex(const std::vector<std::uint8_t>& bytes);
[[nodiscard]] std::string ComputeFileSha256HexW(const std::wstring& path);
[[nodiscard]] std::string FormatWin32ErrorMessage(std::uint32_t errCode);

} // namespace szd
