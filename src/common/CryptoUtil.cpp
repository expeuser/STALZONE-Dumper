#include "common/CryptoUtil.hpp"

#include <Windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <vector>

namespace szd {

namespace {

class ScopedSha256Hasher {
public:
    ScopedSha256Hasher() noexcept = default;
    ~ScopedSha256Hasher() {
        if (hHash_ != nullptr) {
            BCryptDestroyHash(hHash_);
        }
        if (hAlg_ != nullptr) {
            BCryptCloseAlgorithmProvider(hAlg_, 0);
        }
    }
    ScopedSha256Hasher(const ScopedSha256Hasher&) = delete;
    ScopedSha256Hasher& operator=(const ScopedSha256Hasher&) = delete;

    bool Init() {
        if (BCryptOpenAlgorithmProvider(&hAlg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
            hAlg_ = nullptr;
            return false;
        }
        DWORD hashObjLen = 0;
        DWORD cbData = 0;
        if (BCryptGetProperty(
                hAlg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjLen),
                sizeof(DWORD), &cbData, 0) < 0 || hashObjLen == 0) {
            return false;
        }
        hashObj_.resize(hashObjLen);
        if (BCryptCreateHash(hAlg_, &hHash_, hashObj_.data(), hashObjLen, nullptr, 0, 0) < 0) {
            hHash_ = nullptr;
            return false;
        }
        return true;
    }

    bool Update(const std::uint8_t* data, std::size_t size) noexcept {
        if (size == 0) return true;
        return BCryptHashData(hHash_, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0) >= 0;
    }

    std::string FinishHex() {
        std::uint8_t digest[32]{};
        if (BCryptFinishHash(hHash_, digest, 32, 0) < 0) {
            return {};
        }
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (std::uint8_t b : digest) {
            out.push_back(kHex[b >> 4]);
            out.push_back(kHex[b & 0xFU]);
        }
        return out;
    }

private:
    BCRYPT_ALG_HANDLE hAlg_ = nullptr;
    BCRYPT_HASH_HANDLE hHash_ = nullptr;
    std::vector<std::uint8_t> hashObj_;
};

} // namespace

std::string ComputeSha256Hex(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr && size != 0) return {};
    ScopedSha256Hasher hasher;
    if (!hasher.Init()) return {};
    if (!hasher.Update(data, size)) return {};
    return hasher.FinishHex();
}

std::string ComputeSha256Hex(const std::vector<std::uint8_t>& bytes) {
    if (bytes.empty()) return {};
    return ComputeSha256Hex(bytes.data(), bytes.size());
}

std::string ComputeFileSha256HexW(const std::wstring& path) {
    if (path.empty()) return {};
    HANDLE f = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        return {};
    }
    ScopedSha256Hasher hasher;
    if (!hasher.Init()) {
        CloseHandle(f);
        return {};
    }
    std::vector<std::uint8_t> buf(65536);
    DWORD bytesRead = 0;
    bool ok = true;
    while (ReadFile(f, buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr) != FALSE && bytesRead > 0) {
        if (!hasher.Update(buf.data(), bytesRead)) {
            ok = false;
            break;
        }
    }
    CloseHandle(f);
    return ok ? hasher.FinishHex() : std::string{};
}

std::string FormatWin32ErrorMessage(std::uint32_t errCode) {
    switch (errCode) {
    case 5: return "Access Denied (ERROR_ACCESS_DENIED - elevated process, AV/EDR block, or kernel protection)";
    case 87: return "Invalid Parameter (ERROR_INVALID_PARAMETER)";
    case 126: return "Missing dependency DLL (ERROR_MOD_NOT_FOUND - check FTD3XX/FTD2XX/VC++ Redist)";
    case 127: return "Missing exported procedure (ERROR_PROC_NOT_FOUND - incompatible DLL version)";
    case 193: return "Invalid binary architecture (ERROR_BAD_EXE_FORMAT - expected x64 DLL)";
    case 299: return "Partial memory read (ERROR_PARTIAL_COPY)";
    case 1114: return "DLL initialization failed (ERROR_DLL_INIT_FAILED)";
    default: return "Win32 error " + std::to_string(errCode);
    }
}

} // namespace szd
