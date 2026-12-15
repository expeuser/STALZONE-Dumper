#pragma once

#include "common/CryptoUtil.hpp"
#include "common/StringUtil.hpp"
#include "core/MemoryAccessor.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <vector>

namespace szd::test {

class MockMemoryAccessor final : public IMemoryAccessor {
public:
    struct Segment {
        std::uintptr_t base = 0;
        std::vector<std::uint8_t> bytes;
        DWORD state = MEM_COMMIT;
        DWORD type = MEM_PRIVATE;
        DWORD protect = PAGE_READWRITE;
        std::uintptr_t allocBase = 0;
    };

    std::uint32_t pid = 1337;
    std::string procPath = "C:\\Games\\STALZONE\\stalzonew.exe";
    std::string commandLine;
    bool attached = true;
    std::vector<Segment> segments;
    std::vector<RemoteModuleInfo> modules;
    std::vector<std::uintptr_t> tebs;
    std::map<std::string, std::string> moduleFileSha256;

    void WriteBytes(std::uintptr_t va, const void* data, std::size_t size,
                    DWORD type = MEM_PRIVATE, DWORD protect = PAGE_READWRITE,
                    std::uintptr_t allocBase = 0) {
        for (auto& seg : segments) {
            if (va >= seg.base && va + size <= seg.base + seg.bytes.size()) {
                std::memcpy(seg.bytes.data() + (va - seg.base), data, size);
                return;
            }
        }
        Segment s{};
        s.base = va;
        s.allocBase = allocBase != 0 ? allocBase : va;
        s.type = type;
        s.protect = protect;
        s.bytes.resize(size);
        std::memcpy(s.bytes.data(), data, size);
        segments.push_back(std::move(s));
    }

    template <typename T>
    void WriteVal(std::uintptr_t va, const T& v) {
        WriteBytes(va, &v, sizeof(T));
    }

    void ReserveSpace(std::uintptr_t base, std::size_t size, DWORD type = MEM_PRIVATE, DWORD protect = PAGE_READWRITE) {
        Segment s{};
        s.base = base;
        s.allocBase = base;
        s.type = type;
        s.protect = protect;
        s.bytes.assign(size, 0);
        segments.push_back(std::move(s));
    }

    bool IsAttached() const noexcept override { return attached; }
    std::uint32_t Pid() const noexcept override { return pid; }
    std::string ProcessPath() const override { return procPath; }
    std::string ModeLabel() const override { return "Mock (Offline)"; }
    std::string ReadCommandLine() const override { return commandLine; }

    bool ReadRaw(std::uintptr_t va, void* outBuf, std::size_t size) const override {
        if (!attached || outBuf == nullptr || size == 0) return false;
        auto* dst = static_cast<std::uint8_t*>(outBuf);
        std::size_t done = 0;
        while (done < size) {
            const std::uintptr_t cur = va + done;
            bool hit = false;
            for (const auto& seg : segments) {
                if (seg.state == MEM_COMMIT && cur >= seg.base && cur < seg.base + seg.bytes.size()) {
                    const std::size_t off = static_cast<std::size_t>(cur - seg.base);
                    const std::size_t take = (std::min)(size - done, seg.bytes.size() - off);
                    std::memcpy(dst + done, seg.bytes.data() + off, take);
                    done += take;
                    hit = true;
                    break;
                }
            }
            if (!hit) return false;
        }
        return true;
    }

    std::optional<RemoteModuleInfo> FindModule(std::string_view moduleName) const override {
        for (const auto& m : modules) {
            if (EqualsIgnoreCaseAscii(m.name, moduleName)) return m;
        }
        return std::nullopt;
    }

    std::vector<RemoteModuleInfo> EnumerateModules() const override {
        return modules;
    }

    std::vector<MemoryRegionInfo> QueryRegions(std::uintptr_t minVa, std::uintptr_t maxVa) const override {
        std::vector<MemoryRegionInfo> out;
        for (const auto& s : segments) {
            const std::uintptr_t end = s.base + s.bytes.size();
            if (end > minVa && s.base < maxVa) {
                out.push_back(MemoryRegionInfo{
                    s.base,
                    s.allocBase != 0 ? s.allocBase : s.base,
                    s.bytes.size(),
                    s.state,
                    s.type,
                    s.protect
                });
            }
        }
        std::sort(out.begin(), out.end(), [](const MemoryRegionInfo& a, const MemoryRegionInfo& b) {
            return a.base < b.base;
        });
        return out;
    }

    std::optional<MemoryRegionInfo> QueryRegionAt(std::uintptr_t va) const override {
        for (const auto& s : segments) {
            if (va >= s.base && va < s.base + s.bytes.size()) {
                return MemoryRegionInfo{
                    s.base,
                    s.allocBase != 0 ? s.allocBase : s.base,
                    s.bytes.size(),
                    s.state,
                    s.type,
                    s.protect
                };
            }
        }
        return std::nullopt;
    }

    std::vector<std::uintptr_t> EnumerateThreadTebs() const override {
        return tebs;
    }

    std::string ComputeModuleFileSha256(const RemoteModuleInfo& mod) const override {
        const auto it = moduleFileSha256.find(mod.name);
        return it != moduleFileSha256.end() ? it->second : std::string{};
    }

    std::string ComputeModulePeFingerprint(const RemoteModuleInfo& mod) const override {
        if (mod.base == 0) return {};
        IMAGE_DOS_HEADER dos{};
        if (!ReadRaw(mod.base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
            return {};
        }
        const std::uintptr_t ntVa = mod.base + static_cast<std::uintptr_t>(dos.e_lfanew);
        IMAGE_NT_HEADERS64 nt{};
        if (!ReadRaw(ntVa, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) {
            return {};
        }
        std::vector<std::uint8_t> fp;
        auto push = [&](const void* p, std::size_t n) {
            const auto* b = static_cast<const std::uint8_t*>(p);
            fp.insert(fp.end(), b, b + n);
        };
        const char tag[] = "SZDMA-PE-ID-V1";
        push(tag, sizeof(tag));
        push(&nt.FileHeader.Machine, sizeof(nt.FileHeader.Machine));
        push(&nt.FileHeader.NumberOfSections, sizeof(nt.FileHeader.NumberOfSections));
        push(&nt.FileHeader.TimeDateStamp, sizeof(nt.FileHeader.TimeDateStamp));
        push(&nt.OptionalHeader.SizeOfCode, sizeof(nt.OptionalHeader.SizeOfCode));
        push(&nt.OptionalHeader.AddressOfEntryPoint, sizeof(nt.OptionalHeader.AddressOfEntryPoint));
        push(&nt.OptionalHeader.SizeOfImage, sizeof(nt.OptionalHeader.SizeOfImage));
        push(&nt.OptionalHeader.CheckSum, sizeof(nt.OptionalHeader.CheckSum));
        return ComputeSha256Hex(fp);
    }
};

} // namespace szd::test
