#include "core/DmaInternal.hpp"
#include "common/StringUtil.hpp"

#include <algorithm>
#include <cstring>

namespace szd::dma_detail {

DWORD VadProtToWin32(std::uint32_t prot) noexcept {
    switch (prot & 7U) {
    case 1U: return PAGE_READONLY;
    case 2U: return PAGE_EXECUTE;
    case 3U: return PAGE_EXECUTE_READ;
    case 4U: return PAGE_READWRITE;
    case 5U: return PAGE_WRITECOPY;
    case 6U: return PAGE_EXECUTE_READWRITE;
    case 7U: return PAGE_EXECUTE_WRITECOPY;
    default: return PAGE_NOACCESS;
    }
}

std::vector<VadSpan> ParseVadEntriesBuffer(const std::uint8_t* rawVad, bool splitLargePriv) {
    std::vector<VadSpan> vads;
    if (rawVad == nullptr) return vads;

    std::uint32_t dwVer = 0, cMap = 0;
    std::memcpy(&dwVer, rawVad + 0x00, 4);
    std::memcpy(&cMap, rawVad + 0x24, 4);
    if (dwVer != 6U || cMap == 0 || cMap > 250000U) {
        return vads;
    }

    const std::uint8_t* entries = rawVad + 0x28;
    vads.reserve(cMap);
    for (std::uint32_t i = 0; i < cMap; ++i) {
        const std::uint8_t* e = entries + static_cast<std::size_t>(i) * 0x60;
        std::uint64_t vs = 0, ve = 0;
        std::uint32_t dw0 = 0, dw1 = 0;
        std::memcpy(&vs, e + 0x00, 8);
        std::memcpy(&ve, e + 0x08, 8);
        std::memcpy(&dw0, e + 0x18, 4);
        std::memcpy(&dw1, e + 0x1C, 4);
        if (vs < 0x10000ULL || ve <= vs || ve >= 0x00007FE000000000ULL) continue;

        const bool fImage = (dw0 & (1U << 8)) != 0;
        const bool fFile = (dw0 & (1U << 9)) != 0;
        const bool fPriv = (dw0 & (1U << 11)) != 0;
        const std::uint64_t endEx = ve + 1ULL;
        VadSpan vd{};
        vd.start = static_cast<std::uintptr_t>(vs);
        vd.end = static_cast<std::uintptr_t>(endEx);
        vd.type = fImage ? MEM_IMAGE : ((fPriv && !fFile) ? MEM_PRIVATE : MEM_MAPPED);
        vd.protect = VadProtToWin32((dw0 >> 3) & 7U);
        vd.commitPages = dw1 & 0x7FFFFFFFU;
        vd.memCommit = (dw1 >> 31) != 0;
        vd.isLargePriv = splitLargePriv && (vd.type == MEM_PRIVATE && (endEx - vs) >= 0x4000000ULL);
        vads.push_back(vd);
    }
    return vads;
}

std::vector<PteRange> ParsePteText(std::string_view pteText) {
    std::vector<PteRange> ptes;
    std::size_t pos = 0;
    while (pos < pteText.size()) {
        std::size_t nl = pteText.find('\n', pos);
        if (nl == std::string_view::npos) nl = pteText.size();
        const std::string_view line = pteText.substr(pos, nl - pos);
        pos = nl + 1;

        const std::size_t dash = line.find('-');
        if (dash == std::string_view::npos || dash == 0) continue;
        std::size_t s = dash;
        while (s > 0 && line[s - 1] != ' ' && line[s - 1] != '\t') --s;
        std::size_t e = dash + 1;
        while (e < line.size() && line[e] != ' ' && line[e] != '\t' && line[e] != '\r') ++e;

        std::uint64_t lo = 0, hi = 0;
        if (!ParseHexU64(line.substr(s, dash - s), lo) ||
            !ParseHexU64(line.substr(dash + 1, e - (dash + 1)), hi)) {
            continue;
        }
        if (hi < lo || lo < 0x10000ULL) continue;
        const std::uint64_t endEx = (hi + 1ULL + 0xFFFULL) & ~0xFFFULL;
        const std::string_view tail = line.substr(e);
        DWORD prot = PAGE_READONLY;
        if (tail.find("rwx") != std::string_view::npos || tail.find("RWX") != std::string_view::npos) {
            prot = PAGE_EXECUTE_READWRITE;
        } else if (tail.find("rw") != std::string_view::npos || tail.find("RW") != std::string_view::npos) {
            prot = PAGE_READWRITE;
        } else if (tail.find("rx") != std::string_view::npos || tail.find("RX") != std::string_view::npos) {
            prot = PAGE_EXECUTE_READ;
        }
        ptes.push_back(PteRange{ static_cast<std::uintptr_t>(lo), static_cast<std::uintptr_t>(endEx), prot });
    }
    std::sort(ptes.begin(), ptes.end(), [](const PteRange& a, const PteRange& b) {
        return a.start < b.start;
    });
    return ptes;
}

std::vector<MemoryRegionInfo> BuildMergedRegions(
    std::vector<VadSpan> vads,
    std::vector<PteRange> ptes
) {
    std::vector<MemoryRegionInfo> built;
    std::sort(vads.begin(), vads.end(), [](const VadSpan& a, const VadSpan& b) { return a.start < b.start; });
    std::sort(ptes.begin(), ptes.end(), [](const PteRange& a, const PteRange& b) { return a.start < b.start; });

    for (const auto& vad : vads) {
        if (!vad.isLargePriv) {
            const std::size_t span = vad.end - vad.start;
            const DWORD st = (vad.commitPages > 0 || vad.memCommit || vad.type != MEM_PRIVATE) ? MEM_COMMIT : MEM_RESERVE;
            built.push_back(MemoryRegionInfo{ vad.start, vad.start, span, st, vad.type, vad.protect });
            continue;
        }
        std::uintptr_t cursor = vad.start;
        auto it = std::lower_bound(ptes.begin(), ptes.end(), vad.start, [](const PteRange& p, std::uintptr_t key) {
            return p.end <= key;
        });
        for (; it != ptes.end() && it->start < vad.end; ++it) {
            const std::uintptr_t ps = (std::max)(it->start, vad.start);
            const std::uintptr_t pe = (std::min)(it->end, vad.end);
            if (ps >= pe) continue;
            if (ps > cursor) {
                built.push_back(MemoryRegionInfo{ cursor, vad.start, ps - cursor, MEM_RESERVE, vad.type, PAGE_NOACCESS });
            }
            built.push_back(MemoryRegionInfo{ ps, vad.start, pe - ps, MEM_COMMIT, vad.type, it->protect });
            cursor = pe;
        }
        if (cursor == vad.start && vad.commitPages > 0) {
            const std::size_t comBytes = (std::min)(vad.end - vad.start, static_cast<std::size_t>(vad.commitPages) * 4096ULL);
            built.push_back(MemoryRegionInfo{ vad.start, vad.start, comBytes, MEM_COMMIT, vad.type, vad.protect });
            cursor = vad.start + comBytes;
        }
        if (cursor < vad.end) {
            built.push_back(MemoryRegionInfo{ cursor, vad.start, vad.end - cursor, MEM_RESERVE, vad.type, PAGE_NOACCESS });
        }
    }
    return built;
}

void ParseThreadsTextTebs(
    std::string_view thrText,
    std::vector<std::uintptr_t>& outCandidates,
    std::unordered_set<std::uintptr_t>& seen
) {
    auto pushCand = [&](std::uint64_t val) {
        if (outCandidates.size() >= 4096) return;
        if (val >= 0x10000ULL && val < 0x00007FFFFFFFFFFFULL && (val & 0xFFFULL) == 0ULL) {
            const std::uintptr_t va = static_cast<std::uintptr_t>(val);
            if (seen.insert(va).second) outCandidates.push_back(va);
        }
    };

    std::size_t pos = 0;
    while (pos < thrText.size()) {
        std::size_t nl = thrText.find('\n', pos);
        if (nl == std::string_view::npos) nl = thrText.size();
        const std::string_view line = thrText.substr(pos, nl - pos);
        pos = nl + 1;
        if (line.empty() || line.front() == '#') continue;
        const auto toks = SplitWhitespace(line);
        for (std::size_t ti = 0; ti < toks.size(); ++ti) {
            if (toks[ti] == "--" && ti + 1 < toks.size()) {
                std::uint64_t val = 0;
                if (ParseHexU64(toks[ti + 1], val)) pushCand(val);
            }
            std::uint64_t val = 0;
            if (toks[ti].size() >= 8 && ParseHexU64(toks[ti], val)) pushCand(val);
        }
    }
}

} // namespace szd::dma_detail
