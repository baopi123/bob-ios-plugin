#include "lux_rank.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <unordered_map>

namespace lux_rank {
namespace {

inline float clampf(float v, float lo, float hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

inline bool finf(float v) { return std::isfinite(v); }

} // namespace

// 0xc13d4..0xc13f4 setRankFontSize: clamp to [8.0, 36.0]
void set_rank_font_size(HudState& s, float size) {
    if (!finf(size)) size = 20.0f;
    s.font_size = clampf(size, kFontSizeMin, kFontSizeMax);
}

// 0xb9138..0xb9340: build 1-based pid->rankNo map from ordered PID list (0x3898f40);
// first occurrence wins (0xb921c); entries not in list get rankNo = 0 (0xb92c0).
void assign_ranks(std::vector<Entry>& v, const std::vector<uint32_t>& ordered_pids) {
    if (ordered_pids.empty()) {
        for (Entry& e : v) e.rankNo = 0;
        return;
    }
    std::unordered_map<uint32_t, uint32_t> rank_map;
    rank_map.reserve(ordered_pids.size());
    for (size_t i = 0; i < ordered_pids.size(); ++i) {
        uint32_t pid = ordered_pids[i];
        if (pid == 0) continue; // 0xb91e4 cbz x24
        if (rank_map.find(pid) == rank_map.end()) { // 0xb921c first occurrence wins
            rank_map.emplace(pid, static_cast<uint32_t>(i + 1));
        }
    }
    for (Entry& e : v) {
        auto it = rank_map.find(e.pid);
        e.rankNo = (it != rank_map.end()) ? it->second : 0u; // 0xb92cc setRankNo:
    }
}

// 0xbf348..0xbf4a8: skip isSpike (0xbf418) and pid==0 (0xbf428); keep largest worldR per pid (0xbf474).
void dedup_by_pid_max_r(std::vector<Entry>& v) {
    std::unordered_map<uint32_t, size_t> best_idx;
    best_idx.reserve(v.size());
    std::vector<Entry> out;
    out.reserve(v.size());

    for (const Entry& e : v) {
        if (e.isSpike || e.pid == 0) continue;
        auto it = best_idx.find(e.pid);
        if (it == best_idx.end()) {
            best_idx.emplace(e.pid, out.size());
            out.push_back(e);
        } else if (e.worldR > out[it->second].worldR) { // 0xbf474 fcmp s12, s0; b.gt
            out[it->second] = e;
        }
    }
    v.swap(out);
}

// 0xbea28 projectWorldX:y:r:camX:camY:orthoSize:viewBounds: + 0xbf124..0xbf338
void project(std::vector<Entry>& v, float screenW, float screenH, const CameraParams& cam,
             float* out_ray_origin_x, float* out_ray_origin_y, bool* out_has_self) {
    const float midX = screenW * 0.5f;
    const float midY = screenH * 0.5f;
    const float minSide = (screenW < screenH) ? screenW : screenH; // 0xbeea8..0xbeeac

    // 0xbef00..0xbef3c: margin = max(0.85 * minSide, 120.0), maxR = 1.2 * minSide, fallbackMaxR = 0.2 * minSide
    const float margin = std::max(minSide * 0.85f, 120.0f);        // 0xe1dd68=0.85, 0x405e000000000000=120
    const float maxR = minSide * 1.2f;                             // 0xe1dd70=1.2
    const float fallbackMaxR = minSide * 0.2f;                     // 0xe1dd78=0.2

    // Precompute ortho scale (0xbea84..0xbeae0)
    float orthoScale = 1.0f;
    if (cam.valid) {
        float span = cam.orthoSize * 2.0f;                         // 0xbea84 fadd s0, s5, s5
        if (!finf(span) || span <= 1.0f) span = 60.0f;             // 0xbeaa0 0x42700000 = 60.0f
        float s = screenH / span;                                  // 0xbeabc..0xbeac4
        if (!finf(s) || s <= 1e-6f) s = 1.0f;                      // 0xbead0 0x358637bd = 1e-6f
        orthoScale = s;
    }

    if (out_has_self) *out_has_self = false;

    for (Entry& e : v) {
        float cx = 0.0f, cy = 0.0f, rawR = 0.0f;
        if (cam.valid) {
            // 0xbeae8..0xbeb54
            cx = midX + (e.worldX - cam.camX) * orthoScale;
            cy = midY - (e.worldY - cam.camY) * orthoScale;
            rawR = std::fabs(e.worldR) * orthoScale;
        } else {
            // 0xbf180..0xbf204 no-camera fallback
            cx = midX + e.worldX * 2.0f;
            cy = midY - e.worldY * 2.0f;
            float r2 = e.worldR * 2.0f;
            if (r2 > fallbackMaxR) r2 = fallbackMaxR;
            rawR = std::max(r2, 10.0f);                            // 0xbf1f8 fmov d1, #10.0
        }

        e.screenCenterX = cx;
        e.screenCenterY = cy;
        e.screenRadius  = std::max(rawR, kMinScreenRadius);        // 0xbf214 max(r, 8.0)

        // 0xbf228..0xbf338 onScreen check (uses pre-clamp rawR @ [sp,#0xe8])
        bool ok = finf(cx) && finf(cy) && finf(rawR) &&
                  (rawR >= kMinRawRadius) && (rawR <= maxR) &&
                  (cx >= -margin) && (cx <= screenW + margin) &&
                  (cy >= -margin) && (cy <= screenH + margin);
        e.onScreen = ok;

        // 0xbf260..0xbf284: self on-screen sets hasSelf & rayOrigin
        if (ok && e.isSelf) {
            if (out_has_self) *out_has_self = true;
            if (out_ray_origin_x) *out_ray_origin_x = cx;
            if (out_ray_origin_y) *out_ray_origin_y = cy;
        }
    }
}

// 0xc1720..0xc18a4: text visibility gated ONLY by show_ranks (0xc1898), skips !onScreen/isSpike/pid==0, cap 40.
std::vector<const Entry*> visible_entries(const std::vector<Entry>& v, const HudState& s) {
    std::vector<const Entry*> out;
    if (!s.show_ranks) return out;
    out.reserve(std::min<size_t>(v.size(), kMaxRankLabels));
    for (const Entry& e : v) {
        if (!e.onScreen || e.isSpike || e.pid == 0) continue; // 0xc1724/0xc1730/0xc1764
        if (static_cast<int>(out.size()) >= kMaxRankLabels) break; // 0xc18a0 cmp x25, #0x27
        out.push_back(&e);
    }
    return out;
}

// 0xc1768..0xc1810: borders
std::vector<BorderCircle> visible_borders(const std::vector<Entry>& v, const HudState& s) {
    std::vector<BorderCircle> out;
    if (!s.show_borders) return out;
    for (const Entry& e : v) {
        if (!e.onScreen || e.isSpike || e.pid == 0) continue;
        if (s.filter_border_pid != 0 && e.pid != s.filter_border_pid) continue; // 0xc1778..0xc1798
        float r = e.screenRadius - s.border_width * 0.5f; // 0xc17b0 fmsub
        if (r < kMinBorderRadius) r = kMinBorderRadius;   // 0xc17b8 fcsel #0.5
        out.push_back(BorderCircle{e.screenCenterX, e.screenCenterY, r, e.pid});
    }
    return out;
}

// 0xc1814..0xc1890: rays (show_rays && !isSelf, cap 64, Manhattan dist > 2.0)
std::vector<RaySegment> visible_rays(const std::vector<Entry>& v, const HudState& s,
                                     float ray_origin_x, float ray_origin_y) {
    std::vector<RaySegment> out;
    if (!s.show_rays) return out;
    for (const Entry& e : v) {
        if (!e.onScreen || e.isSpike || e.pid == 0) continue;
        if (e.isSelf) continue; // 0xc1824 isSelf
        if (static_cast<int>(out.size()) >= kMaxRays) break; // 0xc1830 cmp x8, #0x3f
        float md = std::fabs(ray_origin_x - e.screenCenterX) +
                   std::fabs(ray_origin_y - e.screenCenterY); // 0xc1840..0xc1858
        if (md <= kRayMinManhattan) continue;                 // 0xc1860..0xc1864
        out.push_back(RaySegment{ray_origin_x, ray_origin_y, e.screenCenterX, e.screenCenterY, e.pid});
    }
    return out;
}

// 0xc18cc..0xc1aa8: format "#%u" when show_rank_number && rankNo != 0, else Chinese 万/亿 pid formatting
std::string format_rank_text(const Entry& e, const HudState& s) {
    char buf[64];
    if (s.show_rank_number && e.rankNo != 0) {
        std::snprintf(buf, sizeof(buf), "#%u", e.rankNo); // 0xe6e4c0 @"#%u"
        return std::string(buf);
    }
    uint32_t pid = e.pid;
    if (pid < 10000u) { // 0xc1930..0xc1938
        std::snprintf(buf, sizeof(buf), "%u", pid);       // 0xe6e5c0 @"%u"
        return std::string(buf);
    }
    long long yi  = static_cast<long long>(pid / 100000000u);
    uint32_t  rem = pid % 100000000u;
    long long wan = static_cast<long long>(rem / 10000u);
    long long lo  = static_cast<long long>(pid % 10000u);
    if (pid >= 100000000u) { // 0xc1a3c cmp w0, #100000000
        if (rem < 10000u && lo == 0) {
            std::snprintf(buf, sizeof(buf), "%lld亿", yi);                   // 0xe6e600
        } else {
            std::snprintf(buf, sizeof(buf), "%lld亿%lld万%lld", yi, wan, lo); // 0xe6e5e0
        }
    } else if (rem >= 10000u) {
        std::snprintf(buf, sizeof(buf), "%lld万%lld", wan, lo);              // 0xe6e620
    } else {
        std::snprintf(buf, sizeof(buf), "%lld", lo);                         // 0xe6e640
    }
    return std::string(buf);
}

// 0xc1650..0xc16cc: text layer bounds & position
TextLayout compute_text_layout(const Entry& e, const HudState& s) {
    TextLayout out{};
    out.width  = clampf(e.screenRadius * 2.2f, 48.0f, 200.0f);   // 0xe1dda8=2.2, 0xc1658..0xc1670
    out.height = std::max(s.font_size + 8.0f, 18.0f);            // 0xc15f4..0xc1604
    float dy   = clampf(e.screenRadius * 0.55f, 14.0f, 48.0f);   // 0xe1ddb0=0.55, 0xc1690..0xc169c
    out.posX   = e.screenCenterX;
    out.posY   = e.screenCenterY - dy;                           // 0xc16b4 fsub
    return out;
}

// 0xbf950..0xbff00 applyHighlightBoxes:
HighlightRender compute_highlight(const HighlightItem& item) {
    HighlightRender out{};
    const float side = (item.rectW < item.rectH) ? item.rectW : item.rectH; // 0xbfae8
    const float midX = item.rectX + item.rectW * 0.5f;
    const float midY = item.rectY + item.rectH * 0.5f;
    const float ls   = (item.lineScale > 0.0f) ? item.lineScale : 1.0f;

    out.isRay = item.isRay;
    if (item.isRay) {
        // 0xbfb00..0xbfc50: ray from rayFrom to rect center; skip if dist^2 <= side*0.5 + 1.0
        float dx = midX - item.rayFromX;
        float dy = midY - item.rayFromY;
        float d2 = dx * dx + dy * dy;
        if (d2 <= side * 0.5f + 1.0f) { // 0xbfb40..0xbfb50
            out.visible = false;
            return out;
        }
        out.visible   = true;
        out.lineWidth = ls * 0.8f;      // 0xe1dd98=0.8, 0xbfbdc
        out.rayX0     = item.rayFromX;
        out.rayY0     = item.rayFromY;
        out.rayX1     = midX;
        out.rayY1     = midY;
        out.hasLabel  = false;          // 0xbfc50 hide label in ray mode
        return out;
    }

    // 0xbfc5c..0xbfedc: box mode
    out.visible = true;
    if (item.lineWidth > 0.0f) {
        out.lineWidth = item.lineWidth;
    } else {
        // 0xbfc94..0xbfca0: clamp(side * 0.1, 1.2, 2.6) * lineScale
        out.lineWidth = clampf(side * 0.1f, 1.2f, 2.6f) * ls; // 0xe1dd88=0.1, 0xe1dd70=1.2, 0xe1dd90=2.6
    }

    if (!item.label.empty()) {
        out.hasLabel  = true;
        out.labelPosX = midX;
        out.labelPosY = item.rectY + kHighlightLabelDy; // MinY - 12.0 (0xbfec8..0xbfed0)
    }
    return out;
}

} // namespace lux_rank
