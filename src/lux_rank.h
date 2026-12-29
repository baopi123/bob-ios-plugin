// LUX 1.02 port — rank display (排名显示) model, static-aligned with StarCore r151
// Source classes: _0x9A30E9F9 (CALayer HUD), _0xEBDE7D8A (screen-space snapshot), _0xD9D46DFF (ball cell).
// Pure C++17 model: no UIKit/QuartzCore dependency; callers bind ordered PID list & camera params.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace lux_rank {

// --- Limits & layout constants from StarCore _0x9A30E9F9 ---
inline constexpr int   kMaxRankLabels     = 40;     // 0xc18a0 cmp x25, #0x27
inline constexpr int   kMaxRays           = 64;     // 0xc1830 cmp x8, #0x3f
inline constexpr float kRayMinManhattan   = 2.0f;   // 0xc185c fmov d2, #2.0
inline constexpr float kMinScreenRadius   = 8.0f;   // 0xbf214 fmov d1, #8.0
inline constexpr float kMinRawRadius      = 2.0f;   // 0xbf2bc fmov d1, #2.0
inline constexpr float kMinBorderRadius   = 0.5f;   // 0xc17b4 fcmp d0, #0.5
inline constexpr float kFontSizeMin       = 8.0f;   // 0xc13e0 setRankFontSize:
inline constexpr float kFontSizeMax       = 36.0f;  // 0xc13d4 setRankFontSize:
inline constexpr float kHighlightBoxZ     = 1000.0f;// 0xc06e4 highlightBoxLayerAt:
inline constexpr float kHighlightLabelZ   = 1001.0f;// 0xc0dd0 highlightLabelLayerAt:
inline constexpr float kHighlightLabelW   = 96.0f;  // 0xbfe94 applyHighlightBoxes:
inline constexpr float kHighlightLabelH   = 18.0f;  // 0xbfea4 applyHighlightBoxes:
inline constexpr float kHighlightLabelFs  = 12.0f;  // 0xbfe64 applyHighlightBoxes:
inline constexpr float kHighlightLabelDy  = -12.0f; // 0xbfecc applyHighlightBoxes:
inline constexpr const char* kRankFontName = "Helvetica-Bold"; // 0xe6e4e0

// 0xc0a80..0xc0ad8: borderWidth default = 1.0 / (mainScreen.scale > 0 ? scale : 2.0)
inline float default_border_width(float screen_scale) {
    float s = (screen_scale > 0.0f) ? screen_scale : 2.0f;
    return 1.0f / s;
}

// Defaults from _0x9A30E9F9 initWithFrame: (0xc090c..0xc0b38)
struct HudState {
    bool     show_ranks        = true;        // 0xc09e4 strb w21(=1)
    bool     show_borders      = true;        // 0xc09f0 strb w21(=1)
    bool     show_rays         = true;        // 0xc09fc strb w21(=1)
    bool     show_rank_number  = false;       // 0xc090c zero-init (NO)
    uint32_t filter_border_pid = 0;           // 0xc090c zero-init
    float    border_width      = 0.5f;        // 0xc0ad8: 1.0 / screen_scale (default 2x -> 0.5)
    float    ray_width         = 1.2f;        // 0xc0b1c..0xc0b28: 0x3ff3333340000000
    float    font_size         = 20.0f;       // 0xc0b34..0xc0b38: 0x4034000000000000
    // ARGB8888 colors:
    uint32_t rank_text_color   = 0xFFFFFFFFu; // 0xc0a04 [UIColor whiteColor]
    uint32_t border_color      = 0xD9FFE626u; // 0xc0a30..0xc0a54 RGBA(1.0, 0.9, 0.15, 0.85)
    uint32_t ray_color         = 0xD9FFFFFFu; // 0xc0ae0..0xc0af0 White(1.0, alpha=0.85)
};

// 0xc13d4 setRankFontSize: clamp to [8.0, 36.0]
void set_rank_font_size(HudState& s, float size);

// Camera parameters for projectWorldX:y:r:camX:camY:orthoSize:viewBounds: (0xbea28)
struct CameraParams {
    float camX      = 0.0f;
    float camY      = 0.0f;
    float orthoSize = 30.0f;
    bool  valid     = false; // snapshot.cameraValid (0xbf128)
};

// Screen-space snapshot (mirror of _0xEBDE7D8A properties)
struct Entry {
    int      rankId        = 0;
    uint32_t rankNo        = 0;
    uint32_t pid           = 0;
    float    worldX        = 0.0f;
    float    worldY        = 0.0f;
    float    worldR        = 0.0f;
    float    screenCenterX = 0.0f;
    float    screenCenterY = 0.0f;
    float    screenRadius  = 0.0f;
    bool     onScreen      = false;
    bool     isSelf        = false;
    bool     isTeammate    = false;
    bool     isSpike       = false;
};

struct BorderCircle {
    float    cx     = 0.0f;
    float    cy     = 0.0f;
    float    radius = 0.0f;
    uint32_t pid    = 0;
};

struct RaySegment {
    float    x0  = 0.0f;
    float    y0  = 0.0f;
    float    x1  = 0.0f;
    float    y1  = 0.0f;
    uint32_t pid = 0;
};

// 0xc1650..0xc16cc CATextLayer bounds & position
struct TextLayout {
    float width  = 48.0f;
    float height = 18.0f;
    float posX   = 0.0f;
    float posY   = 0.0f;
};

// 0xbf950 applyHighlightBoxes: input & computed render geometry
struct HighlightItem {
    float       rectX      = 0.0f;
    float       rectY      = 0.0f;
    float       rectW      = 0.0f;
    float       rectH      = 0.0f;
    bool        isRay      = false;
    float       rayFromX   = 0.0f;
    float       rayFromY   = 0.0f;
    float       lineWidth  = 0.0f; // <= 0 -> auto clamp(side*0.1, 1.2, 2.6) * lineScale
    float       lineScale  = 1.0f;
    int         style      = 0;
    int         styleCount = 0;
    uint32_t    color      = 0xFFFFFFFFu;
    std::string label;
};

struct HighlightRender {
    bool  visible        = false;
    bool  isRay          = false;
    float lineWidth      = 1.2f;
    float zBox           = kHighlightBoxZ;
    float zLabel         = kHighlightLabelZ;
    float rayX0          = 0.0f;
    float rayY0          = 0.0f;
    float rayX1          = 0.0f;
    float rayY1          = 0.0f;
    bool  hasLabel       = false;
    float labelPosX      = 0.0f;
    float labelPosY      = 0.0f;
    float labelW         = kHighlightLabelW;
    float labelH         = kHighlightLabelH;
    float labelFontSize  = kHighlightLabelFs;
};

// 0xb9138..0xb9340: lookup 1-based rankNo from ordered PID rank list (global 0x3898f40);
// does NOT sort entries; first occurrence wins; absent PIDs get rankNo = 0.
void assign_ranks(std::vector<Entry>& v, const std::vector<uint32_t>& ordered_pids);

// 0xbf348..0xbf4a8 (0xbf474): filter out isSpike and pid==0, keep largest worldR per pid.
void dedup_by_pid_max_r(std::vector<Entry>& v);

// 0xbea28 + 0xbf124..0xbf338: ortho camera projection (with no-camera fallback),
// screenRadius = max(r, 8.0), onScreen with margin = max(0.85*min(W,H), 120.0) and 2.0 <= rawR <= 1.2*min(W,H).
void project(std::vector<Entry>& v, float screenW, float screenH, const CameraParams& cam,
             float* out_ray_origin_x = nullptr, float* out_ray_origin_y = nullptr,
             bool* out_has_self = nullptr);

// 0xc1720..0xc18a4: text-visible entries (gated ONLY by show_ranks; skips !onScreen/isSpike/pid==0; cap 40).
std::vector<const Entry*> visible_entries(const std::vector<Entry>& v, const HudState& s);

// 0xc1768..0xc1810: borders (show_borders && (filter_border_pid==0 || pid==filter_border_pid)), r = max(sr - bw*0.5, 0.5).
std::vector<BorderCircle> visible_borders(const std::vector<Entry>& v, const HudState& s);

// 0xc1814..0xc1890: rays (show_rays && !isSelf, cap 64, Manhattan dist > 2.0).
std::vector<RaySegment> visible_rays(const std::vector<Entry>& v, const HudState& s,
                                     float ray_origin_x, float ray_origin_y);

// 0xc18cc..0xc1aa8: "#%u" if show_rank_number && rankNo!=0, else pid formatted in %u / 万 / 亿.
std::string format_rank_text(const Entry& e, const HudState& s);

// 0xc1650..0xc16cc: bounds=(clamp(2.2r,48,200), max(fontSize+8,18)), pos=(cx, cy - clamp(0.55r,14,48)).
TextLayout compute_text_layout(const Entry& e, const HudState& s);

// 0xbf950..0xbff00: compute highlight box/ray and optional 12pt Helvetica-Bold label layout.
HighlightRender compute_highlight(const HighlightItem& item);

} // namespace lux_rank
