// LUX 1.02 port — rank display (排名显示) model, from StarCore _0x9A30E9F9 / _0xEBDE7D8A
// The view is a CALayer HUD: showRanks / showBorders / showRays / showRankNumber + colors.
// This module keeps the state + the screen-space snapshot struct.
#pragma once

#include <cstdint>
#include <vector>
#include <string>

namespace lux_rank {

struct HudState {
    bool  show_ranks   = true;
    bool  show_borders = false;
    bool  show_rays    = false;
    bool  show_rank_number = true;
    int   filter_border_pid = 0;
    float border_width = 2.0f;
    float ray_width    = 1.5f;
    float font_size    = 12.0f;
    uint32_t rank_text_color = 0xFFFFFFFF;
    uint32_t border_color = 0xFFFFFFFF;
    uint32_t ray_color = 0xFFFFFFFF;
};

// screen-space snapshot (mirror of _0xEBDE7D8A properties)
struct Entry {
    int   rankId = 0;
    int   rankNo = 0;
    uint32_t pid = 0;
    float worldX = 0, worldY = 0, worldR = 0;
    float screenCenterX = 0, screenCenterY = 0, screenRadius = 0;
    bool  onScreen = false;
    bool  isSelf = false, isTeammate = false, isSpike = false;
};

// sort by rankId ascending and assign rankNo (1-based)
void assign_ranks(std::vector<Entry>& v);

// rebuild screen-space fields from world coords + a simple linear map (screen w/h)
void project(std::vector<Entry>& v, float screenW, float screenH, float scale);

// visible = onScreen && (show_ranks || show_rank_number)
std::vector<const Entry*> visible_entries(const std::vector<Entry>& v, const HudState& s);

} // namespace lux_rank
