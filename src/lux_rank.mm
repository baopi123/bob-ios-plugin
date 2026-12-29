#include "lux_rank.h"
#include <algorithm>

namespace lux_rank {

void assign_ranks(std::vector<Entry>& v) {
    std::sort(v.begin(), v.end(), [](const Entry& a, const Entry& b) {
        if (a.rankId != b.rankId) return a.rankId < b.rankId;
        return a.pid < b.pid;
    });
    for (size_t i = 0; i < v.size(); i++) v[i].rankNo = (int)i + 1;
}

void project(std::vector<Entry>& v, float screenW, float screenH, float scale) {
    if (scale <= 0.0f) scale = 1.0f;
    float cx = screenW * 0.5f, cy = screenH * 0.5f;
    for (Entry& e : v) {
        e.screenCenterX = cx + e.worldX * scale;
        e.screenCenterY = cy - e.worldY * scale;
        e.screenRadius  = e.worldR * scale;
        e.onScreen = (e.screenCenterX >= 0 && e.screenCenterX <= screenW &&
                      e.screenCenterY >= 0 && e.screenCenterY <= screenH);
    }
}

std::vector<const Entry*> visible_entries(const std::vector<Entry>& v, const HudState& s) {
    std::vector<const Entry*> out;
    if (!s.show_ranks && !s.show_rank_number) return out;
    for (const Entry& e : v) {
        if (!e.onScreen) continue;
        if (e.isSpike) continue;
        out.push_back(&e);
    }
    return out;
}

} // namespace lux_rank
