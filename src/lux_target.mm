#include "lux_target.h"
#include <cmath>

namespace lux_target {

uint32_t pick_nearest_teammate(const std::vector<Cell>& balls, float sx, float sy) {
    float best = INFINITY;
    uint32_t best_pid = 0;
    for (const Cell& b : balls) {
        if (b.pid == 0) continue;
        if (b.isSelf) continue;
        if (!b.isTeammate) continue;
        if (b.ctype == 4 || b.ctype == 5) continue;
        float dx = b.x - sx, dy = b.y - sy;
        float d2 = dx * dx + dy * dy;
        if (d2 < best) { best = d2; best_pid = b.pid; }
    }
    return best_pid;
}

const Cell* assist_target_cell(const std::vector<Cell>& mate_cells, uint32_t assist_target_bid) {
    if (assist_target_bid == 0) return nullptr;
    for (const Cell& c : mate_cells) {
        if (c.bid == assist_target_bid) return &c;
    }
    return nullptr;
}

bool merge_target(const std::vector<Cell>& mate_cells, uint32_t assist_target_bid,
                  bool has_dual_land, float dual_x, float dual_y, float dual_vx, float dual_vy,
                  bool target_point_ok, float tp_x, float tp_y, float tp_vx, float tp_vy,
                  bool is_dual, bool has_mate_pos, float mate_x, float mate_y,
                  TargetOut& out) {
    if (has_dual_land) {
        out.x = dual_x; out.y = dual_y; out.vx = dual_vx; out.vy = dual_vy; out.source = 1;
        return true;
    }
    if (const Cell* c = assist_target_cell(mate_cells, assist_target_bid)) {
        out.x = c->x; out.y = c->y;
        out.vx = std::isfinite(c->nvx) ? c->nvx : 0.0f;
        out.vy = std::isfinite(c->nvy) ? c->nvy : 0.0f;
        out.source = 2;
        return true;
    }
    if (target_point_ok) {
        out.x = tp_x; out.y = tp_y; out.vx = tp_vx; out.vy = tp_vy; out.source = 3;
        return true;
    }
    if (is_dual && has_mate_pos) {
        out.x = mate_x; out.y = mate_y; out.vx = 0; out.vy = 0; out.source = 4;
        return true;
    }
    return false;
}

} // namespace lux_target
