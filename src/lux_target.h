// LUX 1.02 port — target selection (修改目标), from StarCore _0x3BDD52A1
//   pickNearestTeammate 0xefae0 / assistTargetCell 0xf3e38 / mergeTarget 0xf1528
#pragma once

#include <cstdint>
#include <vector>

namespace lux_target {

struct Cell {
    float x = 0, y = 0, nvx = 0, nvy = 0;
    uint32_t pid = 0, bid = 0;
    int ctype = 0;
    bool isSelf = false, isTeammate = false;
};

// 0xefae0 — nearest teammate to selfPoint; ctype 4/5 excluded
uint32_t pick_nearest_teammate(const std::vector<Cell>& balls, float sx, float sy);

// 0xf3e38 — cell in mateCellsForFollow whose bid == assistTargetBid (0 = none)
const Cell* assist_target_cell(const std::vector<Cell>& mate_cells, uint32_t assist_target_bid);

struct TargetOut {
    float x = 0, y = 0, vx = 0, vy = 0;
    int   source = 0;  // 1=dualLand 2=assist 3=targetPoint 4=playerPos
};

// 0xf1528 — resolve merge target through the priority chain
bool merge_target(const std::vector<Cell>& mate_cells, uint32_t assist_target_bid,
                  bool has_dual_land, float dual_x, float dual_y, float dual_vx, float dual_vy,
                  bool target_point_ok, float tp_x, float tp_y, float tp_vx, float tp_vy,
                  bool is_dual, bool has_mate_pos, float mate_x, float mate_y,
                  TargetOut& out);

} // namespace lux_target
