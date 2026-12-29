// LUX 1.02 port — aim / merge steering algorithms
// Reconstructed from StarCore _0x3BDD52A1 (AILock/Chase) and _0xA00B0561 (split)
// pure math, no game binding.
#pragma once

#include <stddef.h>
#include <math.h>

namespace lux_aim {

struct Vec2 { float x, y; };

inline float vlen(float x, float y) { return sqrtf(x * x + y * y); }

// targetPoint: pick mate ball with max radius; a ball whose Bid == aimBid and
// r >= 0.9 * maxr wins (ties).
bool pick_target(const float* xs, const float* ys, const float* rs, const int* bids, int n,
                 int aim_bid, Vec2& out, float* out_r);

// followOrigin: weighted mean of candidate points, weight = (2v)^2
bool follow_origin(const float* xs, const float* ys, const float* weights, int n, Vec2& out);

// mergeSteer: unit direction from self centroid to landing point
bool merge_steer(Vec2 self_centroid, Vec2 landing, Vec2& out);

// sampleTau: settle time estimate, clamped to [0.03f, 1.5f]
float sample_tau(float cur_speed, float last_speed, double dt_sec);

// landing aim: mate_pos + dir * (landing_dist_mul * mate_r)
bool landing_aim(Vec2 mate_pos, float mate_r, Vec2 dir, float landing_dist_mul, Vec2& out);

// velocity lead: pos + v * tau
bool landing_by_velocity(Vec2 mate_pos, Vec2 mate_vel, float tau, Vec2& out);

} // namespace lux_aim
