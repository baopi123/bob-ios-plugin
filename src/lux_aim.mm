#include "lux_aim.h"
#include <math.h>

namespace lux_aim {

bool pick_target(const float* xs, const float* ys, const float* rs, const int* bids, int n,
                 int aim_bid, Vec2& out, float* out_r) {
    if (!xs || !ys || !rs || n <= 0) return false;
    int best = -1;
    float best_r = -1.0f;
    for (int i = 0; i < n; i++) {
        if (rs[i] > best_r) { best_r = rs[i]; best = i; }
    }
    if (best < 0) return false;
    // aim bid preference: r >= 0.9 * maxr
    if (bids) {
        for (int i = 0; i < n; i++) {
            if (bids[i] == aim_bid && rs[i] >= 0.9f * best_r) { best = i; break; }
        }
    }
    out.x = xs[best];
    out.y = ys[best];
    if (out_r) *out_r = rs[best];
    return true;
}

bool follow_origin(const float* xs, const float* ys, const float* weights, int n, Vec2& out) {
    if (!xs || !ys || !weights || n <= 0) return false;
    double sx = 0.0, sy = 0.0, sw = 0.0;
    for (int i = 0; i < n; i++) {
        double w = (double)weights[i];
        if (!(w > 0.0)) continue;
        sx += (double)xs[i] * w;
        sy += (double)ys[i] * w;
        sw += w;
    }
    if (!(sw > 0.0)) return false;
    out.x = (float)(sx / sw);
    out.y = (float)(sy / sw);
    return true;
}

bool merge_steer(Vec2 self_centroid, Vec2 landing, Vec2& out) {
    float dx = landing.x - self_centroid.x;
    float dy = landing.y - self_centroid.y;
    float len = vlen(dx, dy);
    if (!(len > 0.001f)) return false;
    out.x = dx / len;
    out.y = dy / len;
    return true;
}

float sample_tau(float cur_speed, float last_speed, double dt_sec) {
    // 0.03 .. 1.5 (0x3cf5c28f .. 0x3fc00000)
    const float kMin = 0.03f, kMax = 1.5f;
    if (!(cur_speed > 0.0f)) return kMin;
    float ratio = (last_speed > cur_speed * 1.02f) ? (cur_speed / last_speed) : 1.0f;
    double t = (dt_sec > 0.0) ? dt_sec / (double)ratio : (double)kMin;
    if (t < (double)kMin) t = (double)kMin;
    if (t > (double)kMax) t = (double)kMax;
    return (float)t;
}

bool landing_aim(Vec2 mate_pos, float mate_r, Vec2 dir, float landing_dist_mul, Vec2& out) {
    float len = vlen(dir.x, dir.y);
    if (!(len > 0.001f) || !(mate_r > 0.0f)) return false;
    float ux = dir.x / len, uy = dir.y / len;
    float d = landing_dist_mul * mate_r;
    out.x = mate_pos.x + ux * d;
    out.y = mate_pos.y + uy * d;
    return true;
}

bool landing_by_velocity(Vec2 mate_pos, Vec2 mate_vel, float tau, Vec2& out) {
    if (!(tau > 0.0f)) return false;
    out.x = mate_pos.x + mate_vel.x * tau;
    out.y = mate_pos.y + mate_vel.y * tau;
    return true;
}

} // namespace lux_aim
