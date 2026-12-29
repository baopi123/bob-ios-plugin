#include "lux_feed.h"
#include <cmath>
#include <cstring>

namespace lux_feed {
namespace {

inline bool fin(float v) { return std::isfinite(v); }

inline bool mine(const Ball& b, uint32_t selfPid) {
    return b.isSelf || (selfPid != 0 && (b.pid == selfPid || b.rankId == selfPid));
}

inline bool mate_of(const Ball& b, uint32_t forPid) {
    return b.pid == forPid || b.rankId == forPid;
}

} // namespace

bool self_centroid(const std::vector<Ball>& cells, uint32_t selfPid, Vec2& out, float* out_maxr) {
    float maxr = 0.0f;
    for (const Ball& b : cells) {
        if (b.isSpike) continue;
        if (!fin(b.r)) continue;
        if (!mine(b, selfPid)) continue;
        if (b.r > maxr) maxr = b.r;
    }
    if (!(maxr > 0.0f)) return false;

    const float t = maxr * 0.5f;
    double sx = 0, sy = 0, sw = 0;
    for (const Ball& b : cells) {
        if (b.isSpike) continue;
        if (!mine(b, selfPid)) continue;
        if (!fin(b.x) || !fin(b.y) || !fin(b.r)) continue;
        if (b.r < t) continue;
        double w = b.r > 0.001f ? (double)b.r : 0.001;
        sx += (double)b.x * w;
        sy += (double)b.y * w;
        sw += w;
    }
    if (!(sw > 0.0)) return false;
    out.x = (float)(sx / sw);
    out.y = (float)(sy / sw);
    if (out_maxr) *out_maxr = maxr;
    return true;
}

bool mate_mother(const std::vector<Ball>& cells, uint32_t forPid, Vec2& out, float* out_maxr,
                 double* out_sumr2, float* out_nvx, float* out_nvy, int* out_count) {
    float maxr = -1.0f;
    double sumr2 = 0.0;
    int count = 0;
    float nvx = 0, nvy = 0;
    Vec2 pos{0, 0};

    for (const Ball& b : cells) {
        if (b.isSpike) continue;
        if (!fin(b.r) || b.r <= 0.0f) continue;
        if (!mate_of(b, forPid)) continue;

        count += (b.cells ? b.cells : 1);
        double w = (fin(b.mass) && b.mass > 0.0f) ? (double)b.mass : (double)b.r * (double)b.r;
        sumr2 += w;

        if (b.r > maxr) {
            maxr = b.r;
            pos.x = b.x; pos.y = b.y;
            nvx = b.nvx; nvy = b.nvy;
        }
    }
    if (maxr < 0.0f) return false;
    out = pos;
    if (out_maxr) *out_maxr = maxr;
    if (out_sumr2) *out_sumr2 = sumr2;
    if (out_nvx) *out_nvx = nvx;
    if (out_nvy) *out_nvy = nvy;
    if (out_count) *out_count = count;
    return true;
}

bool find_new_mate_ball(const std::vector<Ball>& cells, uint32_t forPid, float mx, float my, float mr,
                        float newBallRadiusK, float time_base, const std::vector<uint32_t>& seenBids,
                        uint32_t* out_bid, float* out_spawn) {
    float radius_lim = mr * newBallRadiusK;
    if (radius_lim < 6.0f) radius_lim = 6.0f;
    const float time_lim = time_base + 0.05f;

    float best = -INFINITY;
    uint32_t best_bid = 0;
    bool found = false;

    for (const Ball& b : cells) {
        if (b.isSpike) continue;
        if (!mate_of(b, forPid)) continue;
        if (b.bid == 0) continue;
        bool seen = false;
        for (uint32_t s : seenBids) if (s == b.bid) { seen = true; break; }
        if (seen) continue;
        if (!fin(b.spawnTime)) continue;
        if (b.spawnTime <= time_lim) continue;
        if (!fin(b.x) || !fin(b.y)) continue;
        float dx = b.x - mx, dy = b.y - my;
        float d = sqrtf(dx * dx + dy * dy);
        if (d > radius_lim) continue;
        if (b.spawnTime <= best) continue;
        best = b.spawnTime;
        best_bid = b.bid;
        found = true;
    }
    if (!found) return false;
    if (out_bid) *out_bid = best_bid;
    if (out_spawn) *out_spawn = best;
    return true;
}

bool steer_dir(Vec2 centroid, Vec2 mother, float gain, Vec2& out) {
    float dx = mother.x - centroid.x;
    float dy = mother.y - centroid.y;
    float len = sqrtf(dx * dx + dy * dy);
    if (!std::isfinite(len) || len < 0.01f) return false;
    out.x = (dx / len) * gain;
    out.y = (dy / len) * gain;
    return true;
}

bool fire_deg(Vec2 centroid, Vec2 mother, float& out_deg) {
    float dy = mother.y - centroid.y;
    float dx = mother.x - centroid.x;
    double deg = std::atan2((double)dy, (double)dx) * 180.0 / 3.14159265358979323846;
    if (!std::isfinite(deg)) return false;
    out_deg = (float)deg;
    return true;
}

int tick(State& s, const std::vector<Ball>& cells, uint32_t selfPid, uint32_t matePid, double now,
         float dropRatio, float newBallRadiusK, float steerGain, float& out_deg, Vec2& out_steer) {
    if (!s.armed) return 0;
    if (s.pending_disarm) { s.pending_disarm = false; s.armed = false; return 0; }
    if (matePid == 0) return 0;

    Vec2 c; float cmaxr = 0;
    if (!self_centroid(cells, selfPid, c, &cmaxr)) return 0;
    if (now < s.cooldown_until) return 0;

    Vec2 m; float mr = 0;
    if (!mate_mother(cells, matePid, m, &mr)) {
        s.fail_count++;
        return 0;
    }
    s.fail_count = 0;
    s.mother = m; s.mother_r = mr; s.mother_ts = now;

    uint32_t bid = 0; float sp = 0;
    bool newball = find_new_mate_ball(cells, matePid, m.x, m.y, mr, newBallRadiusK, s.time_base,
                                      s.seen_bids, &bid, &sp);

    // drop / split detection
    if (s.last_valid && s.last_maxr > 0.5f && mr > 0.0f) {
        float ratio = mr / s.last_maxr;
        if (ratio < dropRatio && !s.drop_pending) {
            s.drop_pending = true;
            s.drop_time = now;
            s.drop_r = s.last_maxr;
            s.drop_bid = s.last_bid;
        }
    }
    if (s.drop_pending) {
        if (bid > s.drop_bid) {
            s.drop_pending = false;
            s.last_maxr = mr; s.last_bid = bid; s.last_valid = true;
        } else {
            return 0;
        }
    } else {
        s.last_maxr = mr; s.last_bid = bid; s.last_valid = true;
    }
    if (newball && s.seen_bids.size() <= 0xff) s.seen_bids.push_back(bid);

    if (fire_deg(c, m, out_deg)) return 1;
    (void)steerGain; (void)out_steer;
    return 0;
}

} // namespace lux_feed
