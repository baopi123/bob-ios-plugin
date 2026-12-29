// LUX 1.02 port — feed (吐球) algorithm core, reconstructed from StarCore _0xCDF937A0
// Pure logic: no game binding; feed Ball views in, get direction/angle out.
#pragma once

#include <cstdint>
#include <vector>

namespace lux_feed {

struct Ball {
    float    x = 0, y = 0, r = 0;
    uint32_t bid = 0, pid = 0, rankId = 0;
    float    spawnTime = 0;
    float    mass = 0;
    float    nvx = 0, nvy = 0;
    int      cells = 0;
    bool     isSpike = false;
    bool     isSelf = false;
};

struct Vec2 { float x = 0, y = 0; };

// selfCentroidX:y:maxR:cells:selfPid: (0x10c0d0)
bool self_centroid(const std::vector<Ball>& cells, uint32_t selfPid, Vec2& out, float* out_maxr = nullptr);

// mateMotherX:y:maxR:sumR2:nvx:nvy:count:forPid:cells: (0x10c890)
bool mate_mother(const std::vector<Ball>& cells, uint32_t forPid, Vec2& out, float* out_maxr = nullptr,
                 double* out_sumr2 = nullptr, float* out_nvx = nullptr, float* out_nvy = nullptr,
                 int* out_count = nullptr);

// findNewMateBallForPid:cells:motherX:motherY:motherR:outBid:outSpawn: (0x10de84)
bool find_new_mate_ball(const std::vector<Ball>& cells, uint32_t forPid, float mx, float my, float mr,
                        float newBallRadiusK, float time_base, const std::vector<uint32_t>& seenBids,
                        uint32_t* out_bid, float* out_spawn);

// steerFeedTowardMate:balls:selfPid: (0x10d900) — returns gain-scaled joystick vector
bool steer_dir(Vec2 centroid, Vec2 mother, float gain, Vec2& out);

// fireTriangleNow (0x10ce04) — atan2 in degrees
bool fire_deg(Vec2 centroid, Vec2 mother, float& out_deg);

// ---- state machine mirror of _0xCDF937A0 --------------------------------
struct State {
    bool     armed = false;
    bool     feed_on = false;        // self[0x72]
    bool     pending_disarm = false; // self[0x73]
    int      fail_count = 0;         // self[0x48]
    bool     last_valid = false;     // self[0x50]
    float    last_maxr = 0;          // self[0x4c]
    uint32_t last_bid = 0;           // self[0x54]
    bool     drop_pending = false;   // self[0x58]
    double   drop_time = 0;          // self[0x60]
    float    drop_r = 0;             // self[0x68]
    uint32_t drop_bid = 0;           // self[0x6c]
    float    time_base = 0;          // self[0x28]
    double   cooldown_until = 0;     // self[0x40]
    double   feed_deadline = 0;      // self[0x80]
    double   feed_start = 0;         // self[0x78]
    Vec2     mother{0, 0};           // self[0x90], 0x94
    float    mother_r = 0;           // self[0x98]
    double   mother_ts = 0;          // self[0xa0]
    std::vector<uint32_t> seen_bids; // self[0x20]
};

// one tick of the feed state machine (tickBody).
// returns: 1 fire-now (angle in *out_deg), 2 steer (vec in *out_steer), 0 none
int tick(State& s, const std::vector<Ball>& cells, uint32_t selfPid, uint32_t matePid, double now,
         float dropRatio, float newBallRadiusK, float steerGain, float& out_deg, Vec2& out_steer);

} // namespace lux_feed
