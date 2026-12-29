// LUX 1.02 port — merge macro state machine (StarCore class _0xE539A849)
// Recovered semantics:
//   onTick:  armed + targetPid required; hold phase writes joystick every
//            clamp(fps,4..40)/1000 s (fps from NSUserDefaults, default 8)
//   autoAim: probe interval; if maxRadius < 0 -> counter++ and disarm at > 150
//            drop detection: maxR / prevR < dropRatio -> pending phase
//   fireBecause: cooldown 0.15 s; delay = splitStepSec * (splitTimes - 1)
//   burst: 6 fingers, hold 6000 us, gap 3000 us (fireSplitTouchGroupAtX:y:group:)
#pragma once

#include <cstdint>

namespace lux_macro {

struct Cfg {
    int   split_times      = 4;
    float split_step_sec   = 0.025f;
    float react_delay      = 0.0f;
    float drop_ratio       = 0.55f;   // dropRatio property
    int   joystick_fps     = 8;       // clamp 4..40
    bool  auto_aim         = true;
    bool  once_only        = false;
    bool  fire_uplink      = true;
    int   finger           = 6;
    int   hold_micros      = 6000;
    int   gap_micros       = 3000;
    float probe_interval   = 0.25f;
    int   max_probe_fail   = 150;     // 0x96
};

struct Input {
    double   now          = 0.0;
    bool     armed        = false;
    uint32_t target_pid   = 0;
    float    max_radius   = -1.0f;   // of target pid, <0 = not found
    bool     has_big_ball = false;
    int      cells        = 0;
    float    mass         = 0.0f;
    float    joy_x        = 0.0f;
    float    joy_y        = 0.0f;
};

struct Output {
    bool  do_fire     = false;
    bool  do_disarm   = false;
    bool  do_hold     = false;
    float joy_x       = 0.0f;
    float joy_y       = 0.0f;
};

class Engine {
public:
    void configure(const Cfg& c) { cfg_ = c; }
    const Cfg& cfg() const { return cfg_; }

    // returns outputs for this tick; call with current Input every frame
    Output on_tick(const Input& in);

    void arm(uint32_t pid);
    void disarm();
    bool armed() const { return armed_; }
    bool pending() const { return pending_; }
    int  probe_fail_count() const { return probe_fail_; }
    double last_fire_time() const { return last_fire_; }
    void reset();

private:
    Cfg      cfg_{};
    bool     armed_       = false;
    bool     pending_     = false;
    uint32_t pid_         = 0;
    int      probe_fail_  = 0;
    float    prev_max_r_  = 0.0f;
    double   last_probe_  = 0.0;
    double   last_fire_   = 0.0;
    double   last_pending_= 0.0;
    double   hold_release_= 0.0;
    double   last_hold_   = 0.0;
    int      pending_cells_ = 0;
};

} // namespace lux_macro
