// LUX 1.02 port — synthetic touch burst scheduler
// Mirrors fireSplitTouchGroupAtX:y:group: (0xec484):
//   [ctx burstTapHeldAtX:y:count:per finger:6 holdMicros:6000 gapMicros:3000
//        completion:^(...) shouldAbortBeforeNextPair:^BOOL{...}]
#pragma once

#include <stdint.h>
#include <stddef.h>

namespace lux_touch {

struct Event {
    double  t_ms;      // absolute time (ms, monotonic)
    int     finger;    // 0-based finger slot (StarCore uses finger:6 -> slot index 5)
    float   x, y;
    bool    down;      // true=down, false=up
};

struct BurstCfg {
    int   finger      = 6;      // StarCore passes 6
    int   hold_micros = 6000;   // 6 ms
    int   gap_micros  = 3000;   // 3 ms
    int   max_pending = 64;
};

class Burst {
public:
    void configure(const BurstCfg& c) { cfg_ = c; }
    const BurstCfg& cfg() const { return cfg_; }

    // start a group of `count` taps at (x, y)
    bool start(double now_ms, float x, float y, int count);
    bool active() const { return remaining_ > 0 || !events_.empty(); }
    void abort() { events_.clear(); remaining_ = 0; }

    // pop next event if due at now_ms
    bool next(double now_ms, Event& out);

    int  remaining() const { return remaining_; }
    size_t queued() const { return events_.size(); }

private:
    BurstCfg cfg_{};
    float    x_ = 0, y_ = 0;
    double   cursor_ms_ = 0.0;
    int      remaining_  = 0;
    // ring buffer of pending events
    Event    events_[128];
    size_t   head_ = 0, tail_ = 0, used_ = 0;
    bool push(const Event& e);
    bool pop(Event& e);
};

// drain due events and dispatch them through lux_hid (down/up)
int pump(Burst& b, double now_ms);

} // namespace lux_touch
