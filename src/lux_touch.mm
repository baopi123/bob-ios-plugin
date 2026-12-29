#include "lux_touch.h"
#include "lux_hid.h"

namespace lux_touch {

bool Burst::push(const Event& e) {
    if (used_ >= (sizeof(events_) / sizeof(events_[0]))) return false;
    events_[tail_] = e;
    tail_ = (tail_ + 1) % (sizeof(events_) / sizeof(events_[0]));
    used_++;
    return true;
}

bool Burst::pop(Event& e) {
    if (used_ == 0) return false;
    e = events_[head_];
    head_ = (head_ + 1) % (sizeof(events_) / sizeof(events_[0]));
    used_--;
    return true;
}

bool Burst::start(double now_ms, float x, float y, int count) {
    if (count <= 0) return false;
    if (count > 32) count = 32;
    // reset queue
    head_ = tail_ = used_ = 0;
    x_ = x; y_ = y;
    cursor_ms_ = now_ms;

    // materialise all down/up pairs: hold = cfg.hold_micros/1000 ms, gap = cfg.gap_micros/1000 ms
    const double hold = (double)cfg_.hold_micros / 1000.0;
    const double gap  = (double)cfg_.gap_micros / 1000.0;
    int finger = cfg_.finger - 1;          // StarCore passes 6 -> slot 5
    if (finger < 0) finger = 0;
    if (finger > 9) finger = 9;

    double t = now_ms;
    int made = 0;
    for (int i = 0; i < count; i++) {
        Event d{t, finger, x, y, true};
        Event u{t + hold, finger, x, y, false};
        if (!push(d) || !push(u)) break;
        t += hold + gap;
        made++;
    }
    remaining_ = made;
    return made > 0;
}

bool Burst::next(double now_ms, Event& out) {
    if (used_ == 0) return false;
    if (events_[head_].t_ms > now_ms) return false;
    if (remaining_ > 0 && events_[head_].down == false) remaining_--;
    return pop(out);
}

int pump(Burst& b, double now_ms) {
    int n = 0;
    Event e{};
    while (b.next(now_ms, e)) {
        if (e.down) lux_hid::down(e.finger, e.x, e.y);
        else        lux_hid::up(e.finger, e.x, e.y);
        n++;
    }
    return n;
}

} // namespace lux_touch
