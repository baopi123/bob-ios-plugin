#include "lux_macro.h"

namespace lux_macro {

void Engine::reset() {
    armed_ = false;
    pending_ = false;
    pid_ = 0;
    probe_fail_ = 0;
    prev_max_r_ = 0.0f;
    last_probe_ = last_fire_ = last_pending_ = hold_release_ = last_hold_ = 0.0;
    pending_cells_ = 0;
}

void Engine::arm(uint32_t pid) {
    pid_ = pid;
    armed_ = pid != 0;
    probe_fail_ = 0;
    pending_ = false;
}

void Engine::disarm() {
    armed_ = false;
    pending_ = false;
    pid_ = 0;
}

Output Engine::on_tick(const Input& in) {
    Output out{};

    if (!in.armed) { armed_ = false; pending_ = false; return out; }
    if (in.target_pid == 0) return out;

    const double now = in.now;

    // --- autoAim probe branch -------------------------------------------------
    if (cfg_.auto_aim) {
        if (now - last_probe_ >= (double)cfg_.probe_interval) {
            last_probe_ = now;
            if (in.max_radius < 0.0f) {
                probe_fail_++;
                if (probe_fail_ > cfg_.max_probe_fail) {
                    out.do_disarm = true;
                    disarm();
                    return out;
                }
            } else {
                probe_fail_ = 0;
                // drop detection: radius fell below dropRatio of previous radius
                if (prev_max_r_ > 0.5f && in.max_radius > 0.0f) {
                    float ratio = in.max_radius / prev_max_r_;
                    if (ratio < cfg_.drop_ratio) {
                        pending_ = true;
                        last_pending_ = now;
                        pending_cells_ = in.cells;
                    }
                }
                prev_max_r_ = in.max_radius;
            }
        }
    }

    // --- pending -> fire -----------------------------------------------------
    if (pending_) {
        bool stale = (in.cells != pending_cells_ && pending_cells_ != 0);
        if (stale || (now - last_pending_) > 0.35) {
            double cooldown = 0.15;                       // fireBecause 0.15s
            double delay = (double)cfg_.split_step_sec * (double)(cfg_.split_times - 1);
            if ((now - last_fire_) >= cooldown) {
                last_fire_ = now;
                out.do_fire = true;
                pending_ = false;
                if (cfg_.once_only) disarm();
            }
            (void)delay;
        }
    }

    // --- hold phase: write joystick at clamp(fps,4..40) ms interval ----------
    if (hold_release_ > 0.0) {
        if (now >= hold_release_) {
            hold_release_ = 0.0;
        } else {
            int fps = cfg_.joystick_fps;
            if (fps < 4) fps = 4;
            if (fps > 40) fps = 40;
            double interval = (double)fps / 1000.0;
            if (now - last_hold_ >= interval) {
                last_hold_ = now;
                out.do_hold = true;
                out.joy_x = in.joy_x;
                out.joy_y = in.joy_y;
            }
        }
    }

    return out;
}

} // namespace lux_macro
