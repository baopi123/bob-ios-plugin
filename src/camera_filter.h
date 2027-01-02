#pragma once

#include <cmath>
#include <algorithm>

namespace bob_cam {

struct Vec3 {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
};

struct MapBounds {
    float x = 0.0f;
    float y = 0.0f;
    float w = 0.0f;
    float h = 0.0f;
    bool  valid = false;
};

struct FilterConfig {
    bool  active         = false; // true when view zoom override is enabled in-match
    bool  smooth_enabled = true;  // Lerp / damping on zoom & camera center
    bool  user_adjusting = false; // slider is actively moving
    float req_scale      = 1.0f;  // requested multiplier [1.00 .. kMaxZoomScale]
};

struct FilterInput {
    float        dt              = 0.016f;
    float        raw_ortho       = 0.0f;
    Vec3         raw_pos{};
    float        aspect          = 1.7778f;
    MapBounds    bounds{};
    bool         pre_cull_synced = false; // true when PostRender restores native cam state
    FilterConfig cfg{};
};

struct FilterOutput {
    bool  apply_ortho    = false;
    bool  apply_pos      = false;
    float out_ortho      = 0.0f;
    Vec3  out_pos{};
    float base_ortho     = 0.0f; // tracked native baseline ortho
    float target_ortho   = 0.0f; // zoom-capped & map-fitted target ortho
    float max_cap_ortho  = 0.0f; // computed max allowed ortho for current map & aspect
};

struct FilterState {
    bool  has_base        = false;
    float smooth_base     = 0.0f;

    bool  has_ortho       = false;
    float smooth_ortho    = 0.0f;
    float last_out_ortho  = 0.0f;
    bool  ortho_override  = false;

    bool  has_pos         = false;
    Vec3  smooth_pos{};

    void reset() {
        has_base       = false;
        smooth_base    = 0.0f;
        has_ortho      = false;
        smooth_ortho   = 0.0f;
        last_out_ortho = 0.0f;
        ortho_override = false;
        has_pos        = false;
        smooth_pos     = Vec3{};
    }
};

constexpr float kMinOrtho         = 12.0f;
constexpr float kMinNativeOrtho   = 12.0f;
constexpr float kMaxNativeOrtho   = 90.0f;
constexpr float kMaxZoomScale     = 2.00f;
constexpr float kAbsMaxOrtho      = 110.0f;
constexpr float kSnapTeleportDist = 45.0f;

inline float clampf_val(float v, float lo, float hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

inline bool validate_map_bounds(float rx, float ry, float rw, float rh, const Vec3& cam_pos, MapBounds& out) {
    out = MapBounds{};
    if (!std::isfinite(rx) || !std::isfinite(ry) || !std::isfinite(rw) || !std::isfinite(rh)) {
        return false;
    }
    if (rw < 20.0f || rh < 20.0f || rw > 10000.0f || rh > 10000.0f) {
        return false;
    }
    if (!std::isfinite(cam_pos.x) || !std::isfinite(cam_pos.y)) {
        return false;
    }
    // Sanity check: ensure CameraRect uses the same coordinate frame as Camera.main transform
    constexpr float kMargin = 60.0f;
    if (cam_pos.x < rx - kMargin || cam_pos.x > rx + rw + kMargin ||
        cam_pos.y < ry - kMargin || cam_pos.y > ry + rh + kMargin) {
        return false;
    }
    out.x = rx;
    out.y = ry;
    out.w = rw;
    out.h = rh;
    out.valid = true;
    return true;
}

inline float compute_map_max_ortho(const MapBounds& b, float aspect) {
    if (!b.valid) return kAbsMaxOrtho;
    float asp = clampf_val(aspect, 0.5f, 4.0f);
    float fit_h = b.h * 0.5f;
    float fit_w = (b.w * 0.5f) / asp;
    float cap = (fit_h < fit_w) ? fit_h : fit_w;
    if (cap < kMinOrtho) cap = kMinOrtho;
    return cap;
}

inline Vec3 clamp_center_to_bounds(const Vec3& p, float ortho_size, float aspect, const MapBounds& b) {
    Vec3 r = p;
    if (!b.valid) return r;
    float asp = clampf_val(aspect, 0.5f, 4.0f);
    float half_h = (ortho_size > 0.0f) ? ortho_size : kMinOrtho;
    float half_w = half_h * asp;

    float min_x = b.x + half_w;
    float max_x = b.x + b.w - half_w;
    if (min_x >= max_x) {
        r.x = b.x + b.w * 0.5f;
    } else {
        r.x = clampf_val(p.x, min_x, max_x);
    }

    float min_y = b.y + half_h;
    float max_y = b.y + b.h - half_h;
    if (min_y >= max_y) {
        r.y = b.y + b.h * 0.5f;
    } else {
        r.y = clampf_val(p.y, min_y, max_y);
    }
    return r;
}

inline FilterOutput step(FilterState& st, const FilterInput& in) {
    FilterOutput out{};
    if (!std::isfinite(in.raw_ortho) || in.raw_ortho <= 0.5f || in.raw_ortho >= 500.0f) {
        return out;
    }

    float dt = clampf_val(in.dt, 0.002f, 0.100f);
    float aspect = clampf_val(std::isfinite(in.aspect) ? in.aspect : 1.7778f, 0.5f, 4.0f);
    float scale = clampf_val(std::isfinite(in.cfg.req_scale) ? in.cfg.req_scale : 1.0f, 1.0f, kMaxZoomScale);
    float map_cap = compute_map_max_ortho(in.bounds, aspect);
    out.max_cap_ortho = map_cap;

    // 1. Track native orthographic baseline cleanly without positive-feedback drift
    if (in.pre_cull_synced) {
        // PostRender restores exact native ortho after every frame -> raw_ortho is untainted
        if (!st.has_base || !in.cfg.smooth_enabled || std::fabs(in.raw_ortho - st.smooth_base) > 35.0f) {
            st.smooth_base = in.raw_ortho;
            st.has_base = true;
        } else {
            float alpha_b = 1.0f - std::exp(-7.5f * dt);
            st.smooth_base += (in.raw_ortho - st.smooth_base) * alpha_b;
        }
    } else {
        // Fallback (unsynced CADisplayLink): CameraFollow may lerp back from last_out_ortho toward native.
        // Only adopt raw_ortho when override isn't active OR when native legitimately grows above last_out_ortho.
        if (!st.has_base || !st.ortho_override) {
            if (in.raw_ortho >= kMinNativeOrtho && in.raw_ortho <= kMaxNativeOrtho) {
                st.smooth_base = in.raw_ortho;
                st.has_base = true;
            }
        } else if (in.raw_ortho > st.last_out_ortho + 0.35f && in.raw_ortho <= kAbsMaxOrtho) {
            float alpha_up = 1.0f - std::exp(-6.0f * dt);
            st.smooth_base += (in.raw_ortho - st.smooth_base) * alpha_up;
        }
    }

    if (!st.has_base) {
        out.out_ortho = in.raw_ortho;
        out.out_pos = in.raw_pos;
        return out;
    }

    out.base_ortho = st.smooth_base;

    if (!in.cfg.active) {
        if (st.ortho_override) {
            if (in.cfg.smooth_enabled && std::fabs(st.smooth_ortho - st.smooth_base) > 0.15f) {
                float alpha_ret = 1.0f - std::exp(-12.0f * dt);
                st.smooth_ortho += (st.smooth_base - st.smooth_ortho) * alpha_ret;
                out.apply_ortho = true;
                out.out_ortho = clampf_val(st.smooth_ortho, kMinOrtho, kAbsMaxOrtho);
                out.target_ortho = st.smooth_base;
                st.last_out_ortho = out.out_ortho;
                if (in.bounds.valid && std::isfinite(in.raw_pos.x) && std::isfinite(in.raw_pos.y)) {
                    Vec3 clamped = clamp_center_to_bounds(in.raw_pos, out.out_ortho, aspect, in.bounds);
                    st.smooth_pos = clamped;
                    st.has_pos = true;
                    out.out_pos = clamped;
                    out.apply_pos = (std::fabs(clamped.x - in.raw_pos.x) > 1e-3f ||
                                     std::fabs(clamped.y - in.raw_pos.y) > 1e-3f);
                } else {
                    out.out_pos = in.raw_pos;
                }
            } else {
                st.ortho_override = false;
                st.smooth_ortho = in.raw_ortho;
                st.last_out_ortho = in.raw_ortho;
                st.has_pos = false;
                out.apply_ortho = true; // write final native restore once
                out.out_ortho = st.smooth_base;
                out.target_ortho = st.smooth_base;
                out.out_pos = in.raw_pos;
            }
        } else {
            st.smooth_ortho = in.raw_ortho;
            st.last_out_ortho = in.raw_ortho;
            st.has_pos = false;
            out.out_ortho = in.raw_ortho;
            out.target_ortho = in.raw_ortho;
            out.out_pos = in.raw_pos;
        }
        return out;
    }

    // 2. Active Zoom with Max-Scale Cap & Map-Fit Cap
    float target_o = st.smooth_base * scale;
    float eff_cap = (map_cap > st.smooth_base) ? map_cap : st.smooth_base;
    if (in.raw_ortho > eff_cap) eff_cap = in.raw_ortho;
    if (target_o > eff_cap) target_o = eff_cap;
    if (target_o < st.smooth_base) target_o = st.smooth_base;
    target_o = clampf_val(target_o, kMinOrtho, eff_cap);

    if (!st.has_ortho || !st.ortho_override) {
        st.smooth_ortho = in.raw_ortho;
        st.has_ortho = true;
    }
    if (in.cfg.smooth_enabled) {
        float k_zoom = in.cfg.user_adjusting ? 16.0f : 7.5f;
        float alpha_o = 1.0f - std::exp(-k_zoom * dt);
        st.smooth_ortho += (target_o - st.smooth_ortho) * alpha_o;
    } else {
        st.smooth_ortho = target_o;
    }
    st.smooth_ortho = clampf_val(st.smooth_ortho, kMinOrtho, eff_cap);
    st.last_out_ortho = st.smooth_ortho;
    st.ortho_override = true;

    out.apply_ortho  = true;
    out.out_ortho    = st.smooth_ortho;
    out.target_ortho = target_o;

    // 3. Smooth Camera Center Follow (damped on rapid split/merge jumps, instant on respawn) + Viewport Clamp
    if (std::isfinite(in.raw_pos.x) && std::isfinite(in.raw_pos.y) && std::isfinite(in.raw_pos.z)) {
        Vec3 target_pos = in.bounds.valid
                        ? clamp_center_to_bounds(in.raw_pos, st.smooth_ortho, aspect, in.bounds)
                        : in.raw_pos;

        if (!st.has_pos || !in.cfg.smooth_enabled) {
            st.smooth_pos = target_pos;
            st.has_pos = true;
        } else {
            float dx = target_pos.x - st.smooth_pos.x;
            float dy = target_pos.y - st.smooth_pos.y;
            float dist = std::sqrt(dx * dx + dy * dy);
            if (dist > kSnapTeleportDist) {
                st.smooth_pos = target_pos;
            } else {
                // Smooth damping scales smoothly from crisp 20/s (normal steering) to 10/s (split/merge shift)
                float t_jump = clampf_val((dist - 1.0f) / 2.5f, 0.0f, 1.0f);
                float k_pos  = 20.0f - 10.0f * t_jump;
                float alpha_p = 1.0f - std::exp(-k_pos * dt);
                st.smooth_pos.x += dx * alpha_p;
                st.smooth_pos.y += dy * alpha_p;
                st.smooth_pos.z  = in.raw_pos.z;
            }
        }

        if (in.bounds.valid) {
            st.smooth_pos = clamp_center_to_bounds(st.smooth_pos, st.smooth_ortho, aspect, in.bounds);
        }
        st.smooth_pos.z = in.raw_pos.z;
        out.out_pos = st.smooth_pos;
        out.apply_pos = (std::fabs(out.out_pos.x - in.raw_pos.x) > 1e-4f ||
                         std::fabs(out.out_pos.y - in.raw_pos.y) > 1e-4f);
    } else {
        out.out_pos = in.raw_pos;
        out.apply_pos = false;
    }

    return out;
}

} // namespace bob_cam
