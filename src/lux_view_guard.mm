// LUX 1.02 port — view scale / graphics / time scale / frame lock / joystick / joyBrag guards
// Reconstructed from StarCore.dylib (_0x625B8202):
//   onTick schedules 6 guards:
//     joystick 1.5s | viewScale C1 (1.0s) | timeScale 0.25s | graphics 2.0s | frameLock 2.0s | joyBrag
//   wantViewScale:  mode 1 -> 0.462f, mode 2 -> 1.0f, mode 3 -> clamp(custom, 0.01f, 5.0f), else 0.0f
//   guardViewScale: |cur - want| > 5e-4f then write (limit 0.05..64.0); StarCore 0x15789c/0x1639dc/0x157960
//   bindGraphics (0x170514): QualitySettings x9 + Screen x3 (12 Unity methods)
//   applyGraphicsProfile (0x16e744): mode 1 / 2 / 3
//   wantRenderPixels (0x16ee3c): nativeBounds * scale (mode3 <= 0.75), area <= 7.68e6, floor >= 480x320
//   guardTimeScale: 0.25s, UnityEngine.Time.set_timeScale / get_timeScale
//   guardFrameLock: 2.0s, Application.set_targetFrameRate(fps) + QualitySettings.set_vSyncCount(0)
//   bindLocalData:  LocalDataManager.{set/get_TouchDragThreshold, set/get_JostickOffset} (clamp 0..1314)

#include "lux_view_guard.h"
#include "il2cpp_bridge.h"
#include "plugin_log.h"

#include <algorithm>
#include <cmath>
#include <cstring>

namespace lux_vg {
namespace {

const float kViewScaleMode1    = 0.462f; // 0x3eeca5df
const float kViewScaleMin      = 0.01f;  // 0x3c23d70a
const float kViewScaleMax      = 5.0f;
const float kViewScaleEps      = 5e-4f;  // 0x3a03126f
const float kViewScaleWriteMin = 0.05f;  // 0x3d4ccccc
const float kViewScaleWriteMax = 64.0f;  // 0x42800000

struct State {
    bool  inited = false;
    bool  ready  = false;

    // ViewScale (StarCore 0x15789c writeF32 / 0x1639dc readF32 / 0x157960 addr cache)
    il2cpp::Class*            cls_camera_follow = nullptr;
    il2cpp::FieldInfo*        f_view_scale      = nullptr;
    size_t                    off_view_scale    = 0;

    // bindTime
    il2cpp::Class*            cls_time          = nullptr;
    const il2cpp::MethodInfo* m_set_time_scale  = nullptr;
    const il2cpp::MethodInfo* m_get_time_scale  = nullptr;

    // bindFrameLock (0x170f20)
    il2cpp::Class*            cls_application   = nullptr;
    const il2cpp::MethodInfo* m_set_target_fps  = nullptr;

    // bindGraphics (0x170514): 9 QualitySettings + 3 Screen = 12 Unity methods
    il2cpp::Class*            cls_quality       = nullptr;
    const il2cpp::MethodInfo* m_set_master_tex  = nullptr; // 0x100 set_masterTextureLimit
    const il2cpp::MethodInfo* m_set_aniso       = nullptr; // 0x108 set_anisotropicFiltering
    const il2cpp::MethodInfo* m_set_aa          = nullptr; // 0x110 set_antiAliasing
    const il2cpp::MethodInfo* m_set_lod_bias    = nullptr; // 0x118 set_lodBias
    const il2cpp::MethodInfo* m_set_vsync       = nullptr; // 0x120 set_vSyncCount
    const il2cpp::MethodInfo* m_set_pixel_light = nullptr; // 0x128 set_pixelLightCount
    const il2cpp::MethodInfo* m_set_shadow_dist = nullptr; // 0x130 set_shadowDistance
    const il2cpp::MethodInfo* m_set_refl_probes = nullptr; // 0x138 set_realtimeReflectionProbes
    const il2cpp::MethodInfo* m_set_soft_part   = nullptr; // 0x140 set_softParticles

    il2cpp::Class*            cls_screen        = nullptr;
    const il2cpp::MethodInfo* m_set_resolution  = nullptr; // 0x150 Screen.SetResolution (3 args)
    const il2cpp::MethodInfo* m_get_width       = nullptr; // 0x158 Screen.get_width
    const il2cpp::MethodInfo* m_get_height      = nullptr; // 0x160 Screen.get_height

    // bindLocalData (progress_r35): LocalDataManager
    il2cpp::Class*            cls_local_data    = nullptr;
    const il2cpp::MethodInfo* m_set_drag_thr    = nullptr; // set_TouchDragThreshold
    const il2cpp::MethodInfo* m_get_drag_thr    = nullptr; // get_TouchDragThreshold
    const il2cpp::MethodInfo* m_set_joy_offset  = nullptr; // set_JostickOffset (note Unity typo preserved)
    const il2cpp::MethodInfo* m_get_joy_offset  = nullptr; // get_JostickOffset

    // Config state
    int    view_mode       = 0;     // 0 = off, 1 = 0.462, 2 = 1.0, 3 = custom
    float  view_custom     = 1.0f;

    bool   time_force      = false;
    float  time_mul        = 1.0f;

    bool   frame_lock      = false;
    int    frame_fps       = 60;

    int    gfx_mode        = 0;     // 0 = off, 1 / 2 / 3
    double render_scale    = 1.0;
    double native_w        = 0.0;
    double native_h        = 0.0;

    bool   joy_enabled     = false;
    int    joy_drag_thr    = 0;
    int    joy_offset      = 0;

    void (*joy_brag_cb)()  = nullptr;

    uint64_t last_view_ms     = 0;
    uint64_t last_time_ms     = 0;
    uint64_t last_frame_ms    = 0;
    uint64_t last_graphics_ms = 0;
    uint64_t last_joystick_ms = 0;
};

State g;

bool resolve_camera_follow() {
    if (g.cls_camera_follow) return true;
    static const char* kCls[] = {"CameraFollow", "ViewScale", "CameraFollowController"};
    for (const char* name : kCls) {
        g.cls_camera_follow = il2cpp::find_class("", name);
        if (!g.cls_camera_follow) g.cls_camera_follow = il2cpp::find_class("UnityEngine", name);
        if (g.cls_camera_follow) break;
    }
    if (!g.cls_camera_follow) return false;
    g.f_view_scale = il2cpp::find_field(g.cls_camera_follow, "ViewScale");
    if (!g.f_view_scale) g.f_view_scale = il2cpp::find_field(g.cls_camera_follow, "viewScale");
    if (!g.f_view_scale) return false;
    g.off_view_scale = il2cpp::get_field_offset(g.f_view_scale);
    return g.off_view_scale != 0;
}

bool invoke_static_1(const il2cpp::MethodInfo* m, void* arg0) {
    if (!m || !arg0) return false;
    void* args[1] = { arg0 };
    il2cpp::Object* exc = nullptr;
    il2cpp::runtime_invoke(m, nullptr, args, &exc);
    return exc == nullptr;
}

bool read_static_i32(const il2cpp::MethodInfo* m, int& out) {
    if (!m) return false;
    il2cpp::Object* exc = nullptr;
    il2cpp::Object* ret = il2cpp::runtime_invoke(m, nullptr, nullptr, &exc);
    if (exc || !ret) return false;
    std::memcpy(&out, reinterpret_cast<char*>(ret) + sizeof(void*) * 2, sizeof(int));
    return true;
}

// 0x170514 bindGraphics: resolve all 12 Unity QualitySettings + Screen methods
void bind_graphics() {
    g.cls_quality = il2cpp::find_class("UnityEngine", "QualitySettings");
    if (g.cls_quality) {
        g.m_set_master_tex  = il2cpp::find_method(g.cls_quality, "set_masterTextureLimit", 1);
        g.m_set_aniso       = il2cpp::find_method(g.cls_quality, "set_anisotropicFiltering", 1);
        g.m_set_aa          = il2cpp::find_method(g.cls_quality, "set_antiAliasing", 1);
        g.m_set_lod_bias    = il2cpp::find_method(g.cls_quality, "set_lodBias", 1);
        g.m_set_vsync       = il2cpp::find_method(g.cls_quality, "set_vSyncCount", 1);
        g.m_set_pixel_light = il2cpp::find_method(g.cls_quality, "set_pixelLightCount", 1);
        g.m_set_shadow_dist = il2cpp::find_method(g.cls_quality, "set_shadowDistance", 1);
        g.m_set_refl_probes = il2cpp::find_method(g.cls_quality, "set_realtimeReflectionProbes", 1);
        g.m_set_soft_part   = il2cpp::find_method(g.cls_quality, "set_softParticles", 1);
    }
    g.cls_screen = il2cpp::find_class("UnityEngine", "Screen");
    if (g.cls_screen) {
        g.m_set_resolution = il2cpp::find_method(g.cls_screen, "SetResolution", 3);
        g.m_get_width      = il2cpp::find_method(g.cls_screen, "get_width", 0);
        g.m_get_height     = il2cpp::find_method(g.cls_screen, "get_height", 0);
    }
}

// progress_r35 bindLocalData: LocalDataManager.TouchDragThreshold & JostickOffset
void bind_local_data() {
    g.cls_local_data = il2cpp::find_class("", "LocalDataManager");
    if (g.cls_local_data) {
        g.m_set_drag_thr   = il2cpp::find_method(g.cls_local_data, "set_TouchDragThreshold", 1);
        g.m_get_drag_thr   = il2cpp::find_method(g.cls_local_data, "get_TouchDragThreshold", 0);
        g.m_set_joy_offset = il2cpp::find_method(g.cls_local_data, "set_JostickOffset", 1);
        g.m_get_joy_offset = il2cpp::find_method(g.cls_local_data, "get_JostickOffset", 0);
    }
}

} // namespace

void init() {
    if (g.inited) return;
    g.inited = true;

    g.ready = resolve_camera_follow();

    // bindTime
    g.cls_time = il2cpp::find_class("UnityEngine", "Time");
    if (g.cls_time) {
        g.m_set_time_scale = il2cpp::find_method(g.cls_time, "set_timeScale", 1);
        g.m_get_time_scale = il2cpp::find_method(g.cls_time, "get_timeScale", 0);
    }

    // bindFrameLock (0x170f20)
    g.cls_application = il2cpp::find_class("UnityEngine", "Application");
    if (g.cls_application) {
        g.m_set_target_fps = il2cpp::find_method(g.cls_application, "set_targetFrameRate", 1);
    }

    bind_graphics();
    bind_local_data();

    bob_log::logf("[lux_vg] init ready=%d cam_cls=%p view_off=0x%llx time=%p/%p fps=%p vsync=%p screen=%p local=%p",
                  (int)g.ready, (void*)g.cls_camera_follow, (unsigned long long)g.off_view_scale,
                  (void*)g.m_set_time_scale, (void*)g.m_get_time_scale,
                  (void*)g.m_set_target_fps, (void*)g.m_set_vsync,
                  (void*)g.m_set_resolution, (void*)g.cls_local_data);
}

bool ready() { return g.ready; }

// ---- 1) View scale ----

void set_view_scale_mode(int mode, float custom) {
    g.view_mode = mode;
    g.view_custom = custom;
}

int view_scale_mode() { return g.view_mode; }

float want_view_scale() {
    switch (g.view_mode) {
        case 1: return kViewScaleMode1; // 0.462f
        case 2: return 1.0f;
        case 3: {
            float v = g.view_custom;
            if (!std::isfinite(v)) return 1.0f;
            if (v < kViewScaleMin) v = kViewScaleMin;
            if (v > kViewScaleMax) v = kViewScaleMax;
            return v;
        }
        default: return 0.0f;
    }
}

static void* camera_instance() {
    if (!g.cls_camera_follow) return nullptr;
    void* inst = il2cpp::get_singleton(g.cls_camera_follow);
    return il2cpp::is_valid_ptr(inst) ? inst : nullptr;
}

float current_view_scale() {
    if (!g.ready || g.off_view_scale == 0) return 1.0f;
    void* inst = camera_instance();
    if (!inst) return 1.0f;
    float v = 1.0f;
    if (!il2cpp::read_field(inst, g.off_view_scale, v)) return 1.0f;
    if (v > 0.001f && std::isfinite(v)) return v;
    return 1.0f;
}

int guard_view_scale() {
    if (!g.ready) return 0;
    float want = want_view_scale();
    if (!(want > 0.0f)) return 0;
    float cur = current_view_scale();
    if (std::fabs(cur - want) <= kViewScaleEps) return 0;
    if (want < kViewScaleWriteMin || want > kViewScaleWriteMax) return 0;
    void* inst = camera_instance();
    if (!inst) return 0;
    if (!il2cpp::write_field(inst, g.off_view_scale, want)) return 0;
    return 1;
}

// ---- 2) Time scale ----

void set_time_scale(float mul, bool force) {
    g.time_mul = mul;
    g.time_force = force;
}

float current_time_scale() {
    if (!g.m_get_time_scale) return 1.0f;
    il2cpp::Object* exc = nullptr;
    il2cpp::Object* ret = il2cpp::runtime_invoke(g.m_get_time_scale, nullptr, nullptr, &exc);
    if (exc || !ret) return 1.0f;
    float v = 1.0f;
    std::memcpy(&v, reinterpret_cast<char*>(ret) + sizeof(void*) * 2, sizeof(float));
    return (std::isfinite(v) && v > 0.001f) ? v : 1.0f;
}

int guard_time_scale() {
    if (!g.m_set_time_scale) return 0;
    if (!g.time_force && g.time_mul <= 1.0f) return 0;
    float cur = current_time_scale();
    float want = g.time_mul;
    if (std::fabs(cur - want) <= kViewScaleEps) return 0;
    return invoke_static_1(g.m_set_time_scale, &want) ? 1 : 0;
}

// ---- 3) Frame lock ----

void set_frame_lock(bool enabled, int fps) {
    g.frame_lock = enabled;
    if (fps > 0) g.frame_fps = fps;
}

int guard_frame_lock() {
    if (!g.frame_lock) return 0;
    int fps = g.frame_fps;
    if (fps <= 0) return 0;
    int zero = 0;
    if (g.m_set_vsync) invoke_static_1(g.m_set_vsync, &zero); // vSyncCount = 0
    if (!g.m_set_target_fps) return 0;
    return invoke_static_1(g.m_set_target_fps, &fps) ? 1 : 0;
}

// ---- 4) Graphics profile & render pixels ----

void set_graphics_mode(int mode, double render_scale, double native_w, double native_h) {
    g.gfx_mode = mode;
    g.render_scale = render_scale;
    if (native_w > 0.0 && native_h > 0.0) {
        g.native_w = native_w;
        g.native_h = native_h;
    }
}

// 0x16e744 applyGraphicsProfile: 3-tier parameter table (progress_r33)
bool graphics_profile_for_mode(int mode, GraphicsProfile& out) {
    switch (mode) {
        case 1: // balanced
            out = GraphicsProfile{0, 2, 2, 1.5f, 2, false, 0.0f, true, true};
            return true;
        case 2: // high quality
            out = GraphicsProfile{0, 2, 4, 2.5f, 4, false, 0.0f, true, true};
            return true;
        case 3: // performance
            out = GraphicsProfile{1, 0, 0, 0.7f, 0, true, 0.0f, false, false};
            return true;
        default:
            return false;
    }
}

// 0x16ee3c wantRenderPixels (progress_r38)
void want_render_pixels(double native_w, double native_h, double render_scale, int gfx_mode,
                        int& out_w, int& out_h) {
    double big = std::max(native_w, native_h);
    double small = std::min(native_w, native_h);
    double scale = (std::isfinite(render_scale) && render_scale > 0.0) ? render_scale : 1.0;
    if (gfx_mode == 3 && scale > kRenderMode3MaxScale) {
        scale = kRenderMode3MaxScale; // mode 3 capped at 0.75
    }
    double w = std::floor(big * scale);
    double h = std::floor(small * scale);
    double area = w * h;
    if (area > kRenderMaxPixelArea && area > 0.0) { // 0x415d4c0000000000 (7,680,000)
        double k = std::sqrt(kRenderMaxPixelArea / area);
        w = std::floor(w * k);
        h = std::floor(h * k);
    }
    if (w < kRenderMinWidth)  w = kRenderMinWidth;  // >= 480
    if (h < kRenderMinHeight) h = kRenderMinHeight; // >= 320
    out_w = static_cast<int>(w);
    out_h = static_cast<int>(h);
}

// 0x16e744 applyGraphicsProfile
int apply_graphics_profile(int mode) {
    GraphicsProfile p{};
    if (!graphics_profile_for_mode(mode, p)) return 0;
    int applied = 0;
    int mtl = p.master_texture_limit;
    int aniso = p.anisotropic_filtering;
    int aa = p.anti_aliasing;
    float lod = p.lod_bias;
    int plc = p.pixel_light_count;
    float sd = p.shadow_distance;
    uint8_t rp = p.realtime_reflection_probes ? 1 : 0;
    uint8_t sp = p.soft_particles ? 1 : 0;

    if (g.m_set_master_tex)  applied |= invoke_static_1(g.m_set_master_tex, &mtl) ? 1 : 0;
    if (g.m_set_aniso)       applied |= invoke_static_1(g.m_set_aniso, &aniso) ? 1 : 0;
    if (g.m_set_aa)          applied |= invoke_static_1(g.m_set_aa, &aa) ? 1 : 0;
    if (g.m_set_lod_bias)    applied |= invoke_static_1(g.m_set_lod_bias, &lod) ? 1 : 0;
    if (g.m_set_pixel_light) applied |= invoke_static_1(g.m_set_pixel_light, &plc) ? 1 : 0;
    if (p.has_shadow_distance && g.m_set_shadow_dist) {
        applied |= invoke_static_1(g.m_set_shadow_dist, &sd) ? 1 : 0;
    }
    if (g.m_set_refl_probes) applied |= invoke_static_1(g.m_set_refl_probes, &rp) ? 1 : 0;
    if (g.m_set_soft_part)   applied |= invoke_static_1(g.m_set_soft_part, &sp) ? 1 : 0;
    return applied;
}

// 0x17109c applyResolutionIfNeeded:
int apply_resolution_if_needed(int target_w, int target_h) {
    if (!g.m_set_resolution || target_w < 480 || target_h < 320) return 0;
    int cur_w = 0, cur_h = 0;
    if (read_static_i32(g.m_get_width, cur_w) && read_static_i32(g.m_get_height, cur_h)) {
        if (cur_w == target_w && cur_h == target_h) return 0;
    }
    uint8_t fullscreen = 1;
    void* args[3] = { &target_w, &target_h, &fullscreen };
    il2cpp::Object* exc = nullptr;
    il2cpp::runtime_invoke(g.m_set_resolution, nullptr, args, &exc);
    return exc == nullptr ? 1 : 0;
}

int guard_graphics() {
    if (g.gfx_mode <= 0) return 0;
    int changed = apply_graphics_profile(g.gfx_mode);
    if (g.native_w > 0.0 && g.native_h > 0.0) {
        int tw = 0, th = 0;
        want_render_pixels(g.native_w, g.native_h, g.render_scale, g.gfx_mode, tw, th);
        changed |= apply_resolution_if_needed(tw, th);
    }
    return changed;
}

// ---- 5) Joystick / LocalDataManager (1.5s) ----

int clamp_joystick_offset(int v) {
    if (v < 0) return 0;
    if (v > kJoystickOffsetMax) return kJoystickOffsetMax; // 0x522 (1314)
    return v;
}

void set_joystick_params(bool enabled, int drag_threshold, int joystick_offset) {
    g.joy_enabled = enabled;
    g.joy_drag_thr = drag_threshold > 0 ? drag_threshold : 0;
    g.joy_offset = clamp_joystick_offset(joystick_offset);
}

int guard_joystick() {
    if (!g.joy_enabled || !g.cls_local_data) return 0;
    void* inst = il2cpp::get_singleton(g.cls_local_data);
    int wrote = 0;
    if (g.m_set_drag_thr) {
        int thr = g.joy_drag_thr;
        void* args[1] = { &thr };
        il2cpp::Object* exc = nullptr;
        void* target = il2cpp::method_is_static(g.m_set_drag_thr) ? nullptr : inst;
        if (target || il2cpp::method_is_static(g.m_set_drag_thr)) {
            il2cpp::runtime_invoke(g.m_set_drag_thr, target, args, &exc);
            if (!exc) wrote = 1;
        }
    }
    if (g.m_set_joy_offset) {
        int off = clamp_joystick_offset(g.joy_offset);
        void* args[1] = { &off };
        il2cpp::Object* exc = nullptr;
        void* target = il2cpp::method_is_static(g.m_set_joy_offset) ? nullptr : inst;
        if (target || il2cpp::method_is_static(g.m_set_joy_offset)) {
            il2cpp::runtime_invoke(g.m_set_joy_offset, target, args, &exc);
            if (!exc) wrote = 1;
        }
    }
    return wrote;
}

// ---- 6) joyBrag commander guard (0x16f150) ----

void set_joy_brag_callback(void (*cb)()) {
    g.joy_brag_cb = cb;
}

int guard_joy_brag() {
    // TODO(需动态): bind UI slider/commander label update callback if enabled
    if (!g.joy_brag_cb) return 0;
    g.joy_brag_cb();
    return 1;
}

// ---- onTick scheduler: 6 guards ----

void tick(uint64_t now_ms) {
    if (!g.inited) init();

    // 1) joystick (1.5s)
    if (g.joy_enabled && now_ms - g.last_joystick_ms >= kJoystickGuardIntervalMs) {
        g.last_joystick_ms = now_ms;
        guard_joystick();
    }
    // 2) viewScale (C1 / 1.0s)
    if (g.ready && g.view_mode != 0 && now_ms - g.last_view_ms >= kViewGuardIntervalMs) {
        g.last_view_ms = now_ms;
        guard_view_scale();
    }
    // 3) timeScale (0.25s)
    if ((g.time_force || g.time_mul > 1.0f) && now_ms - g.last_time_ms >= kTimeGuardIntervalMs) {
        g.last_time_ms = now_ms;
        guard_time_scale();
    }
    // 4) graphics (2.0s)
    if (g.gfx_mode > 0 && now_ms - g.last_graphics_ms >= kGraphicsGuardIntervalMs) {
        g.last_graphics_ms = now_ms;
        guard_graphics();
    }
    // 5) frameLock (2.0s)
    if (g.frame_lock && now_ms - g.last_frame_ms >= kFrameGuardIntervalMs) {
        g.last_frame_ms = now_ms;
        guard_frame_lock();
    }
    // 6) joyBrag commander hook
    if (g.joy_brag_cb) {
        guard_joy_brag();
    }
}

} // namespace lux_vg
