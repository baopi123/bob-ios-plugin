// LUX 1.02 port — view scale / time scale / frame lock guards
// Reconstructed from StarCore.dylib (_0x625B8202):
//   wantViewScale:  mode 1 -> 0.462f, mode 2 -> 1.0f,
//                   mode 3 -> clamp(custom, 0.01f, 5.0f), else 0.0f
//   guardViewScale: |cur - want| > 5e-4f then write  (limit 0.05..64.0)
//   guardTimeScale: 0.25s interval, desired = mul
//   guardFrameLock: 2.0s interval, Application.set_targetFrameRate(fps), vSyncCount = 0

#include "lux_view_guard.h"
#include "il2cpp_bridge.h"
#include "plugin_log.h"

#include <cmath>
#include <cstring>

namespace lux_vg {
namespace {

const float kViewScaleMode1  = 0.462f;   // 0x3eeca5df
const float kViewScaleMin    = 0.01f;    // 0x3c23d70a
const float kViewScaleMax    = 5.0f;
const float kViewScaleEps    = 5e-4f;    // 0x3a03126f

const float kViewScaleWriteMin = 0.05f;  // 0x3d4ccccc
const float kViewScaleWriteMax = 64.0f;  // 0x42800000

const uint64_t kViewGuardIntervalMs    = 1000;
const uint64_t kTimeGuardIntervalMs    = 250;
const uint64_t kFrameGuardIntervalMs   = 2000;

struct State {
    bool  inited = false;
    bool  ready  = false;

    il2cpp::Class*     cls_camera_follow = nullptr;
    il2cpp::FieldInfo* f_view_scale      = nullptr;
    size_t             off_view_scale    = 0;

    il2cpp::Class*     cls_time          = nullptr;
    const il2cpp::MethodInfo* m_set_time_scale = nullptr;
    const il2cpp::MethodInfo* m_get_time_scale = nullptr;

    il2cpp::Class*     cls_application   = nullptr;
    const il2cpp::MethodInfo* m_set_target_fps = nullptr;

    il2cpp::Class*     cls_quality       = nullptr;
    const il2cpp::MethodInfo* m_set_vsync = nullptr;

    int   view_mode   = 0;          // 0 = off
    float view_custom = 1.0f;

    bool  time_force  = false;
    float time_mul    = 1.0f;

    bool  frame_lock  = false;
    int   frame_fps   = 60;

    uint64_t last_view_ms  = 0;
    uint64_t last_time_ms  = 0;
    uint64_t last_frame_ms = 0;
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

bool invoke_static_num(const il2cpp::MethodInfo* m, void* val, int type_enum) {
    if (!m || !val) return false;
    void* args[1] = { val };
    il2cpp::Object* exc = nullptr;
    il2cpp::runtime_invoke(m, nullptr, args, &exc);
    (void)type_enum;
    return exc == nullptr;
}

} // namespace

void init() {
    if (g.inited) return;
    g.inited = true;

    g.ready = resolve_camera_follow();

    g.cls_time = il2cpp::find_class("UnityEngine", "Time");
    if (g.cls_time) {
        g.m_set_time_scale = il2cpp::find_method(g.cls_time, "set_timeScale", 1);
        g.m_get_time_scale = il2cpp::find_method(g.cls_time, "get_timeScale", 0);
    }

    g.cls_application = il2cpp::find_class("UnityEngine", "Application");
    if (g.cls_application) {
        g.m_set_target_fps = il2cpp::find_method(g.cls_application, "set_targetFrameRate", 1);
    }

    g.cls_quality = il2cpp::find_class("UnityEngine", "QualitySettings");
    if (g.cls_quality) {
        g.m_set_vsync = il2cpp::find_method(g.cls_quality, "set_vSyncCount", 1);
    }

    bob_log::logf("[lux_vg] init ready=%d cam_cls=%p view_off=0x%zx time=%p/%p fps=%p vsync=%p",
                  (int)g.ready, (void*)g.cls_camera_follow, g.off_view_scale,
                  (void*)g.m_set_time_scale, (void*)g.m_get_time_scale,
                  (void*)g.m_set_target_fps, (void*)g.m_set_vsync);
}

bool ready() { return g.ready; }

void set_view_scale_mode(int mode, float custom) {
    g.view_mode = mode;
    g.view_custom = custom;
}

int view_scale_mode() { return g.view_mode; }

float want_view_scale() {
    switch (g.view_mode) {
        case 1: return kViewScaleMode1;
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

void set_time_scale(float mul, bool force) {
    g.time_mul = mul;
    g.time_force = force;
}

float current_time_scale() {
    if (!g.m_get_time_scale) return 1.0f;
    il2cpp::Object* exc = nullptr;
    il2cpp::Object* ret = il2cpp::runtime_invoke(g.m_get_time_scale, nullptr, nullptr, &exc);
    if (exc || !ret) return 1.0f;
    // boxed float: first 4 bytes after object header are not guaranteed; use union read of boxed value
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
    return invoke_static_num(g.m_set_time_scale, &want, 0) ? 1 : 0;
}

void set_frame_lock(bool enabled, int fps) {
    g.frame_lock = enabled;
    if (fps > 0) g.frame_fps = fps;
}

int guard_frame_lock() {
    if (!g.frame_lock) return 0;
    int fps = g.frame_fps;
    if (fps <= 0) return 0;
    int zero = 0;
    if (g.m_set_vsync) invoke_static_num(g.m_set_vsync, &zero, 0);
    if (!g.m_set_target_fps) return 0;
    return invoke_static_num(g.m_set_target_fps, &fps, 0) ? 1 : 0;
}

void tick(uint64_t now_ms) {
    if (!g.inited) init();
    if (!g.ready) return;

    if (g.view_mode != 0 && now_ms - g.last_view_ms >= kViewGuardIntervalMs) {
        g.last_view_ms = now_ms;
        guard_view_scale();
    }
    if ((g.time_force || g.time_mul > 1.0f) && now_ms - g.last_time_ms >= kTimeGuardIntervalMs) {
        g.last_time_ms = now_ms;
        guard_time_scale();
    }
    if (g.frame_lock && now_ms - g.last_frame_ms >= kFrameGuardIntervalMs) {
        g.last_frame_ms = now_ms;
        guard_frame_lock();
    }
}

} // namespace lux_vg
