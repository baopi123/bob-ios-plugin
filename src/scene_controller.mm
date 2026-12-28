#include "scene_controller.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include "spit_module.h"
#include "split_macro.h"
#include "skin_module.h"
#include <cmath>

namespace scene_ctrl {

namespace {
RuntimeStatus g_status;

il2cpp::Class*            g_cls_cam = nullptr;
il2cpp::FieldInfo*        g_f_cam_inst = nullptr;
size_t                    g_off_view_div = 0;

il2cpp::Class*            g_cls_core = nullptr;
il2cpp::FieldInfo*        g_f_core_inst = nullptr;
size_t                    g_off_self_pid = 0;
size_t                    g_off_joy_dir = 0;
size_t                    g_off_last_nonzero = 0;
const il2cpp::MethodInfo* g_m_force_move = nullptr;

il2cpp::Class*            g_cls_time = nullptr;
const il2cpp::MethodInfo* g_m_set_time_scale = nullptr;

bool  g_has_baseline_cam = false;
float g_baseline_div = 0.0f;
bool  g_was_view_active = false;
float g_last_time_scale = 1.0f;
uint64_t g_last_resolve_ms = 0;
il2cpp::Vector3 g_prev_joy = {0, 0, 0};

void resolve_symbols_if_needed(uint64_t now_ms) {
    // Retry missing HybridCLR classes once per second so hot-update assemblies are caught automatically
    if (g_status.camera_ready && g_status.core_ready && g_status.spit_cmd_ready && g_status.skin_ready) {
        return;
    }
    if (now_ms - g_last_resolve_ms < 1000) return;
    g_last_resolve_ms = now_ms;

    const auto& sym = cloud_upd::symbols();

    if (!g_cls_cam) {
        g_cls_cam = il2cpp::find_class("", sym.camera_class.c_str());
        if (g_cls_cam) {
            g_f_cam_inst = il2cpp::find_field(g_cls_cam, "instance");
            g_off_view_div = il2cpp::get_field_offset(il2cpp::find_field(g_cls_cam, sym.view_divisor_field.c_str()));
            g_status.camera_ready = (g_f_cam_inst && g_off_view_div > 0);
        }
    }
    if (!g_cls_core) {
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_f_core_inst      = il2cpp::find_field(g_cls_core, "instance");
            g_off_self_pid     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "SelfPlayerID"));
            g_off_joy_dir      = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, sym.joy_dir_field.c_str()));
            g_off_last_nonzero = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, sym.last_nonzero_joy_field.c_str()));
            g_m_force_move     = il2cpp::find_method(g_cls_core, sym.force_send_move_method.c_str(), 0);
            g_status.core_ready = (g_f_core_inst != nullptr);
        }
    }
    if (!g_cls_time) {
        g_cls_time = il2cpp::find_class("UnityEngine", "Time");
        if (g_cls_time) {
            g_m_set_time_scale = il2cpp::find_method(g_cls_time, "set_timeScale", 1);
        }
    }

    spit_mod::init_symbols();
    split_macro::init_symbols();
    skin_mod::init_symbols();

    g_status.spit_cmd_ready = spit_mod::is_ready();
    g_status.skin_ready     = skin_mod::is_ready();
}
} // namespace

RuntimeStatus get_status() {
    g_status.spit_sent = spit_mod::sent_count();
    return g_status;
}

void tick_main_thread(uint64_t now_ms) {
    if (!il2cpp::is_ready()) {
        if (!il2cpp::init()) return;
        g_status.il2cpp_ready = true;
    }

    resolve_symbols_if_needed(now_ms);
    const auto& cfg = bob_cfg::get();

    // Read GameCoreCenter.instance & SelfPlayerID
    void* core = nullptr;
    uint32_t self_pid = 0;
    if (g_f_core_inst) {
        il2cpp::get_static_field_value(g_f_core_inst, &core);
        if (core && g_off_self_pid) {
            uint64_t pid64 = 0;
            if (il2cpp::read_field(core, g_off_self_pid, pid64)) {
                self_pid = (uint32_t)(pid64 & 0xffffffffULL);
                g_status.self_pid = self_pid;
            }
        }
    }

    // 1. 视野模块（自动采样原版 baseline_div，倍率越大除数越小=视野越宽，关闭开关自动还原）
    if (g_f_cam_inst && g_off_view_div) {
        void* cam = nullptr;
        il2cpp::get_static_field_value(g_f_cam_inst, &cam);
        if (cam) {
            float cur = 0.0f;
            if (il2cpp::read_field(cam, g_off_view_div, cur)) {
                g_status.cur_view_div = cur;
                bool active = (cfg.view_enabled || cfg.desktop_view);
                if (!active) {
                    if (g_was_view_active && g_has_baseline_cam && g_baseline_div > 0.01f) {
                        il2cpp::write_field<float>(cam, g_off_view_div, g_baseline_div);
                        g_status.cur_view_div = g_baseline_div;
                    } else if (cur > 0.01f && cur < 100.0f) {
                        g_baseline_div = cur;
                        g_has_baseline_cam = true;
                        g_status.orig_view_div = cur;
                    }
                    g_was_view_active = false;
                } else {
                    if (!g_has_baseline_cam && cur > 0.01f && cur < 100.0f) {
                        g_baseline_div = cur;
                        g_has_baseline_cam = true;
                        g_status.orig_view_div = cur;
                    }
                    float scale = cfg.desktop_view ? cfg.desktop_scale : cfg.view_scale;
                    if (scale < 0.3f) scale = 0.3f;
                    // divisor: smaller divisor => larger camera orthographic view
                    float base = (g_has_baseline_cam && g_baseline_div > 0.01f) ? g_baseline_div : 1.0f;
                    float target = base / scale;
                    il2cpp::write_field<float>(cam, g_off_view_div, target);
                    g_status.cur_view_div = target;
                    g_was_view_active = true;
                }
            }
        }
    }

    // 2. 皮肤与动画模块
    skin_mod::tick_apply();

    // 3. 时间流速（仅在值变化时在主线程安全调用，避免每帧重复调用）
    if (g_m_set_time_scale && fabsf(cfg.time_scale - g_last_time_scale) > 0.01f) {
        float ts = cfg.time_scale;
        void* args[1] = { &ts };
        il2cpp::runtime_invoke(g_m_set_time_scale, nullptr, args);
        g_last_time_scale = ts;
    }

    // 4. 摇杆灵敏度增强与转向跟手
    if (cfg.joy_boost && core && g_off_joy_dir) {
        il2cpp::Vector3 dir{};
        if (il2cpp::read_field(core, g_off_joy_dir, dir)) {
            float len = sqrtf(dir.x * dir.x + dir.y * dir.y);
            if (len > 0.01f) {
                float mult = fminf(len * cfg.joy_sensitivity, 1.0f) / len;
                dir.x *= mult;
                dir.y *= mult;
                il2cpp::write_field(core, g_off_joy_dir, dir);
                if (g_off_last_nonzero) il2cpp::write_field(core, g_off_last_nonzero, dir);
                float dot = g_prev_joy.x * dir.x + g_prev_joy.y * dir.y;
                if (g_m_force_move && dot < 0.995f) {
                    il2cpp::runtime_invoke(g_m_force_move, core, nullptr);
                }
                g_prev_joy = dir;
            }
        }
    }

    // 5. 分身宏非阻塞状态机
    split_macro::tick_frame(now_ms, core, self_pid);

    // 6. 吐球高频非阻塞调度
    spit_mod::tick_frame(now_ms, self_pid);
}

void set_spit_holding(bool holding) { spit_mod::set_holding(holding); }

void trigger_split(int count) {
    split_macro::trigger(count >= 4 ? split_macro::MacroType::Split16 : split_macro::MacroType::Split4);
}

void cancel_active_macro() { split_macro::cancel(); }

} // namespace scene_ctrl
