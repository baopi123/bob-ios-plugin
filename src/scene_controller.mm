#include "scene_controller.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include "spit_module.h"
#include "split_macro.h"
#include "skin_module.h"
#include <pthread.h>
#include <unistd.h>
#include <cmath>

namespace scene_ctrl {

namespace {
RuntimeStatus g_status;

il2cpp::Class*     g_cls_cam = nullptr;
il2cpp::FieldInfo* g_f_cam_inst = nullptr;
size_t             g_off_view_div = 0;

il2cpp::Class*     g_cls_core = nullptr;
il2cpp::FieldInfo* g_f_core_inst = nullptr;
size_t             g_off_joy_dir = 0;
size_t             g_off_last_nonzero = 0;
const il2cpp::MethodInfo* g_m_force_move = nullptr;

il2cpp::Class*     g_cls_time = nullptr;
const il2cpp::MethodInfo* g_m_set_time_scale = nullptr;

void resolve_core_symbols() {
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
            g_f_core_inst = il2cpp::find_field(g_cls_core, "instance");
            g_off_joy_dir = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, sym.joy_dir_field.c_str()));
            g_off_last_nonzero = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, sym.last_nonzero_joy_field.c_str()));
            g_m_force_move = il2cpp::find_method(g_cls_core, sym.force_send_move_method.c_str(), 0);
            g_status.core_ready = (g_f_core_inst != nullptr);
        }
    }
    if (!g_cls_time) {
        g_cls_time = il2cpp::find_class("UnityEngine", "Time");
        if (g_cls_time) {
            g_m_set_time_scale = il2cpp::find_method(g_cls_time, "set_timeScale", 1);
        }
    }
}

void* main_loop(void*) {
    while (!il2cpp::init()) {
        usleep(200000);
    }
    g_status.il2cpp_ready = true;
    il2cpp::thread_attach();

    il2cpp::Vector3 prev_joy = {0, 0, 0};

    while (true) {
        resolve_core_symbols();
        spit_mod::init_symbols();
        split_macro::init_symbols();
        skin_mod::init_symbols();
        g_status.res_ready = true;

        const auto& cfg = bob_cfg::get();

        // 1. 视野控制
        if ((cfg.view_enabled || cfg.desktop_view) && g_f_cam_inst && g_off_view_div) {
            void* cam = nullptr;
            il2cpp::get_static_field_value(g_f_cam_inst, &cam);
            if (cam) {
                float target = cfg.desktop_view ? cfg.desktop_scale : cfg.view_scale;
                il2cpp::write_field<float>(cam, g_off_view_div, target);
            }
        }

        // 2. 皮肤模块（内存去皮 / 自定义皮肤 ID）
        skin_mod::tick_apply();

        // 3. 时间流速
        if (g_m_set_time_scale && fabsf(cfg.time_scale - 1.0f) > 0.01f) {
            float ts = cfg.time_scale;
            void* args[1] = { &ts };
            il2cpp::runtime_invoke(g_m_set_time_scale, nullptr, args);
        }

        // 4. 摇杆灵敏度增强
        if (cfg.joy_boost && g_f_core_inst && g_off_joy_dir) {
            void* core = nullptr;
            il2cpp::get_static_field_value(g_f_core_inst, &core);
            if (core) {
                il2cpp::Vector3 dir{};
                if (il2cpp::read_field(core, g_off_joy_dir, dir)) {
                    float len = sqrtf(dir.x * dir.x + dir.y * dir.y);
                    if (len > 0.01f) {
                        float scale = fminf(len * cfg.joy_sensitivity, 1.0f) / len;
                        dir.x *= scale;
                        dir.y *= scale;
                        il2cpp::write_field(core, g_off_joy_dir, dir);
                        if (g_off_last_nonzero) il2cpp::write_field(core, g_off_last_nonzero, dir);
                        float dot = prev_joy.x * dir.x + prev_joy.y * dir.y;
                        if (g_m_force_move && dot < 0.995f) {
                            il2cpp::runtime_invoke(g_m_force_move, core, nullptr);
                        }
                        prev_joy = dir;
                    }
                }
            }
        }

        // 5. 独立分身宏组件
        split_macro::tick_step();

        // 6. 独立吐球组件
        if (spit_mod::is_holding() || cfg.spit_enabled) {
            spit_mod::tick_step();
            continue;
        }

        usleep(30000);
    }
    return nullptr;
}
} // namespace

RuntimeStatus get_status() { return g_status; }
void set_spit_holding(bool holding) { spit_mod::set_holding(holding); }
void trigger_split(int count, int) {
    split_macro::trigger(count >= 4 ? split_macro::MacroType::Split16 : split_macro::MacroType::Split4);
}
void cancel_active_macro() { split_macro::cancel(); }

void start_background_loop() {
    pthread_t tid;
    pthread_create(&tid, nullptr, main_loop, nullptr);
    pthread_detach(tid);
}

} // namespace scene_ctrl
