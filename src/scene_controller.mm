#include "scene_controller.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include "spit_module.h"
#include "split_macro.h"
#include "skin_module.h"
#include "compat_guard.h"
#include <cmath>

namespace scene_ctrl {

namespace {
RuntimeStatus g_status;

il2cpp::Class*            g_cls_cam = nullptr;
il2cpp::FieldInfo*        g_f_cam_inst = nullptr;
const il2cpp::MethodInfo* g_m_cam_inst = nullptr;
size_t                    g_off_view_div = 0;
size_t                    g_off_view_max_div = 0;

il2cpp::Class*            g_cls_core = nullptr;
il2cpp::FieldInfo*        g_f_core_inst = nullptr;
const il2cpp::MethodInfo* g_m_core_inst = nullptr;
size_t                    g_off_self_pid = 0;
size_t                    g_off_joy_dir = 0;
size_t                    g_off_last_joy = 0;
size_t                    g_off_last_nonzero = 0;
size_t                    g_off_ban_voice = 0;
size_t                    g_off_unban_voice = 0;
const il2cpp::MethodInfo* g_m_force_move = nullptr;

il2cpp::Class*            g_cls_time = nullptr;
const il2cpp::MethodInfo* g_m_set_time_scale = nullptr;

il2cpp::Class*            g_cls_app = nullptr;
const il2cpp::MethodInfo* g_m_set_target_fps = nullptr;
il2cpp::Class*            g_cls_quality = nullptr;
const il2cpp::MethodInfo* g_m_set_vsync = nullptr;

void*    g_last_cam_ptr = nullptr;
bool     g_has_baseline_cam = false;
float    g_baseline_div = 0.0f;
float    g_baseline_max_div = 0.0f;
float    g_smooth_div = 0.0f;
float    g_last_written_div = -1.0f;
bool     g_was_view_active = false;
bool     g_guards_installed = false;
float    g_last_time_scale = 1.0f;
int      g_last_target_fps = -999;
uint64_t g_last_fps_keep_ms = 0;
uint64_t g_last_force_move_ms = 0;
uint64_t g_last_resolve_ms = 0;
il2cpp::Vector3 g_prev_joy = {0, 0, 0};

void resolve_symbols_if_needed(uint64_t now_ms) {
    if (!g_guards_installed) {
        compat_guard::install_sdk_guards();
        g_guards_installed = true;
    }
    if (g_status.camera_ready && g_status.core_ready && g_status.spit_cmd_ready && g_status.skin_ready) {
        return;
    }
    if (now_ms - g_last_resolve_ms < 1000) return;
    g_last_resolve_ms = now_ms;

    const auto& sym = cloud_upd::symbols();

    if (!g_cls_cam) {
        g_cls_cam = il2cpp::find_class("", sym.camera_class.c_str());
        if (g_cls_cam) {
            g_f_cam_inst = il2cpp::find_singleton_field(g_cls_cam);
            g_m_cam_inst = il2cpp::find_singleton_getter(g_cls_cam);
            g_off_view_div = il2cpp::get_field_offset(il2cpp::find_field(g_cls_cam, sym.view_divisor_field.c_str()));
            g_off_view_max_div = il2cpp::get_field_offset(il2cpp::find_field(g_cls_cam, "viewScale_maxDivisor"));
            g_status.camera_ready = ((g_f_cam_inst || g_m_cam_inst) && g_off_view_div > 0);
        }
    }
    if (!g_cls_core) {
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_f_core_inst      = il2cpp::find_singleton_field(g_cls_core);
            g_m_core_inst      = il2cpp::find_singleton_getter(g_cls_core);
            g_off_self_pid     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "SelfPlayerID"));
            g_off_joy_dir      = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, sym.joy_dir_field.c_str()));
            g_off_last_joy     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "lastJostickDir"));
            g_off_last_nonzero = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, sym.last_nonzero_joy_field.c_str()));
            g_off_ban_voice    = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "BanVoice"));
            g_off_unban_voice  = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "UnBanVoiceTime"));
            g_m_force_move     = il2cpp::find_method(g_cls_core, sym.force_send_move_method.c_str(), 0);
            g_status.core_ready = (g_f_core_inst != nullptr || g_m_core_inst != nullptr);
        }
    }
    if (!g_cls_time) {
        g_cls_time = il2cpp::find_class("UnityEngine", "Time");
        if (g_cls_time) g_m_set_time_scale = il2cpp::find_method(g_cls_time, "set_timeScale", 1);
    }
    if (!g_cls_app) {
        g_cls_app = il2cpp::find_class("UnityEngine", "Application");
        if (g_cls_app) g_m_set_target_fps = il2cpp::find_method(g_cls_app, "set_targetFrameRate", 1);
    }
    if (!g_cls_quality) {
        g_cls_quality = il2cpp::find_class("UnityEngine", "QualitySettings");
        if (g_cls_quality) g_m_set_vsync = il2cpp::find_method(g_cls_quality, "set_vSyncCount", 1);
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
    g_status.spit_mode = spit_mod::mode_tag();
    return g_status;
}

void tick_main_thread(uint64_t now_ms) {
    if (!il2cpp::is_ready()) {
        if (!il2cpp::init()) return;
        g_status.il2cpp_ready = true;
    }

    resolve_symbols_if_needed(now_ms);
    const auto& cfg = bob_cfg::get();

    void* core = nullptr;
    uint64_t self_pid64 = 0;
    uint32_t self_pid = 0;
    if (g_f_core_inst) {
        il2cpp::get_static_field_value(g_f_core_inst, &core);
    }
    if (!il2cpp::is_valid_ptr(core) && g_m_core_inst) {
        core = il2cpp::runtime_invoke(g_m_core_inst, nullptr, nullptr);
    }
    if (il2cpp::is_valid_ptr(core) && g_off_self_pid) {
        if (il2cpp::read_field(core, g_off_self_pid, self_pid64)) {
            self_pid = (uint32_t)(self_pid64 & 0xffffffffULL);
            g_status.self_pid = self_pid;
        }
    }
    bool in_match = (il2cpp::is_valid_ptr(core) && self_pid64 != 0);
    g_status.in_match = in_match;

    // 1. 无痕动态跟手视野（保留游戏原生随体积呼吸缩放，仅叠加柔和无痕倍率）
    if ((g_f_cam_inst || g_m_cam_inst) && g_off_view_div) {
        void* cam = nullptr;
        if (g_f_cam_inst) {
            il2cpp::get_static_field_value(g_f_cam_inst, &cam);
        }
        if (!il2cpp::is_valid_ptr(cam) && g_m_cam_inst) {
            cam = il2cpp::runtime_invoke(g_m_cam_inst, nullptr, nullptr);
        }
        if (il2cpp::is_valid_ptr(cam)) {
            if (cam != g_last_cam_ptr) {
                g_last_cam_ptr = cam;
                g_has_baseline_cam = false;
                g_was_view_active = false;
                g_last_written_div = -1.0f;
            }
            float cur = 0.0f;
            if (il2cpp::read_field(cam, g_off_view_div, cur)) {
                bool active = (cfg.view_enabled || cfg.desktop_view);
                // 仅在视野关闭时记录游戏原生基准，彻底杜绝写回值污染 baseline 导致滚雪球
                if (!active && !g_was_view_active && cur > 0.5f && cur < 12.0f) {
                    g_baseline_div = cur;
                    g_has_baseline_cam = true;
                    g_status.orig_view_div = cur;
                    if (g_off_view_max_div && g_baseline_max_div <= 0.1f) {
                        float mv = 0.0f;
                        if (il2cpp::read_field(cam, g_off_view_max_div, mv) && mv > 0.5f) {
                            g_baseline_max_div = mv;
                        }
                    }
                }

                if (!active) {
                    if (g_was_view_active && g_has_baseline_cam && g_baseline_div > 0.5f) {
                        float next_v = cfg.view_smooth ? (cur + (g_baseline_div - cur) * 0.22f) : g_baseline_div;
                        if (fabsf(next_v - g_baseline_div) < 0.015f) {
                            next_v = g_baseline_div;
                            g_was_view_active = false;
                            g_last_written_div = -1.0f;
                            if (g_off_view_max_div && g_baseline_max_div > 0.5f) {
                                il2cpp::write_field<float>(cam, g_off_view_max_div, g_baseline_max_div);
                            }
                        } else {
                            g_last_written_div = next_v;
                        }
                        il2cpp::write_field<float>(cam, g_off_view_div, next_v);
                        g_status.cur_view_div = next_v;
                    } else {
                        g_smooth_div = cur;
                        g_last_written_div = -1.0f;
                        g_status.cur_view_div = cur;
                    }
                } else {
                    // 自然呼吸无痕视野：按自己实时体重 + 分身球数计算动态呼吸基数，叠加无级倍率，绝不僵硬死锁、绝不滚雪球、严格不超全图
                    float scale = cfg.desktop_view ? cfg.desktop_scale : cfg.view_scale;
                    if (scale < 1.00f) scale = 1.00f;
                    if (scale > 2.25f) scale = 2.25f;

                    float self_score = 0.0f;
                    int self_balls = 0;
                    skin_mod::get_self_metrics(self_score, self_balls);

                    float dyn_base = 2.85f;
                    if (self_balls > 0) {
                        // 对数体重呼吸 + 分身扩展呼吸（小球~2.55，中球~3.05，巨球/16分~3.55）
                        float mass_term  = 0.19f * log10f(1.0f + fmaxf(self_score, 0.0f));
                        float split_term = 0.042f * fminf((float)(self_balls - 1), 15.0f);
                        dyn_base = 2.42f + mass_term + split_term;
                        if (dyn_base < 2.45f) dyn_base = 2.45f;
                        if (dyn_base > 3.65f) dyn_base = 3.65f;
                    } else if (g_has_baseline_cam && g_baseline_div >= 2.2f && g_baseline_div <= 4.0f) {
                        dyn_base = g_baseline_div;
                    }

                    constexpr float kFullMapMaxDiv = 6.60f;
                    float target = dyn_base * scale;
                    if (target < 2.35f) target = 2.35f;
                    if (target > kFullMapMaxDiv) target = kFullMapMaxDiv;
                    if (g_off_view_max_div) {
                        float cur_max = 0.0f;
                        if (il2cpp::read_field(cam, g_off_view_max_div, cur_max) && cur_max < target * 1.05f) {
                            il2cpp::write_field<float>(cam, g_off_view_max_div, target * 1.08f);
                        }
                    }
                    if (!g_was_view_active && cur > 1.0f && cur < 10.0f) {
                        g_smooth_div = cur;
                    }
                    if (cfg.view_smooth && g_smooth_div > 1.0f && g_smooth_div < 10.0f) {
                        g_smooth_div += (target - g_smooth_div) * 0.12f;
                    } else {
                        g_smooth_div = target;
                    }
                    if (fabsf(cur - g_smooth_div) > 0.002f) {
                        il2cpp::write_field<float>(cam, g_off_view_div, g_smooth_div);
                    }
                    g_last_written_div = g_smooth_div;
                    g_status.cur_view_div = g_smooth_div;
                    g_was_view_active = true;
                }
            }
        }
    }

    // 2. 去皮 / 本地实时皮肤美化 / 炫彩箭头 / 音效包 / 实时排名 / 大视野名字放大
    skin_mod::tick_apply(in_match, core, self_pid64);

    // 3. 一键解除语音禁言
    if (cfg.unban_voice && core) {
        if (g_off_ban_voice)   il2cpp::write_field<uint32_t>(core, g_off_ban_voice, 0);
        if (g_off_unban_voice) il2cpp::write_field<int64_t>(core, g_off_unban_voice, 0);
    }

    // 4. 时间流速 + 游戏原生高帧率解锁（最高 240Hz，自动关闭 VSync + 每 2s 防切场重置保活）
    if (g_m_set_time_scale && fabsf(cfg.time_scale - g_last_time_scale) > 0.01f) {
        float ts = cfg.time_scale;
        void* args[1] = { &ts };
        il2cpp::runtime_invoke(g_m_set_time_scale, nullptr, args);
        g_last_time_scale = ts;
    }
    if (g_m_set_target_fps) {
        int clamped_fps = cfg.target_fps;
        if (clamped_fps > 240) clamped_fps = 240;
        if (clamped_fps < 0) clamped_fps = 0;
        bool fps_changed = (clamped_fps != g_last_target_fps);
        bool keep_alive  = (clamped_fps > 0 && now_ms - g_last_fps_keep_ms >= 2000);
        if (fps_changed || keep_alive) {
            if (g_m_set_vsync) {
                int32_t vs = (clamped_fps > 0) ? 0 : 1;
                void* vargs[1] = { &vs };
                il2cpp::runtime_invoke(g_m_set_vsync, nullptr, vargs);
            }
            int32_t fps_val = (clamped_fps > 0) ? clamped_fps : -1;
            void* fargs[1] = { &fps_val };
            il2cpp::runtime_invoke(g_m_set_target_fps, nullptr, fargs);
            g_last_target_fps = clamped_fps;
            g_last_fps_keep_ms = now_ms;
        }
    }

    // 5. 摇杆 3 档曲线引擎（死区重映射 + 3 向量全同步 + 16ms 节流转向强发包 + 松手归零防误触）
    if (core && g_off_joy_dir) {
        il2cpp::Vector3 dir{};
        if (il2cpp::read_field(core, g_off_joy_dir, dir)) {
            float len = sqrtf(dir.x * dir.x + dir.y * dir.y);
            constexpr float kDeadzone = 0.03f;
            if (cfg.joy_boost && len > kDeadzone) {
                float norm = (len - kDeadzone) / (1.0f - kDeadzone);
                if (norm < 0.0f) norm = 0.0f;
                if (norm > 1.0f) norm = 1.0f;

                float out_len = norm;
                if (cfg.joy_curve_mode == 2) {
                    // 瞬间满速（零延迟拉满）
                    out_len = 1.0f;
                } else if (cfg.joy_curve_mode == 1) {
                    // 指数跟手曲线 Expo：微小推量细腻控向、中大推瞬间满速
                    float sens = fmaxf(cfg.joy_sensitivity, 0.5f);
                    out_len = fminf(powf(norm, 1.0f / sens), 1.0f);
                } else {
                    // 线性倍率放大
                    out_len = fminf(norm * fmaxf(cfg.joy_sensitivity, 0.5f), 1.0f);
                }

                float mult = out_len / len;
                dir.x *= mult;
                dir.y *= mult;
                il2cpp::write_field(core, g_off_joy_dir, dir);
                if (g_off_last_joy)     il2cpp::write_field(core, g_off_last_joy, dir);
                if (g_off_last_nonzero) il2cpp::write_field(core, g_off_last_nonzero, dir);

                // 角度突变强发包（带 16ms 节流，防 120/240Hz 高刷下过量发包导致延迟波动）
                float p_len = sqrtf(g_prev_joy.x * g_prev_joy.x + g_prev_joy.y * g_prev_joy.y);
                if (g_m_force_move && p_len > kDeadzone && out_len > kDeadzone &&
                    (now_ms - g_last_force_move_ms >= 16)) {
                    float cos_thresh = cosf(cfg.joy_force_angle * 3.14159265f / 180.0f);
                    float cos_a = (g_prev_joy.x * dir.x + g_prev_joy.y * dir.y) / (p_len * out_len);
                    if (cos_a < cos_thresh) {
                        il2cpp::runtime_invoke(g_m_force_move, core, nullptr);
                        g_last_force_move_ms = now_ms;
                    }
                }
                g_prev_joy = dir;
            } else {
                // 松手归零立刻重置历史方向，杜绝下次起步误触发强发包瞬拐
                g_prev_joy = {0.0f, 0.0f, 0.0f};
            }
            g_status.joy_x = dir.x;
            g_status.joy_y = dir.y;
        }
    }

    // 6. 7 大花式合球宏
    split_macro::tick_frame(now_ms, core, self_pid);

    // 7. 吐球（实战原生 C# 链路 + CD 清零 + 微抖动）
    spit_mod::tick_frame(now_ms, core, self_pid);
}

void set_spit_holding(bool holding) { spit_mod::set_holding(holding); }
void fire_spit_burst(int count)     { spit_mod::fire_burst(count); }

void trigger_macro(int macro_type_int) {
    split_macro::trigger(static_cast<split_macro::MacroType>(macro_type_int));
}

void cancel_active_macro() { split_macro::cancel(); }

} // namespace scene_ctrl
