#include "scene_controller.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include "spit_module.h"
#include "split_macro.h"
#include "skin_module.h"
#include "compat_guard.h"
#include "net_trace_probe.h"
#include "plugin_log.h"
#include "lux_view_guard.h"
#include "lux_dual.h"
#include "lux_touch.h"
#include "lux_feed.h"
#include "lux_feed_bind.h"
#include "lux_skin_off.h"
#include "lux_antidetect.h"
#include "lux_rank.h"
#include <vector>
#include <ctime>
#include <cmath>
#include <cstring>

namespace scene_ctrl {

namespace {
RuntimeStatus g_status;
lux_touch::Burst g_lux_burst;
bool g_lux_feed_enabled = false;
bool g_lux_feed_boot = false;
lux_feed::State g_lux_feed_state{};
uint32_t g_lux_feed_mate = 0;
bool g_lux_skin_enabled = false;
bool g_lux_antidetect_once = false;
bool g_lux_rank_enabled = false;
bool g_lux_dual_enabled = false;
lux_rank::HudState g_lux_rank_hud{};
std::vector<uint32_t> g_lux_rank_pids;
std::vector<lux_rank::Entry> g_lux_rank_entries;

uint64_t lux_now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000);
}

il2cpp::Class*            g_cls_cam = nullptr;
il2cpp::FieldInfo*        g_f_cam_inst = nullptr;
const il2cpp::MethodInfo* g_m_cam_inst = nullptr;
il2cpp::FieldInfo*        g_f_view_scale = nullptr;
bool                      g_view_scale_is_static = false;
size_t                    g_off_view_scale = 0;
size_t                    g_off_view_div = 0;
size_t                    g_off_view_max_div = 0;
bool                      g_cam_logged_init = false;
bool                      g_cam_logged_fields = false;
bool                      g_cam_logged_active = false;
float                     g_last_logged_scale = -1.0f;

using fn_cam_get_main_t  = void* (*)();
using fn_cam_get_ortho_t = float (*)(void*);
using fn_cam_set_ortho_t = void (*)(void*, float);
fn_cam_get_main_t         g_icall_cam_main = nullptr;
fn_cam_get_ortho_t        g_icall_get_ortho = nullptr;
fn_cam_set_ortho_t        g_icall_set_ortho = nullptr;
void*                     g_last_main_cam = nullptr;
bool                      g_has_orig_ortho = false;
float                     g_init_ortho = 0.0f;
float                     g_orig_ortho = 0.0f;
float                     g_smooth_ortho = 0.0f;
bool                      g_was_ortho_active = false;
float                     g_smooth_vs = 1.0f;
bool                      g_was_vs_active = false;
uint64_t                  g_cam_active_start_ms = 0;
bool                      g_cam_verify_logged = false;

il2cpp::Class*            g_cls_core = nullptr;
il2cpp::FieldInfo*        g_f_core_inst = nullptr;
const il2cpp::MethodInfo* g_m_core_inst = nullptr;
size_t                    g_off_self_pid = 0;
size_t                    g_off_joy_dir = 0;
size_t                    g_off_ban_voice = 0;
size_t                    g_off_unban_voice = 0;
const il2cpp::MethodInfo* g_m_force_move = nullptr;

il2cpp::Class*            g_cls_time = nullptr;
const il2cpp::MethodInfo* g_m_set_time_scale = nullptr;

il2cpp::Class*            g_cls_app = nullptr;
const il2cpp::MethodInfo* g_m_set_target_fps = nullptr;
il2cpp::Class*            g_cls_quality = nullptr;
const il2cpp::MethodInfo* g_m_set_vsync = nullptr;

il2cpp::Class*            g_cls_uicenter = nullptr;
il2cpp::FieldInfo*        g_f_ui_inst = nullptr;
const il2cpp::MethodInfo* g_m_ui_inst = nullptr;
size_t                    g_off_check_in_game = 0;

void*    g_last_cam_ptr = nullptr;
bool     g_has_baseline_cam = false;
float    g_baseline_div = 0.0f;
float    g_baseline_max_div = 0.0f;
float    g_smooth_base = 2.05f;
bool     g_has_smooth_base = false;
float    g_smooth_div = 0.0f;
float    g_last_written_div = -1.0f;
float    g_last_req_scale = 1.0f;
bool     g_was_view_active = false;
bool     g_was_in_match = false;
bool     g_guards_installed = false;
float    g_last_time_scale = 1.0f;
int      g_last_target_fps = -999;
uint64_t g_last_tick_ms = 0;
uint64_t g_last_fps_keep_ms = 0;
uint64_t g_last_force_move_ms = 0;
uint64_t g_last_resolve_ms = 0;
il2cpp::Vector3 g_prev_joy = {0, 0, 0};
il2cpp::Vector3 g_last_out_joy = {0, 0, 0};

void resolve_symbols_if_needed(uint64_t now_ms) {
    if (!g_guards_installed) {
        if (!compat_guard::is_sdk_guards_installed()) {
            compat_guard::install_sdk_guards();
        }
        g_guards_installed = compat_guard::is_sdk_guards_installed();
    }
    if (g_status.camera_ready && g_status.core_ready && g_status.spit_cmd_ready && g_status.skin_ready) {
        return;
    }
    if (now_ms - g_last_resolve_ms < 1000) return;
    g_last_resolve_ms = now_ms;

    const auto& sym = cloud_upd::symbols();

    if (!g_icall_cam_main) {
        g_icall_cam_main  = (fn_cam_get_main_t)il2cpp::resolve_icall("UnityEngine.Camera::get_main");
        g_icall_get_ortho = (fn_cam_get_ortho_t)il2cpp::resolve_icall("UnityEngine.Camera::get_orthographicSize");
        g_icall_set_ortho = (fn_cam_set_ortho_t)il2cpp::resolve_icall("UnityEngine.Camera::set_orthographicSize");
    }

    if (!g_cls_cam) {
        g_cls_cam = il2cpp::find_class("", sym.camera_class.c_str());
        if (g_cls_cam) {
            g_f_cam_inst = il2cpp::find_singleton_field(g_cls_cam);
            g_m_cam_inst = il2cpp::find_singleton_getter(g_cls_cam);

            il2cpp::FieldInfo* f_vs = il2cpp::find_field(g_cls_cam, "ViewScale");
            if (!f_vs) f_vs = il2cpp::find_field(g_cls_cam, "viewScale");
            if (f_vs && il2cpp::field_type_enum(f_vs) == 0x0c) {
                g_f_view_scale = f_vs;
                g_view_scale_is_static = il2cpp::field_is_static(f_vs);
                g_off_view_scale = il2cpp::get_field_offset(f_vs);
            }

            if (il2cpp::FieldInfo* f_div = il2cpp::find_field(g_cls_cam, sym.view_divisor_field.c_str())) {
                if (!il2cpp::field_is_static(f_div) && il2cpp::field_type_enum(f_div) == 0x0c) {
                    g_off_view_div = il2cpp::get_field_offset(f_div);
                }
            }
            if (il2cpp::FieldInfo* f_max = il2cpp::find_field(g_cls_cam, "viewScale_maxDivisor")) {
                if (!il2cpp::field_is_static(f_max) && il2cpp::field_type_enum(f_max) == 0x0c) {
                    g_off_view_max_div = il2cpp::get_field_offset(f_max);
                }
            }
            bool ortho_ready = (g_icall_cam_main != nullptr && g_icall_get_ortho != nullptr && g_icall_set_ortho != nullptr);
            bool vs_ready = (g_f_view_scale != nullptr && (g_view_scale_is_static || g_f_cam_inst || g_m_cam_inst));
            bool div_ready = ((g_f_cam_inst || g_m_cam_inst) && g_off_view_div > 0);
            g_status.camera_ready = (ortho_ready || vs_ready || div_ready);

            if (!g_cam_logged_init) {
                g_cam_logged_init = true;
                float init_vs = -1.0f;
                if (g_f_view_scale && g_view_scale_is_static) {
                    il2cpp::get_static_field_value(g_f_view_scale, &init_vs);
                }
                bob_log::logf("[cam-init] cls=%p vs=%p(st=%d off=0x%llx val=%.3f) div_off=0x%llx max_off=0x%llx icall(main=%p getO=%p setO=%p)",
                              (const void*)g_cls_cam, (const void*)g_f_view_scale,
                              g_view_scale_is_static ? 1 : 0, (unsigned long long)g_off_view_scale,
                              init_vs, (unsigned long long)g_off_view_div, (unsigned long long)g_off_view_max_div,
                              (const void*)g_icall_cam_main, (const void*)g_icall_get_ortho, (const void*)g_icall_set_ortho);
            }
        }
    }
    if (!g_cls_core) {
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_f_core_inst      = il2cpp::find_singleton_field(g_cls_core);
            g_m_core_inst      = il2cpp::find_singleton_getter(g_cls_core);
            g_off_self_pid     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "SelfPlayerID"));
            g_off_joy_dir      = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, sym.joy_dir_field.c_str()));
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
    if (!g_cls_uicenter) {
        g_cls_uicenter = il2cpp::find_class("", "UICenter");
        if (g_cls_uicenter) {
            g_f_ui_inst = il2cpp::find_singleton_field(g_cls_uicenter);
            g_m_ui_inst = il2cpp::find_singleton_getter(g_cls_uicenter);
            if (il2cpp::FieldInfo* f_cig = il2cpp::find_field(g_cls_uicenter, "CheckInGame")) {
                if (!il2cpp::field_is_static(f_cig)) {
                    g_off_check_in_game = il2cpp::get_field_offset(f_cig);
                }
            }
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
    g_status.spit_sent   = spit_mod::sent_count();
    g_status.spit_cd_cnt = spit_mod::cd_field_count();
    g_status.spit_mode   = spit_mod::mode_tag();
    return g_status;
}

void tick_main_thread(uint64_t now_ms) {
    if (!il2cpp::is_ready()) {
        if (!il2cpp::init()) return;
        g_status.il2cpp_ready = true;
    }
#if ENABLE_NET_TRACE
    net_trace::check_event_hooks();
    net_trace::check_il2cpp_hooks();
#endif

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
    bool ui_in_game = false;
    if ((g_f_ui_inst || g_m_ui_inst) && g_off_check_in_game >= 0x10) {
        void* ui_inst = nullptr;
        if (g_f_ui_inst) il2cpp::get_static_field_value(g_f_ui_inst, &ui_inst);
        if (!il2cpp::is_valid_ptr(ui_inst) && g_m_ui_inst) ui_inst = il2cpp::runtime_invoke(g_m_ui_inst, nullptr, nullptr);
        if (il2cpp::is_valid_ptr(ui_inst)) {
            uint8_t flag = 0;
            if (il2cpp::read_field(ui_inst, g_off_check_in_game, flag)) ui_in_game = (flag != 0);
        }
    }
    bool in_match = ((il2cpp::is_valid_ptr(core) && self_pid64 != 0) || ui_in_game);
    g_status.in_match = in_match;

    // 帧率无关 dt（60/90/120/240Hz 下视野平滑速度完全一致）
    float dt = 0.016f;
    if (g_last_tick_ms > 0 && now_ms > g_last_tick_ms) {
        dt = (float)(now_ms - g_last_tick_ms) * 0.001f;
        if (dt < 0.002f) dt = 0.002f;
        if (dt > 0.100f) dt = 0.100f;
    }
    g_last_tick_ms = now_ms;

    if (in_match != g_was_in_match) {
        g_was_in_match = in_match;
        bob_log::logf("match_state=%d pid=%u ui_in_game=%d orig_div=%.2f cur_div=%.2f",
                      in_match ? 1 : 0, self_pid, ui_in_game ? 1 : 0,
                      g_status.orig_view_div, g_status.cur_view_div);
        if (!in_match) {
            g_has_smooth_base = false;
            g_cam_logged_active = false;
            g_cam_logged_fields = false;
            g_last_logged_scale = -1.0f;
            g_has_orig_ortho = false;
            g_init_ortho = 0.0f;
            g_was_ortho_active = false;
            g_smooth_vs = 1.0f;
            g_was_vs_active = false;
            g_cam_active_start_ms = 0;
            g_cam_verify_logged = false;
            g_prev_joy = {0.0f, 0.0f, 0.0f};
            g_last_out_joy = {0.0f, 0.0f, 0.0f};
        }
    }

    // 1. 视野控制：
    //    (a) 通用正交相机通道：UnityEngine.Camera::get_main + get/set_orthographicSize (il2cpp_resolve_icall)
    //        适用于所有房间/UGC模式；首次采集原生 ortho 基准并加边界钳制防止累积漂移
    //    (b) 经典 divisor 通道：仅当 CameraFollow.viewScale_divisor 处于经典对局区间 (<6.0) 时同步写入
    {
        bool active = in_match && (cfg.view_enabled || cfg.desktop_view);
        float req_scale = cfg.desktop_view ? cfg.desktop_scale : cfg.view_scale;
        if (active && !cfg.desktop_view && req_scale <= 1.01f) {
            active = false; // 滑到 1.00x 时完全交还原生视野
        }
        float scale = req_scale;
        if (scale < 1.00f) scale = 1.00f;
        if (scale > 2.50f) scale = 2.50f;
        bool user_adjusting = (fabsf(scale - g_last_req_scale) > 0.005f);
        g_last_req_scale = scale;

        bool div_written = false;
        float cur_div_snap = -1.0f;
        if (g_cls_cam && (g_f_cam_inst || g_m_cam_inst) && g_off_view_div) {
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
                    g_baseline_max_div = 0.0f;
                    g_has_smooth_base = false;
                    g_was_view_active = false;
                    g_last_written_div = -1.0f;
                }
                float cur = 0.0f;
                if (il2cpp::read_field(cam, g_off_view_div, cur) && std::isfinite(cur)) {
                    cur_div_snap = cur;
                    if (g_off_view_max_div && g_baseline_max_div <= 0.1f) {
                        float mv = 0.0f;
                        if (il2cpp::read_field(cam, g_off_view_max_div, mv) && mv > 0.5f && mv < 32.0f) {
                            g_baseline_max_div = mv;
                        }
                    }
                    if (!active && !g_was_view_active && cur > 0.5f && cur < 6.0f) {
                        g_baseline_div = cur;
                        g_has_baseline_cam = true;
                        g_status.orig_view_div = cur;
                    }

                    if (!active) {
                        if (g_was_view_active) {
                            float restore_div = (g_has_baseline_cam && g_baseline_div > 0.5f)
                                              ? g_baseline_div
                                              : (g_has_smooth_base ? g_smooth_base : 2.05f);
                            if (restore_div < 1.65f) restore_div = 1.65f;
                            if (restore_div > 2.65f) restore_div = 2.65f;
                            float alpha_ret = 1.0f - expf(-12.0f * dt);
                            float next_v = cfg.view_smooth ? (cur + (restore_div - cur) * alpha_ret) : restore_div;
                            if (fabsf(next_v - restore_div) < 0.012f) {
                                next_v = restore_div;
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
                    } else if ((cur > 0.5f && cur < 6.0f) || g_has_baseline_cam) {
                        auto tact = skin_mod::get_self_tactical();
                        float raw_base = g_has_smooth_base ? g_smooth_base : 1.90f;
                        if (tact.balls > 0) {
                            float mass_term   = 0.095f * log10f(1.0f + fmaxf(tact.score, 0.0f));
                            float split_term  = 0.012f * fminf((float)(tact.balls - 1), 15.0f);
                            float spread_term = 0.007f * fminf(fmaxf(tact.spread, 0.0f), 25.0f);
                            raw_base = 1.48f + mass_term + split_term + spread_term;
                            if (raw_base < 1.65f) raw_base = 1.65f;
                            if (raw_base > 2.25f) raw_base = 2.25f;
                        } else if (!g_has_smooth_base && g_has_baseline_cam && g_baseline_div >= 1.4f && g_baseline_div <= 2.6f) {
                            raw_base = g_baseline_div;
                        }
                        if (!g_has_smooth_base) {
                            g_smooth_base = raw_base;
                            g_has_smooth_base = true;
                        } else {
                            float alpha_base = 1.0f - expf(-5.0f * dt);
                            g_smooth_base += (raw_base - g_smooth_base) * alpha_base;
                        }
                        constexpr float kMaxDiv = 4.80f;
                        float target = g_smooth_base * scale;
                        if (target < 1.65f) target = 1.65f;
                        if (target > kMaxDiv) target = kMaxDiv;
                        if (g_off_view_max_div) {
                            float cur_max = 0.0f;
                            if (il2cpp::read_field(cam, g_off_view_max_div, cur_max) && cur_max < target * 1.05f) {
                                il2cpp::write_field<float>(cam, g_off_view_max_div, target * 1.08f);
                            }
                        }
                        if (!g_was_view_active) {
                            g_smooth_div = (cur > 0.8f && cur < 5.0f) ? cur : g_smooth_base;
                        }
                        if (cfg.view_smooth) {
                            float k_speed = user_adjusting ? 14.0f : 7.0f;
                            float alpha_div = 1.0f - expf(-k_speed * dt);
                            g_smooth_div += (target - g_smooth_div) * alpha_div;
                        } else {
                            g_smooth_div = target;
                        }
                        if (fabsf(cur - g_smooth_div) > 0.003f) {
                            il2cpp::write_field<float>(cam, g_off_view_div, g_smooth_div);
                        }
                        g_last_written_div = g_smooth_div;
                        g_status.cur_view_div = g_smooth_div;
                        g_was_view_active = true;
                        div_written = true;
                    }
                }
            }
        }

        // 一次性导出 CameraFollow 在对局中的 float / Vector4 字段值，定位驱动正交尺寸与 Rect 裁剪的真实字段
        if (in_match && !g_cam_logged_fields && g_cls_cam && il2cpp::is_valid_ptr(g_last_cam_ptr)) {
            g_cam_logged_fields = true;
            void* iter = nullptr;
            int logged = 0;
            while (il2cpp::FieldInfo* fi = il2cpp::next_field(g_cls_cam, &iter)) {
                const char* fname = il2cpp::field_get_name(fi);
                if (!fname) continue;
                int ft = il2cpp::field_type_enum(fi);
                bool st = il2cpp::field_is_static(fi);
                size_t off = il2cpp::get_field_offset(fi);
                if (ft == 0x0c) { // float
                    float v = 0.0f;
                    bool ok = st ? il2cpp::get_static_field_value(fi, &v)
                                 : il2cpp::read_field<float>(g_last_cam_ptr, off, v);
                    if (ok && logged < 48) {
                        bob_log::logf("[cam-field] %s st=%d off=0x%llx f=%.3f",
                                      fname, st ? 1 : 0, (unsigned long long)off, v);
                        logged++;
                    }
                } else if (ft == 0x0d && logged < 48) { // double
                    double dv = 0.0;
                    bool ok = st ? il2cpp::get_static_field_value(fi, &dv)
                                 : il2cpp::read_field<double>(g_last_cam_ptr, off, dv);
                    if (ok) {
                        bob_log::logf("[cam-field] %s st=%d off=0x%llx d=%.3f",
                                      fname, st ? 1 : 0, (unsigned long long)off, dv);
                        logged++;
                    }
                } else if (ft == 0x02 && logged < 48) { // bool
                    uint8_t bv = 0;
                    bool ok = st ? il2cpp::get_static_field_value(fi, &bv)
                                 : il2cpp::read_field<uint8_t>(g_last_cam_ptr, off, bv);
                    if (ok) {
                        bob_log::logf("[cam-field] %s st=%d off=0x%llx b=%u",
                                      fname, st ? 1 : 0, (unsigned long long)off, (unsigned)bv);
                        logged++;
                    }
                } else if (ft == 0x08 && logged < 48) { // int32
                    int32_t iv = 0;
                    bool ok = st ? il2cpp::get_static_field_value(fi, &iv)
                                 : il2cpp::read_field<int32_t>(g_last_cam_ptr, off, iv);
                    if (ok) {
                        bob_log::logf("[cam-field] %s st=%d off=0x%llx i=%d",
                                      fname, st ? 1 : 0, (unsigned long long)off, iv);
                        logged++;
                    }
                } else if (!st && off >= 0x10 && strstr(fname, "Rect") != nullptr) {
                    il2cpp::Vector4 rc = {0, 0, 0, 0};
                    if (il2cpp::read_field<il2cpp::Vector4>(g_last_cam_ptr, off, rc)) {
                        bob_log::logf("[cam-field] %s st=0 off=0x%llx v4=(%.2f,%.2f,%.2f,%.2f)",
                                      fname, (unsigned long long)off, rc.x, rc.y, rc.z, rc.w);
                        logged++;
                    }
                }
            }
        }

        // 通用正交相机通道：修复大厅 7.00 误采与 31.17->36.18 反馈漂移；不写无效的 ViewScale(>1.0)
        float cur_o_snap = -1.0f;
        void* main_cam_alive = nullptr;
        if (g_icall_cam_main && g_icall_get_ortho) {
            void* main_cam = g_icall_cam_main();
            if (il2cpp::is_valid_ptr(main_cam) && il2cpp::is_readable_mem(main_cam, 0x18)) {
                void* cached_ptr = nullptr;
                memcpy(&cached_ptr, reinterpret_cast<const uint8_t*>(main_cam) + 0x10, sizeof(void*));
                if (il2cpp::is_valid_ptr(cached_ptr)) {
                    main_cam_alive = main_cam;
                    float co = g_icall_get_ortho(main_cam);
                    if (std::isfinite(co) && co > 0.5f && co < 500.0f) {
                        cur_o_snap = co;
                    }
                }
            }
        }

        if (main_cam_alive && g_icall_set_ortho && cur_o_snap > 0.5f) {
            if (main_cam_alive != g_last_main_cam) {
                g_last_main_cam = main_cam_alive;
                g_has_orig_ortho = false;
                g_init_ortho = 0.0f;
                g_was_ortho_active = false;
            }
            if (!active) {
                if (g_was_ortho_active && g_has_orig_ortho && g_orig_ortho >= 12.0f) {
                    g_icall_set_ortho(main_cam_alive, g_orig_ortho);
                    g_was_ortho_active = false;
                } else if (in_match && cur_o_snap >= 12.0f && cur_o_snap <= 90.0f) {
                    // 仅在对局内且处于正常正交区间 [12, 90] 时更新原生基准，过滤大厅 7.00
                    g_init_ortho = cur_o_snap;
                    g_orig_ortho = cur_o_snap;
                    g_has_orig_ortho = true;
                    g_smooth_ortho = cur_o_snap;
                }
                if (!div_written && g_has_orig_ortho) {
                    g_status.orig_view_div = g_orig_ortho;
                    g_status.cur_view_div = cur_o_snap;
                }
            } else if (in_match) {
                if (!g_has_orig_ortho) {
                    if (cur_o_snap >= 12.0f && cur_o_snap <= 90.0f) {
                        g_init_ortho = cur_o_snap;
                        g_orig_ortho = cur_o_snap;
                        g_has_orig_ortho = true;
                        g_smooth_ortho = cur_o_snap;
                    }
                }
                if (g_has_orig_ortho) {
                    // 保持原生基准锁定在首帧对局值（不再把回读到的放大值喂回基准，彻底杜绝 31.17->36.18 漂移）
                    float target_o = g_orig_ortho * scale;
                    if (target_o < 12.0f) target_o = 12.0f;
                    if (target_o > 180.0f) target_o = 180.0f;
                    if (!g_was_ortho_active) {
                        g_smooth_ortho = cur_o_snap;
                        g_cam_active_start_ms = now_ms;
                        g_cam_verify_logged = false;
                    }
                    if (cfg.view_smooth) {
                        float k_speed = user_adjusting ? 16.0f : 10.0f;
                        float alpha_o = 1.0f - expf(-k_speed * dt);
                        g_smooth_ortho += (target_o - g_smooth_ortho) * alpha_o;
                    } else {
                        g_smooth_ortho = target_o;
                    }
                    g_icall_set_ortho(main_cam_alive, g_smooth_ortho);
                    float rb_o = g_icall_get_ortho(main_cam_alive);
                    g_was_ortho_active = true;
                    if (!div_written) {
                        g_status.orig_view_div = g_orig_ortho;
                        g_status.cur_view_div = rb_o;
                    }
                    if (!g_cam_logged_active || fabsf(scale - g_last_logged_scale) >= 0.15f) {
                        g_cam_logged_active = true;
                        g_last_logged_scale = scale;
                        bob_log::logf("[cam-active] mode=orthoClean cam=%p orig_o=%.2f in_o=%.2f out_o=%.2f rb_o=%.2f scale=%.2f div=%.2f",
                                      main_cam_alive, g_orig_ortho, cur_o_snap, g_smooth_ortho, rb_o, scale, cur_div_snap);
                    } else if (!g_cam_verify_logged && g_cam_active_start_ms > 0 && now_ms - g_cam_active_start_ms >= 1500) {
                        g_cam_verify_logged = true;
                        bob_log::logf("[cam-verify] mode=orthoClean orig_o=%.2f in_o=%.2f out_o=%.2f rb_o=%.2f scale=%.2f div=%.2f",
                                      g_orig_ortho, cur_o_snap, g_smooth_ortho, rb_o, scale, cur_div_snap);
                    }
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

    // 5. 摇杆无卡顿增强引擎（绝不覆盖 lastJostickDir 以防吞原生移动；去重防叠加；绝不截断原生大模长向量）
    if (in_match && core && g_off_joy_dir) {
        il2cpp::Vector3 dir{};
        if (il2cpp::read_field(core, g_off_joy_dir, dir)) {
            float len = sqrtf(dir.x * dir.x + dir.y * dir.y);
            constexpr float kDeadzone = 0.04f;
            if (cfg.joy_boost && len > kDeadzone) {
                // 仅当 Unity 新写入了摇杆向量时才做一次曲线映射，绝不对自己写回的向量二次叠加
                bool fresh_input = (fabsf(dir.x - g_last_out_joy.x) > 1e-4f ||
                                    fabsf(dir.y - g_last_out_joy.y) > 1e-4f);
                if (fresh_input && len < 0.995f) {
                    float norm = (len - kDeadzone) / (1.0f - kDeadzone);
                    if (norm < 0.0f) norm = 0.0f;
                    if (norm > 1.0f) norm = 1.0f;

                    float out_len = norm;
                    if (cfg.joy_curve_mode == 2) {
                        out_len = 1.0f;
                    } else if (cfg.joy_curve_mode == 1) {
                        float sens = fmaxf(cfg.joy_sensitivity, 0.5f);
                        out_len = fminf(powf(norm, 1.0f / sens), 1.0f);
                    } else {
                        out_len = fminf(norm * fmaxf(cfg.joy_sensitivity, 0.5f), 1.0f);
                    }

                    // 只放大不缩小，绝不破坏原生手感
                    if (out_len > len + 0.002f) {
                        float mult = out_len / len;
                        dir.x *= mult;
                        dir.y *= mult;
                        len = out_len;
                        // 仅写 _JostickDir（严禁覆写 lastJostickDir，否则游戏会误判方向未变而吞掉移动！）
                        il2cpp::write_field(core, g_off_joy_dir, dir);
                    }
                }
                if (fresh_input) {
                    g_last_out_joy = dir;
                }

                // 仅在真正急转弯（>= 阈值且节流 >= 35ms）时触发 ForceSendMove 加速变向，平滑拖动完全走原生零卡顿管线
                float p_len = sqrtf(g_prev_joy.x * g_prev_joy.x + g_prev_joy.y * g_prev_joy.y);
                if (fresh_input && g_m_force_move && p_len > 0.15f && len > 0.15f &&
                    (now_ms - g_last_force_move_ms >= 35)) {
                    float min_deg = fmaxf(cfg.joy_force_angle, 5.0f);
                    float cos_thresh = cosf(min_deg * 3.14159265f / 180.0f);
                    float cos_a = (g_prev_joy.x * dir.x + g_prev_joy.y * dir.y) / (p_len * len);
                    if (cos_a < cos_thresh) {
                        il2cpp::runtime_invoke(g_m_force_move, core, nullptr);
                        g_last_force_move_ms = now_ms;
                        g_prev_joy = dir;
                    }
                } else if (p_len <= 0.15f) {
                    g_prev_joy = dir;
                }
            } else {
                g_prev_joy = {0.0f, 0.0f, 0.0f};
                g_last_out_joy = {0.0f, 0.0f, 0.0f};
            }
            g_status.joy_x = dir.x;
            g_status.joy_y = dir.y;
        }
    }

    // 6. 7 大花式合球宏
    split_macro::tick_frame(now_ms, core, self_pid);

    // 7. 吐球（实战原生 C# 链路 + CD 清零 + 微抖动）
    spit_mod::tick_frame(now_ms, core, self_pid);

    // 8. LUX 复刻模块：视野/时间/帧锁 guard + 双端联动调度（默认 opt-in 关闭，未开启不初始化不轮询）
    {
        static int s_lux_dual_boot = 0;
        static bool s_lux_vg_enabled = false;
        if (g_lux_dual_enabled && s_lux_dual_boot == 0 && il2cpp::is_ready()) {
            lux_dual::init();
            s_lux_dual_boot = 1;
        }
        if (s_lux_vg_enabled && il2cpp::is_ready()) {
            lux_vg::init();
            lux_vg::set_view_scale_mode(cfg.view_enabled ? 3 : 0, cfg.view_scale);
            lux_vg::set_time_scale(cfg.time_scale, cfg.time_scale > 1.0f);
            lux_vg::set_frame_lock(cfg.target_fps > 0, cfg.target_fps);
            lux_vg::tick(now_ms);
        }
        if (g_lux_dual_enabled && s_lux_dual_boot == 1) {
            lux_dual::tick(now_ms);
        }
        if (g_lux_dual_enabled || g_lux_burst.active()) {
            lux_touch::pump(g_lux_burst, (double)now_ms);
        }
    }

    // 10. LUX 其他：去皮 / 过检测（opt-in）
    if (g_lux_skin_enabled) {
        static bool s_lux_skin_done = false;
        if (!s_lux_skin_done) { s_lux_skin_done = true; lux_skin_off::apply(true); }
    }
    if (g_lux_antidetect_once) {
        g_lux_antidetect_once = false;
        lux_antidetect::bypass();
    }

    // 9. LUX 吐球：lux_feed 状态机（默认关闭，lux_feed_set_enabled(true) 打开）
    if (g_lux_feed_enabled) {
        if (!g_lux_feed_boot) g_lux_feed_boot = lux_feed_bind::init();
        if (g_lux_feed_boot) {
            std::vector<lux_feed::Ball> fb;
            if (lux_feed_bind::collect(fb) > 0) {
                float deg = 0.0f;
                lux_feed::Vec2 st{};
                int act = lux_feed::tick(g_lux_feed_state, fb, (uint32_t)g_status.self_pid,
                                         g_lux_feed_mate, (double)now_ms / 1000.0,
                                         0.55f, 1.0f, 1.0f, deg, st);
                if (act == 1) {
                    static float s_last_deg = 0.0f;
                    s_last_deg = deg;
                    (void)s_last_deg;
                }
            }
        }
    }

    // 11. LUX 排名显示：lux_rank 模型管线（默认关闭，lux_rank_set_enabled(true) 打开）
    if (g_lux_rank_enabled) {
        if (!g_lux_feed_boot) g_lux_feed_boot = lux_feed_bind::init();
        if (g_lux_feed_boot) {
            std::vector<lux_feed::Ball> rb;
            if (lux_feed_bind::collect(rb) > 0) {
                g_lux_rank_entries.clear();
                g_lux_rank_entries.reserve(rb.size());
                for (const lux_feed::Ball& b : rb) {
                    lux_rank::Entry e{};
                    e.rankId  = static_cast<int>(b.rankId);
                    e.pid     = b.pid;
                    e.worldX  = b.x;
                    e.worldY  = b.y;
                    e.worldR  = b.r;
                    e.isSelf  = b.isSelf;
                    e.isSpike = b.isSpike;
                    g_lux_rank_entries.push_back(e);
                }
                // TODO(需动态): 绑定 curTLifeRankList (0x3898f40) 写入 g_lux_rank_pids，并绑定 ortho 相机与视口尺寸
                lux_rank::assign_ranks(g_lux_rank_entries, g_lux_rank_pids);
                lux_rank::CameraParams cam{};
                float ray_x = 0.0f, ray_y = 0.0f;
                bool has_self = false;
                lux_rank::project(g_lux_rank_entries, 1280.0f, 720.0f, cam, &ray_x, &ray_y, &has_self);
                lux_rank::dedup_by_pid_max_r(g_lux_rank_entries);
                auto vis = lux_rank::visible_entries(g_lux_rank_entries, g_lux_rank_hud);
                (void)vis;
                (void)has_self;
            }
        }
    }
}

void set_spit_holding(bool holding) { spit_mod::set_holding(holding); }
void fire_spit_burst(int count)     { spit_mod::fire_burst(count); }

void trigger_macro(int macro_type_int) {
    split_macro::trigger(static_cast<split_macro::MacroType>(macro_type_int));
}

bool is_macro_active() { return split_macro::is_active(); }
void cancel_active_macro() { split_macro::cancel(); }

void lux_burst_at(float x, float y, int count) {
    g_lux_burst.start((double)lux_now_ms(), x, y, count);
}

void lux_feed_set_enabled(bool en) { g_lux_feed_enabled = en; }
bool lux_feed_enabled() { return g_lux_feed_enabled; }
void lux_feed_set_mate(uint32_t pid) { g_lux_feed_mate = pid; }

void lux_skin_set_enabled(bool en) { g_lux_skin_enabled = en; }
void lux_antidetect_run_once() { g_lux_antidetect_once = true; }
void lux_rank_set_enabled(bool en) { g_lux_rank_enabled = en; }
bool lux_rank_enabled() { return g_lux_rank_enabled; }
void lux_dual_set_enabled(bool en) {
    g_lux_dual_enabled = en;
    if (!en) lux_dual::stop();
}
bool lux_dual_enabled() { return g_lux_dual_enabled; }

void on_app_background() {
    spit_mod::set_holding(false);
    split_macro::cancel();
}

} // namespace scene_ctrl
