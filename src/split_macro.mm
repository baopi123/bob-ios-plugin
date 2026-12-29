#include "split_macro.h"
#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <cmath>

namespace split_macro {

namespace {
il2cpp::Class*            g_cls_core = nullptr;
size_t                    g_off_joy_dir = 0;
size_t                    g_off_last_nonzero_dir = 0;
const il2cpp::MethodInfo* g_m_send_devide = nullptr;
const il2cpp::MethodInfo* g_m_force_move = nullptr;

il2cpp::Class*            g_cls_touch = nullptr;
il2cpp::FieldInfo*        g_f_is_draging = nullptr;
bool                      g_draging_is_static = true;
size_t                    g_off_is_draging = 0;

MacroType g_active_type = MacroType::None;
int       g_rem_splits = 0;
int       g_rem_after_spits = 0;
int       g_step_ms = 35;
int       g_done_steps = 0;
bool      g_was_dragging_at_start = false;
uint64_t  g_start_ms = 0;
uint64_t  g_last_step_ms = 0;
float     g_base_angle = 0.0f;

constexpr uint64_t kWatchdogTimeoutMs = 2500; // 2.5s 看门狗防卡死

bool is_player_dragging() {
    if (!g_f_is_draging) return false;
    uint8_t v = 0;
    if (g_draging_is_static) {
        return il2cpp::get_static_field_value(g_f_is_draging, &v) && (v != 0);
    }
    if (g_cls_touch && g_off_is_draging > 0) {
        void* touch_inst = il2cpp::get_singleton(g_cls_touch);
        if (il2cpp::is_valid_ptr(touch_inst)) {
            return il2cpp::read_field(touch_inst, g_off_is_draging, v) && (v != 0);
        }
    }
    return false;
}

bool is_directional_override_macro(MacroType t) {
    return t == MacroType::StayMerge || t == MacroType::SpinMerge ||
           t == MacroType::LeanMerge || t == MacroType::SnakeMerge ||
           t == MacroType::TriangleMerge || t == MacroType::CenterSpit;
}
} // namespace

void init_symbols() {
    const auto& sym = cloud_upd::symbols();
    if (!g_cls_core) {
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_off_joy_dir          = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, sym.joy_dir_field.c_str()));
            g_off_last_nonzero_dir = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "lastNonZeroJoystickDir"));
            g_m_send_devide        = il2cpp::find_method(g_cls_core, sym.send_devide_method.c_str(), 0);
            g_m_force_move         = il2cpp::find_method(g_cls_core, sym.force_send_move_method.c_str(), 0);
        }
    }
    if (!g_cls_touch) {
        g_cls_touch = il2cpp::find_class("", "UITouchControl");
        if (g_cls_touch) {
            g_f_is_draging = il2cpp::find_field(g_cls_touch, "isDraging");
            if (g_f_is_draging) {
                g_draging_is_static = il2cpp::field_is_static(g_f_is_draging);
                g_off_is_draging    = il2cpp::get_field_offset(g_f_is_draging);
            }
        }
    }
}

bool is_ready() { return g_m_send_devide != nullptr; }
bool is_active() { return g_rem_splits > 0 || g_rem_after_spits > 0; }

const char* macro_name(MacroType type) {
    switch (type) {
        case MacroType::Split4:        return "4分";
        case MacroType::Split16:       return "16分";
        case MacroType::StayMerge:     return "原地";
        case MacroType::TrailMerge:    return "拖尾";
        case MacroType::SpinMerge:     return "旋转";
        case MacroType::LeanMerge:     return "后仰";
        case MacroType::SnakeMerge:    return "蛇手";
        case MacroType::TriangleMerge: return "三角";
        case MacroType::CenterSpit:    return "中吐";
        case MacroType::QuadMerge:     return "四合";
        default:                       return "无";
    }
}

void trigger(MacroType type) {
    const auto& cfg = bob_cfg::get();
    g_active_type = type;
    g_done_steps = 0;
    g_rem_after_spits = 0;
    g_start_ms = 0;
    g_last_step_ms = 0;
    g_was_dragging_at_start = is_player_dragging();
    switch (type) {
        case MacroType::Split4:        g_rem_splits = 2; g_step_ms = cfg.split4_ms;  break;
        case MacroType::Split16:       g_rem_splits = 4; g_step_ms = cfg.split16_ms; break;
        case MacroType::StayMerge:     g_rem_splits = 3; g_step_ms = cfg.split16_ms; break;
        case MacroType::TrailMerge:    g_rem_splits = 4; g_step_ms = cfg.split4_ms;  break;
        case MacroType::SpinMerge:     g_rem_splits = 4; g_step_ms = cfg.split16_ms; break;
        case MacroType::LeanMerge:     g_rem_splits = 3; g_step_ms = cfg.split16_ms; break;
        case MacroType::SnakeMerge:    g_rem_splits = 4; g_step_ms = cfg.split16_ms; break;
        case MacroType::TriangleMerge: g_rem_splits = 3; g_step_ms = cfg.split16_ms; break;
        case MacroType::CenterSpit:    g_rem_splits = 0; g_rem_after_spits = 6; g_step_ms = 24; break;
        case MacroType::QuadMerge:     g_rem_splits = 2; g_rem_after_spits = 3; g_step_ms = cfg.split16_ms; break;
        default: g_rem_splits = 0; break;
    }
    if (g_step_ms < 25) g_step_ms = 25;
}

void cancel() {
    g_active_type = MacroType::None;
    g_rem_splits = 0;
    g_rem_after_spits = 0;
    g_done_steps = 0;
    g_was_dragging_at_start = false;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    if (g_rem_splits <= 0 && g_rem_after_spits <= 0) return;
    init_symbols();

    if (!il2cpp::is_valid_ptr(core_inst) || self_pid == 0) {
        cancel();
        return;
    }
    if (g_start_ms == 0) g_start_ms = now_ms;
    if (now_ms - g_start_ms > kWatchdogTimeoutMs) {
        cancel();
        return;
    }

    // 智能摇杆打断：按住摇杆瞄准点 16分/4分/拖尾/四合 绝不误打断；
    // 仅在方向覆写型宏中，若玩家中途松手后再新推摇杆（上升沿）才立即打断交权
    const auto& cfg = bob_cfg::get();
    if (cfg.joy_break && is_directional_override_macro(g_active_type)) {
        bool dragging = is_player_dragging();
        if (!dragging) {
            g_was_dragging_at_start = false;
        } else if (g_done_steps > 0 && !g_was_dragging_at_start) {
            cancel();
            return;
        }
    }

    // 仅写 _JostickDir（严禁覆写 lastJostickDir，确保宏结束/打断瞬间摇杆无缝接管）
    auto write_joy = [&](const il2cpp::Vector3& v, bool nonzero) {
        if (!g_off_joy_dir) return;
        il2cpp::write_field(core_inst, g_off_joy_dir, v);
        if (nonzero && g_off_last_nonzero_dir) {
            il2cpp::write_field(core_inst, g_off_last_nonzero_dir, v);
        }
    };

    if (g_rem_splits > 0) {
        if (!g_m_send_devide) { cancel(); return; }
        if (g_last_step_ms == 0 || now_ms - g_last_step_ms >= (uint64_t)g_step_ms) {
            if (g_done_steps == 0 && g_off_joy_dir) {
                il2cpp::Vector3 cur{};
                bool got = (il2cpp::read_field(core_inst, g_off_joy_dir, cur) &&
                            (fabsf(cur.x) + fabsf(cur.y) > 0.01f));
                // 松手瞬间触发花式宏时，回退读取 lastNonZeroJoystickDir 精准保持原前进方向
                if (!got && g_off_last_nonzero_dir) {
                    got = (il2cpp::read_field(core_inst, g_off_last_nonzero_dir, cur) &&
                           (fabsf(cur.x) + fabsf(cur.y) > 0.01f));
                }
                g_base_angle = got ? atan2f(cur.y, cur.x) : 0.0f;
            }
            bool overrides_dir = false;
            const float kPi = 3.14159265f;
            if (g_active_type == MacroType::StayMerge) {
                write_joy({0.0f, 0.0f, 0.0f}, false);
                overrides_dir = true;
            } else if (g_active_type == MacroType::SpinMerge) {
                float a = g_base_angle + (g_done_steps * (kPi * 0.5f));
                write_joy({ cosf(a), sinf(a), 0.0f }, true);
                overrides_dir = true;
            } else if (g_active_type == MacroType::LeanMerge) {
                // 第 1 发反向后仰，第 2/3 发正向前推回拉合球
                float a = (g_done_steps == 0) ? (g_base_angle + kPi) : g_base_angle;
                write_joy({ cosf(a), sinf(a), 0.0f }, true);
                overrides_dir = true;
            } else if (g_active_type == MacroType::SnakeMerge) {
                // ±35° 左右交替蛇形摆动
                float offset = ((g_done_steps & 1) == 0 ? 0.61f : -0.61f);
                float a = g_base_angle + offset;
                write_joy({ cosf(a), sinf(a), 0.0f }, true);
                overrides_dir = true;
            } else if (g_active_type == MacroType::TriangleMerge) {
                // 120° 三角步进
                float a = g_base_angle + (g_done_steps * (kPi * 2.0f / 3.0f));
                write_joy({ cosf(a), sinf(a), 0.0f }, true);
                overrides_dir = true;
            }
            // 先强发新方向包再触发 SendDevide，保证服务端严格按本步新方向执行分身！
            if (overrides_dir && g_m_force_move) {
                il2cpp::runtime_invoke(g_m_force_move, core_inst, nullptr);
            }
            g_last_step_ms = now_ms;
            il2cpp::runtime_invoke(g_m_send_devide, core_inst, nullptr);
            g_rem_splits--;
            g_done_steps++;
            if (g_rem_splits == 0 && cfg.after_spit && g_rem_after_spits == 0) {
                g_rem_after_spits = 3;
            }
            if (g_rem_splits == 0 && g_rem_after_spits == 0) {
                g_active_type = MacroType::None;
            }
        }
        return;
    }

    if (g_rem_after_spits > 0) {
        if (g_last_step_ms == 0 || now_ms - g_last_step_ms >= 24) {
            if (g_active_type == MacroType::CenterSpit || g_active_type == MacroType::QuadMerge) {
                write_joy({0.0f, 0.0f, 0.0f}, false);
                if (g_m_force_move && (g_active_type == MacroType::CenterSpit ? g_done_steps == 0 : g_rem_after_spits == 3)) {
                    il2cpp::runtime_invoke(g_m_force_move, core_inst, nullptr);
                }
            }
            g_last_step_ms = now_ms;
            spit_mod::fire_once(core_inst, self_pid);
            g_rem_after_spits--;
            g_done_steps++;
            if (g_rem_after_spits == 0) {
                g_active_type = MacroType::None;
            }
        }
    }
}

} // namespace split_macro
