#include "split_macro.h"
#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"

namespace split_macro {

namespace {
il2cpp::Class*            g_cls_core = nullptr;
const il2cpp::MethodInfo* g_m_send_devide = nullptr;
const il2cpp::MethodInfo* g_m_force_move = nullptr;

il2cpp::Class*            g_cls_touch = nullptr;
il2cpp::FieldInfo*        g_f_is_draging = nullptr;

// Non-blocking frame state machine (safe on main CADisplayLink thread)
int      g_rem_splits = 0;
int      g_rem_after_spits = 0;
int      g_step_ms = 35;
int      g_done_steps = 0;
uint64_t g_last_step_ms = 0;

bool is_player_dragging() {
    if (!g_f_is_draging) return false;
    uint8_t v = 0;
    return il2cpp::get_static_field_value(g_f_is_draging, &v) && (v != 0);
}
} // namespace

void init_symbols() {
    const auto& sym = cloud_upd::symbols();
    if (!g_cls_core) {
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_m_send_devide = il2cpp::find_method(g_cls_core, sym.send_devide_method.c_str(), 0);
            g_m_force_move  = il2cpp::find_method(g_cls_core, sym.force_send_move_method.c_str(), 0);
        }
    }
    if (!g_cls_touch) {
        g_cls_touch = il2cpp::find_class("", "UITouchControl");
        if (g_cls_touch) {
            g_f_is_draging = il2cpp::find_field(g_cls_touch, "isDraging");
        }
    }
}

bool is_ready() { return g_m_send_devide != nullptr; }

void trigger(MacroType type) {
    const auto& cfg = bob_cfg::get();
    g_done_steps = 0;
    g_rem_after_spits = 0;
    g_last_step_ms = 0;
    switch (type) {
        case MacroType::Split4:     g_rem_splits = 2; g_step_ms = cfg.split4_ms;  break;
        case MacroType::Split16:    g_rem_splits = 4; g_step_ms = cfg.split16_ms; break;
        case MacroType::StayMerge:  g_rem_splits = 3; g_step_ms = cfg.split16_ms; break;
        case MacroType::TrailMerge: g_rem_splits = 4; g_step_ms = cfg.split4_ms;  break;
        case MacroType::LeverSplit: g_rem_splits = 2; g_step_ms = cfg.split4_ms;  break;
        default: g_rem_splits = 0; break;
    }
    if (g_step_ms < 15) g_step_ms = 15;
}

void cancel() {
    g_rem_splits = 0;
    g_rem_after_spits = 0;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    if (g_rem_splits <= 0 && g_rem_after_spits <= 0) return;
    init_symbols();

    const auto& cfg = bob_cfg::get();
    if (cfg.joy_break && g_done_steps > 0 && is_player_dragging()) {
        cancel();
        return;
    }

    if (g_rem_splits > 0) {
        if (!core_inst || !g_m_send_devide) { cancel(); return; }
        if (g_last_step_ms == 0 || now_ms - g_last_step_ms >= (uint64_t)g_step_ms) {
            g_last_step_ms = now_ms;
            il2cpp::runtime_invoke(g_m_send_devide, core_inst, nullptr);
            if (g_m_force_move) il2cpp::runtime_invoke(g_m_force_move, core_inst, nullptr);
            g_rem_splits--;
            g_done_steps++;
            if (g_rem_splits == 0 && cfg.after_spit) {
                g_rem_after_spits = 3;
            }
        }
        return;
    }

    if (g_rem_after_spits > 0) {
        if (now_ms - g_last_step_ms >= 25) {
            g_last_step_ms = now_ms;
            spit_mod::fire_once(self_pid);
            g_rem_after_spits--;
        }
    }
}

} // namespace split_macro
