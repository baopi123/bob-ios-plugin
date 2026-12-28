#include "split_macro.h"
#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <atomic>
#include <unistd.h>

namespace split_macro {

namespace {
std::atomic<int>  g_pending{0};
std::atomic<bool> g_cancel{false};

il2cpp::Class*      g_cls_core = nullptr;
il2cpp::FieldInfo*  g_f_core_inst = nullptr;
const il2cpp::MethodInfo* g_m_send_devide = nullptr;
const il2cpp::MethodInfo* g_m_force_move = nullptr;

il2cpp::Class*      g_cls_touch = nullptr;
il2cpp::FieldInfo*  g_f_is_draging = nullptr;

void* get_core_inst() {
    if (!g_f_core_inst) return nullptr;
    void* inst = nullptr;
    il2cpp::get_static_field_value(g_f_core_inst, &inst);
    return inst;
}

bool is_dragging() {
    if (!g_f_is_draging) return false;
    uint8_t v = 0;
    il2cpp::get_static_field_value(g_f_is_draging, &v);
    return v != 0;
}
} // namespace

void init_symbols() {
    const auto& sym = cloud_upd::symbols();
    if (!g_cls_core) {
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_f_core_inst   = il2cpp::find_field(g_cls_core, "instance");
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

void trigger(MacroType type) {
    g_cancel.store(false);
    g_pending.store(static_cast<int>(type));
}

void cancel() { g_cancel.store(true); }

void tick_step() {
    int raw = g_pending.exchange(0);
    if (raw == 0) return;
    init_symbols();

    void* core = get_core_inst();
    if (!core || !g_m_send_devide) return;

    const auto& cfg = bob_cfg::get();
    MacroType type = static_cast<MacroType>(raw);

    int count = 2;
    int step_ms = cfg.split4_ms;
    switch (type) {
        case MacroType::Split4:     count = 2; step_ms = cfg.split4_ms; break;
        case MacroType::Split16:    count = 4; step_ms = cfg.split16_ms; break;
        case MacroType::StayMerge:  count = 3; step_ms = cfg.split16_ms; break;
        case MacroType::TrailMerge: count = 4; step_ms = cfg.split4_ms; break;
        case MacroType::LeverSplit: count = 2; step_ms = cfg.split4_ms; break;
        default: return;
    }

    for (int i = 0; i < count; ++i) {
        if (g_cancel.load()) break;
        if (cfg.joy_break && i > 0 && is_dragging()) break;
        il2cpp::runtime_invoke(g_m_send_devide, core, nullptr);
        if (g_m_force_move) {
            il2cpp::runtime_invoke(g_m_force_move, core, nullptr);
        }
        usleep(step_ms * 1000);
    }

    if (cfg.after_spit && !g_cancel.load()) {
        for (int k = 0; k < 3; ++k) {
            spit_mod::fire_once();
            usleep(25000);
        }
    }
}

} // namespace split_macro
