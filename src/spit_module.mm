#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include "plugin_log.h"
#include <atomic>
#include <cstring>

namespace spit_mod {

namespace {
il2cpp::Class*            g_cls_core = nullptr;
const il2cpp::MethodInfo* g_m_free_press = nullptr;   // GameCoreCenter.FreeTypePress(bool/int)
int                       g_free_press_ptype = -1;
const il2cpp::MethodInfo* g_m_free_click = nullptr;   // GameCoreCenter.FreeTypeClick(bool/int)
int                       g_free_click_ptype = -1;
bool                      g_logged_init = false;

std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_burst_until_ms = 0;
uint64_t              g_last_count_ms = 0;
bool                  g_was_pressed = false;
int                   g_free_exc_streak = 0;
bool                  g_free_disabled = false;
int                   g_click_exc_streak = 0;
bool                  g_click_disabled = false;
const char*           g_mode_name = "NONE";

bool is_safe_primitive_ret(int rt) {
    return (rt == 0x01 || rt == 0x02 || rt == 0x08 || rt == 0x09 || rt == 0x0a || rt == 0x0b);
}

bool valid_core(void* core_inst) {
    if (!g_cls_core || !il2cpp::is_valid_ptr(core_inst)) return false;
    return il2cpp::is_instance_of(core_inst, g_cls_core);
}

bool call_bool_or_int_method(const il2cpp::MethodInfo* mi, int ptype, void* core_inst, bool val,
                             int& exc_streak, bool& disabled) {
    if (disabled || !mi || !valid_core(core_inst) || !il2cpp::is_readable_mem(core_inst, 0x200)) return false;
    void* target = il2cpp::method_is_static(mi) ? nullptr : core_inst;
    il2cpp::Object* exc = nullptr;
    if (ptype == 0x02) {
        uint8_t b = val ? 1 : 0;
        void* args[1] = { &b };
        il2cpp::runtime_invoke(mi, target, args, &exc);
    } else if (ptype == 0x08) {
        int32_t v = val ? 1 : 0;
        void* args[1] = { &v };
        il2cpp::runtime_invoke(mi, target, args, &exc);
    } else {
        return false;
    }
    if (exc != nullptr) {
        if (++exc_streak >= 3) disabled = true;
        return false;
    }
    exc_streak = 0;
    return true;
}

bool call_free_type_press(void* core_inst, bool pressed) {
    return call_bool_or_int_method(g_m_free_press, g_free_press_ptype, core_inst, pressed,
                                   g_free_exc_streak, g_free_disabled);
}

bool call_free_type_click(void* core_inst, bool pressed) {
    return call_bool_or_int_method(g_m_free_click, g_free_click_ptype, core_inst, pressed,
                                   g_click_exc_streak, g_click_disabled);
}
} // namespace

void init_symbols() {
    if (g_cls_core) return;
    const auto& sym = cloud_upd::symbols();
    g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
    if (!g_cls_core) return;

    // Clean official button input only (no CD field zeroing, no raw SendSpit/UdpSend flood)
    if (const il2cpp::MethodInfo* mi = il2cpp::find_method(g_cls_core, "FreeTypePress", 1)) {
        int pt = il2cpp::method_param_type(mi, 0);
        int rt = il2cpp::method_return_type(mi);
        if ((pt == 0x02 || pt == 0x08) && is_safe_primitive_ret(rt)) {
            g_m_free_press = mi;
            g_free_press_ptype = pt;
        }
    }
    if (const il2cpp::MethodInfo* mc = il2cpp::find_method(g_cls_core, "FreeTypeClick", 1)) {
        int pt = il2cpp::method_param_type(mc, 0);
        int rt = il2cpp::method_return_type(mc);
        if ((pt == 0x02 || pt == 0x08) && is_safe_primitive_ret(rt)) {
            g_m_free_click = mc;
            g_free_click_ptype = pt;
        }
    }

    if (g_m_free_press)      g_mode_name = "FreeHold";
    else if (g_m_free_click) g_mode_name = "FreeClick";

    if (!g_logged_init) {
        g_logged_init = true;
        bob_log::logf("[spit-init] clean mode=%s freePress=%p(pt=%d) freeClick=%p(pt=%d)",
                      g_mode_name, (const void*)g_m_free_press, g_free_press_ptype,
                      (const void*)g_m_free_click, g_free_click_ptype);
    }
}

bool is_ready() {
    return g_m_free_press != nullptr || g_m_free_click != nullptr;
}

const char* mode_tag() { return g_mode_name; }
int cd_field_count()   { return 0; }
void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }
void fire_burst(int count) { if (count > 0) g_burst_rem.store(count); }
uint32_t sent_count() { return g_sent_count.load(); }

bool fire_once(void* core_inst, uint32_t self_pid) {
    if (self_pid == 0 || !il2cpp::is_valid_ptr(core_inst)) return false;
    init_symbols();

    // Used by split_macro after-spit: trigger a clean single button click/press without CD tampering
    bool fired = false;
    if (!g_click_disabled && g_m_free_click) {
        if (call_free_type_click(core_inst, true)) {
            call_free_type_click(core_inst, false);
            g_mode_name = "FreeClick";
            fired = true;
        }
    } else if (!g_free_disabled && g_m_free_press) {
        if (call_free_type_press(core_inst, true)) {
            call_free_type_press(core_inst, false);
            g_mode_name = "FreeHold";
            fired = true;
        }
    }
    if (fired) g_sent_count.fetch_add(1);
    return fired;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    if (self_pid == 0 || !il2cpp::is_valid_ptr(core_inst)) {
        g_was_pressed = false;
        g_burst_rem.store(0);
        g_burst_until_ms = 0;
        return;
    }

    init_symbols();
    const auto& cfg = bob_cfg::get();

    // Convert short-tap burst count into a clean official press-hold duration (~85ms per native shot)
    int pending_burst = g_burst_rem.exchange(0);
    if (pending_burst > 0) {
        uint64_t dur = (uint64_t)pending_burst * 85ull;
        if (dur > 600ull) dur = 600ull;
        uint64_t end_ms = now_ms + dur;
        if (end_ms > g_burst_until_ms) g_burst_until_ms = end_ms;
    }
    bool in_burst = (g_burst_until_ms > now_ms);
    if (!in_burst) g_burst_until_ms = 0;

    bool want = (g_holding.load() || cfg.spit_enabled || in_burst);

    if (want) {
        if (!g_was_pressed) {
            if (call_free_type_press(core_inst, true)) {
                g_was_pressed = true;
                g_last_count_ms = now_ms;
                uint32_t cnt = g_sent_count.fetch_add(1) + 1;
                bob_log::logf("[spit] press cnt=%u mode=FreeHold", cnt);
            }
        } else if (now_ms - g_last_count_ms >= 85ull) {
            g_last_count_ms = now_ms;
            g_sent_count.fetch_add(1);
        }
    } else if (g_was_pressed) {
        call_free_type_press(core_inst, false);
        g_was_pressed = false;
        bob_log::logf("[spit] release mode=FreeHold");
    }
}

} // namespace spit_mod
