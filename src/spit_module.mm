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
const il2cpp::MethodInfo* g_m_send_spit = nullptr;    // GameCoreCenter.SendSpit() (verified live in ac_bypass(6))
const il2cpp::MethodInfo* g_m_free_press = nullptr;   // GameCoreCenter.FreeTypePress(bool/int)
int                       g_free_press_ptype = -1;
const il2cpp::MethodInfo* g_m_free_click = nullptr;   // GameCoreCenter.FreeTypeClick(bool/int)
int                       g_free_click_ptype = -1;
size_t                    g_off_last_spit = 0;        // GameCoreCenter.lastSendSpiting (0x470 only, no wildcard writes)
int                       g_type_last_spit = -1;
bool                      g_logged_init = false;

std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_fire_ms = 0;
uint32_t              g_rng_state = 0x13579bdfu;
bool                  g_was_pressed = false;
bool                  g_active_want = false;
int                   g_send_exc_streak = 0;
bool                  g_send_disabled = false;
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

bool call_send_spit(void* core_inst) {
    if (g_send_disabled || !g_m_send_spit || !valid_core(core_inst) || !il2cpp::is_readable_mem(core_inst, 0x200)) {
        return false;
    }
    void* target = il2cpp::method_is_static(g_m_send_spit) ? nullptr : core_inst;
    il2cpp::Object* exc = nullptr;
    il2cpp::runtime_invoke(g_m_send_spit, target, nullptr, &exc);
    if (exc != nullptr) {
        if (++g_send_exc_streak >= 3) g_send_disabled = true;
        return false;
    }
    g_send_exc_streak = 0;
    return true;
}

int next_jitter(int max_jitter) {
    if (max_jitter <= 0) return 0;
    uint32_t x = g_rng_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    g_rng_state = x;
    int span = max_jitter * 2 + 1;
    return (int)(x % (uint32_t)span) - max_jitter;
}
} // namespace

void init_symbols() {
    if (g_cls_core) return;
    const auto& sym = cloud_upd::symbols();
    g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
    if (!g_cls_core) return;

    if (const il2cpp::MethodInfo* ms = il2cpp::find_method(g_cls_core, "SendSpit", 0)) {
        if (is_safe_primitive_ret(il2cpp::method_return_type(ms))) {
            g_m_send_spit = ms;
        }
    }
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
    if (il2cpp::FieldInfo* f_cd = il2cpp::find_field(g_cls_core, "lastSendSpiting")) {
        if (!il2cpp::field_is_static(f_cd)) {
            size_t off = il2cpp::get_field_offset(f_cd);
            int ft = il2cpp::field_type_enum(f_cd);
            if (off >= 0x20 && off < 0x2000 && (ft == 0x0c || ft == 0x0d)) {
                g_off_last_spit = off;
                g_type_last_spit = ft;
            }
        }
    }

    if (g_m_send_spit)       g_mode_name = "SendSpit";
    else if (g_m_free_click) g_mode_name = "FreeClick";
    else if (g_m_free_press) g_mode_name = "FreeHold";

    if (!g_logged_init) {
        g_logged_init = true;
        bob_log::logf("[spit-init] mode=%s sendSpit=%p freePress=%p(pt=%d) freeClick=%p(pt=%d) cd0=0x%llx(t=%d)",
                      g_mode_name, (const void*)g_m_send_spit,
                      (const void*)g_m_free_press, g_free_press_ptype,
                      (const void*)g_m_free_click, g_free_click_ptype,
                      (unsigned long long)g_off_last_spit, g_type_last_spit);
    }
}

bool is_ready() {
    return g_m_send_spit != nullptr || g_m_free_click != nullptr || g_m_free_press != nullptr;
}

const char* mode_tag() { return g_mode_name; }
int cd_field_count()   { return g_off_last_spit ? 1 : 0; }
void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }
void fire_burst(int count) { if (count > 0) g_burst_rem.store(count); }
uint32_t sent_count() { return g_sent_count.load(); }

bool fire_once(void* core_inst, uint32_t self_pid) {
    if (self_pid == 0 || !il2cpp::is_valid_ptr(core_inst)) return false;
    init_symbols();
    if (!valid_core(core_inst) || !il2cpp::is_readable_mem(core_inst, 0x200)) return false;

    // Only clear the single verified lastSendSpiting field (0x470), never wildcard-overwrite unknown fields
    if (g_off_last_spit >= 0x20) {
        if (g_type_last_spit == 0x0d) il2cpp::write_field<double>(core_inst, g_off_last_spit, 0.0);
        else if (g_type_last_spit == 0x0c) il2cpp::write_field<float>(core_inst, g_off_last_spit, 0.0f);
    }

    bool fired = false;
    if (call_send_spit(core_inst)) {
        g_mode_name = "SendSpit";
        fired = true;
    } else if (!g_click_disabled && g_m_free_click) {
        if (call_free_type_click(core_inst, true)) {
            call_free_type_click(core_inst, false);
            g_mode_name = "FreeClick";
            fired = true;
        }
    } else if (!g_free_disabled && g_m_free_press) {
        if (call_free_type_press(core_inst, true)) {
            g_was_pressed = true;
            g_mode_name = "FreeHold";
            fired = true;
        }
    }

    if (fired) {
        uint32_t cnt = g_sent_count.fetch_add(1) + 1;
        if (cnt == 1 || (cnt % 50) == 0) {
            bob_log::logf("[spit] cnt=%u mode=%s cd0=0x%llx",
                          cnt, g_mode_name, (unsigned long long)g_off_last_spit);
        }
    }
    return fired;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    if (self_pid == 0 || !il2cpp::is_valid_ptr(core_inst)) {
        g_was_pressed = false;
        g_active_want = false;
        g_burst_rem.store(0);
        return;
    }

    init_symbols();
    const auto& cfg = bob_cfg::get();
    bool burst = (g_burst_rem.load() > 0);
    bool want = (g_holding.load() || cfg.spit_enabled || burst);

    if (!want) {
        if (g_was_pressed && valid_core(core_inst)) {
            call_free_type_press(core_inst, false);
        }
        g_was_pressed = false;
        g_active_want = false;
        return;
    }

    // Keep official FreeTypePress(true) state synchronized while spitting
    if (!g_was_pressed && g_m_free_press && valid_core(core_inst)) {
        if (call_free_type_press(core_inst, true)) {
            g_was_pressed = true;
        }
    }

    int base_ms = (cfg.spit_ms > 0) ? cfg.spit_ms : (1000 / (cfg.spit_rate > 0 ? cfg.spit_rate : 16));
    int delay_ms = base_ms + next_jitter(cfg.spit_jitter_ms);
    if (delay_ms < 12) delay_ms = 12;

    if (!g_active_want || (now_ms - g_last_fire_ms >= (uint64_t)delay_ms)) {
        g_active_want = true;
        g_last_fire_ms = now_ms;
        fire_once(core_inst, self_pid);
        if (burst) {
            int rem = g_burst_rem.load();
            if (rem > 0) g_burst_rem.store(rem - 1);
        }
    }
}

} // namespace spit_mod
