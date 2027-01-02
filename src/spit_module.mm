#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include "plugin_log.h"
#include <atomic>
#include <cstring>

namespace spit_mod {

namespace {
using fn_transport_send_t = int (*)(void*, uint32_t, const uint8_t*, uint32_t, uint32_t);
using fn_udp_send_opt_t   = int32_t (*)(uintptr_t, uint8_t, uint8_t, uint8_t, uint8_t,
                                        uint16_t, uint16_t, const il2cpp::MethodInfo*);

il2cpp::Class*            g_cls_core = nullptr;
il2cpp::Class*            g_cls_local_data = nullptr;
il2cpp::Class*            g_cls_net_udp = nullptr;
il2cpp::Class*            g_cls_ext_dll = nullptr;
il2cpp::FieldInfo*        g_f_udp_ptr = nullptr;      // UnityNetwork.NetUdpClient.UdpPtr (static)

const il2cpp::MethodInfo* g_m_btn_feeding = nullptr;  // LocalDataManager.set_BtnIsFeeding(bool)
int                       g_btn_feeding_pt = -1;
const il2cpp::MethodInfo* g_m_feed_btn_up = nullptr;  // LocalDataManager.set_FeedBtnUp(bool)
int                       g_feed_btn_up_pt = -1;
const il2cpp::MethodInfo* g_m_skill_press = nullptr;  // GameCoreCenter.set_skillFeedPress(bool)
int                       g_skill_press_pt = -1;

const il2cpp::MethodInfo* g_m_send_spit = nullptr;    // GameCoreCenter.SendSpit()
const il2cpp::MethodInfo* g_m_udp_send_opt = nullptr; // ExternDllManager.UdpSendOpt(udp,mv,fd,br,rl,p1,p2)
const il2cpp::MethodInfo* g_m_free_press = nullptr;   // GameCoreCenter.FreeTypePress(bool/int)
int                       g_free_press_ptype = -1;
const il2cpp::MethodInfo* g_m_free_click = nullptr;   // GameCoreCenter.FreeTypeClick(bool/int)
int                       g_free_click_ptype = -1;
size_t                    g_off_last_spit = 0;        // GameCoreCenter.lastSendSpiting (0x470)
int                       g_type_last_spit = -1;
bool                      g_logged_init = false;

std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_fire_ms = 0;
uint32_t              g_rng_state = 0x13579bdfu;
bool                  g_was_pressed = false;
bool                  g_csharp_feed_held = false;
bool                  g_active_want = false;
int                   g_send_exc_streak = 0;
bool                  g_send_disabled = false;
int                   g_free_exc_streak = 0;
bool                  g_free_disabled = false;
int                   g_click_exc_streak = 0;
bool                  g_click_disabled = false;
int                   g_cs_exc_streak = 0;
bool                  g_cs_disabled = false;
const char*           g_mode_name = "NONE";

bool is_safe_primitive_ret(int rt) {
    return (rt == 0x01 || rt == 0x02 || rt == 0x08 || rt == 0x09 || rt == 0x0a || rt == 0x0b);
}

bool valid_core(void* core_inst) {
    if (!g_cls_core || !il2cpp::is_valid_ptr(core_inst)) return false;
    return il2cpp::is_instance_of(core_inst, g_cls_core);
}

bool call_bool_or_int_method(const il2cpp::MethodInfo* mi, int ptype, void* obj, bool val,
                             int& exc_streak, bool& disabled) {
    if (disabled || !mi) return false;
    bool is_st = il2cpp::method_is_static(mi);
    if (!is_st && (!il2cpp::is_valid_ptr(obj) || !il2cpp::is_readable_mem(obj, 0x200))) return false;
    void* target = is_st ? nullptr : obj;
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
    if (!valid_core(core_inst)) return false;
    return call_bool_or_int_method(g_m_free_press, g_free_press_ptype, core_inst, pressed,
                                   g_free_exc_streak, g_free_disabled);
}

bool call_free_type_click(void* core_inst, bool pressed) {
    if (!valid_core(core_inst)) return false;
    return call_bool_or_int_method(g_m_free_click, g_free_click_ptype, core_inst, pressed,
                                   g_click_exc_streak, g_click_disabled);
}

bool set_csharp_feed_state(void* core_inst, bool pressed) {
    if (g_cs_disabled || !valid_core(core_inst)) return false;
    bool any_ok = false;
    if (g_m_btn_feeding) {
        any_ok |= call_bool_or_int_method(g_m_btn_feeding, g_btn_feeding_pt, nullptr, pressed,
                                          g_cs_exc_streak, g_cs_disabled);
    }
    if (g_m_skill_press) {
        any_ok |= call_bool_or_int_method(g_m_skill_press, g_skill_press_pt, core_inst, pressed,
                                          g_cs_exc_streak, g_cs_disabled);
    }
    if (g_m_feed_btn_up) {
        any_ok |= call_bool_or_int_method(g_m_feed_btn_up, g_feed_btn_up_pt, nullptr, pressed,
                                          g_cs_exc_streak, g_cs_disabled);
    }
    return any_ok;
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

// Native UdpSendOpt @ UnityFramework+0x1c3d414 checks atomic [udp_ptr + 0x3e2] & 1 and *(void**)udp_ptr
bool is_udp_connected(void* udp_ptr, void** out_transport) {
    if (out_transport) *out_transport = nullptr;
    if (!il2cpp::is_valid_ptr(udp_ptr) || !il2cpp::is_readable_mem(udp_ptr, 0x3e8u)) return false;

    uint8_t connected = __atomic_load_n(reinterpret_cast<const uint8_t*>(udp_ptr) + 0x3e2u, __ATOMIC_ACQUIRE);
    if ((connected & 1u) == 0u) return false;

    void* transport = nullptr;
    memcpy(&transport, udp_ptr, sizeof(void*));
    if (out_transport) *out_transport = transport;
    if (!il2cpp::is_valid_ptr(transport) || !il2cpp::is_readable_mem(transport, sizeof(void*))) return false;
    return true;
}

// Primary online path: ExternDllManager.UdpSendOpt(udpPtr, move=0, feed=1, break=0, relife=0, 0, 0)
// Preserves native [udp_ptr + 0x70..0xd0] rate/interval stats and routes through NetUdpClient / net_trace_probe.
bool send_via_udp_opt(void** out_udp, void** out_transport, int32_t* out_ret) {
    if (out_udp) *out_udp = nullptr;
    if (out_transport) *out_transport = nullptr;
    if (out_ret) *out_ret = 0;
    if (!g_m_udp_send_opt || !g_f_udp_ptr) return false;

    void* udp_ptr = nullptr;
    if (!il2cpp::get_static_field_value(g_f_udp_ptr, &udp_ptr)) return false;
    if (out_udp) *out_udp = udp_ptr;

    void* transport = nullptr;
    if (!is_udp_connected(udp_ptr, &transport)) return false;
    if (out_transport) *out_transport = transport;

    if (!il2cpp::is_readable_mem(g_m_udp_send_opt, sizeof(void*))) return false;
    uintptr_t fn_addr = 0;
    memcpy(&fn_addr, g_m_udp_send_opt, sizeof(void*));
    if (!il2cpp::is_valid_ptr(reinterpret_cast<const void*>(fn_addr))) return false;

    int32_t ret = reinterpret_cast<fn_udp_send_opt_t>(fn_addr)(
        reinterpret_cast<uintptr_t>(udp_ptr),
        0u, 1u, 0u, 0u,
        0u, 0u,
        g_m_udp_send_opt);
    if (out_ret) *out_ret = ret;
    return (ret >= 0);
}

// Fallback UnityNetwork.NetUdpClient.UdpPtr -> transport -> vtable[+0x48](transport, 0x2f, {0x08, 0x02}, 2, 0)
bool send_via_udp_ptr(void** out_udp, void** out_transport) {
    if (out_udp) *out_udp = nullptr;
    if (out_transport) *out_transport = nullptr;
    if (!g_f_udp_ptr) return false;
    void* udp_ptr = nullptr;
    if (!il2cpp::get_static_field_value(g_f_udp_ptr, &udp_ptr)) return false;
    if (out_udp) *out_udp = udp_ptr;

    void* transport = nullptr;
    if (!is_udp_connected(udp_ptr, &transport)) return false;
    if (out_transport) *out_transport = transport;

    void* vtable = nullptr;
    memcpy(&vtable, transport, sizeof(void*));
    if (!il2cpp::is_valid_ptr(vtable) || !il2cpp::is_readable_mem(vtable, 0x58)) return false;

    void* send_fn = nullptr;
    memcpy(&send_fn, reinterpret_cast<const uint8_t*>(vtable) + 0x48, sizeof(void*));
    if (!il2cpp::is_valid_ptr(send_fn)) return false;

    static const uint8_t kFeedPayload[2] = { 0x08, 0x02 };
    reinterpret_cast<fn_transport_send_t>(send_fn)(transport, 0x2fu, kFeedPayload, 2u, 0u);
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

    g_cls_net_udp = il2cpp::find_class("UnityNetwork", "NetUdpClient");
    if (g_cls_net_udp) {
        il2cpp::FieldInfo* fu = il2cpp::find_field(g_cls_net_udp, "UdpPtr");
        if (fu && il2cpp::field_is_static(fu)) {
            g_f_udp_ptr = fu;
        }
    }
    g_cls_ext_dll = il2cpp::find_class("", "ExternDllManager");
    if (g_cls_ext_dll) {
        if (const il2cpp::MethodInfo* mo = il2cpp::find_method(g_cls_ext_dll, "UdpSendOpt", 7)) {
            if (il2cpp::method_is_static(mo) &&
                il2cpp::method_return_type(mo) == 0x08 &&
                il2cpp::method_param_type(mo, 1) == 0x02 &&
                il2cpp::method_param_type(mo, 2) == 0x02 &&
                il2cpp::method_param_type(mo, 3) == 0x02 &&
                il2cpp::method_param_type(mo, 4) == 0x02) {
                g_m_udp_send_opt = mo;
            }
        }
    }

    g_cls_local_data = il2cpp::find_class("", "LocalDataManager");
    if (g_cls_local_data) {
        if (const il2cpp::MethodInfo* mf = il2cpp::find_method(g_cls_local_data, "set_BtnIsFeeding", 1)) {
            int pt = il2cpp::method_param_type(mf, 0);
            if ((pt == 0x02 || pt == 0x08) && is_safe_primitive_ret(il2cpp::method_return_type(mf))) {
                g_m_btn_feeding = mf;
                g_btn_feeding_pt = pt;
            }
        }
        if (const il2cpp::MethodInfo* mu = il2cpp::find_method(g_cls_local_data, "set_FeedBtnUp", 1)) {
            int pt = il2cpp::method_param_type(mu, 0);
            if ((pt == 0x02 || pt == 0x08) && is_safe_primitive_ret(il2cpp::method_return_type(mu))) {
                g_m_feed_btn_up = mu;
                g_feed_btn_up_pt = pt;
            }
        }
    }

    if (const il2cpp::MethodInfo* msp = il2cpp::find_method(g_cls_core, "set_skillFeedPress", 1)) {
        int pt = il2cpp::method_param_type(msp, 0);
        if ((pt == 0x02 || pt == 0x08) && is_safe_primitive_ret(il2cpp::method_return_type(msp))) {
            g_m_skill_press = msp;
            g_skill_press_pt = pt;
        }
    }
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

    if (g_m_udp_send_opt && g_f_udp_ptr)         g_mode_name = "UdpSendOpt";
    else if (g_f_udp_ptr)                        g_mode_name = "UdpPtr";
    else if (g_m_skill_press || g_m_btn_feeding) g_mode_name = "CSharpFeed";
    else if (g_m_send_spit)                      g_mode_name = "SendSpit";
    else if (g_m_free_click)                     g_mode_name = "FreeClick";
    else if (g_m_free_press)                     g_mode_name = "FreeHold";

    if (!g_logged_init) {
        g_logged_init = true;
        bob_log::logf("[spit-init] mode=%s udpPtr=%p udpSendOpt=%p btnFeed=%p skillPress=%p feedUp=%p sendSpit=%p cd0=0x%llx",
                      g_mode_name, (const void*)g_f_udp_ptr, (const void*)g_m_udp_send_opt,
                      (const void*)g_m_btn_feeding, (const void*)g_m_skill_press,
                      (const void*)g_m_feed_btn_up, (const void*)g_m_send_spit,
                      (unsigned long long)g_off_last_spit);
    }
}

bool is_ready() {
    return (g_m_udp_send_opt != nullptr && g_f_udp_ptr != nullptr) ||
           g_f_udp_ptr != nullptr || g_m_skill_press != nullptr ||
           g_m_btn_feeding != nullptr || g_m_send_spit != nullptr ||
           g_m_free_click != nullptr || g_m_free_press != nullptr;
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

    void* dbg_udp = nullptr;
    void* dbg_tr = nullptr;
    int32_t dbg_opt_ret = 0;
    bool fired = false;

    // 1. Primary: ExternDllManager.UdpSendOpt(udpPtr, move=0, feed=1, break=0, relife=0, 0, 0)
    if (send_via_udp_opt(&dbg_udp, &dbg_tr, &dbg_opt_ret)) {
        g_mode_name = "UdpSendOpt";
        if (g_csharp_feed_held && valid_core(core_inst)) {
            set_csharp_feed_state(core_inst, false);
            g_csharp_feed_held = false;
        }
        fired = true;
    } else if (!g_m_udp_send_opt && send_via_udp_ptr(&dbg_udp, &dbg_tr)) {
        // Legacy fallback only when UdpSendOpt symbol is absent
        g_mode_name = "UdpPtr";
        if (g_csharp_feed_held && valid_core(core_inst)) {
            set_csharp_feed_state(core_inst, false);
            g_csharp_feed_held = false;
        }
        fired = true;
    }

    // 2. Fallback (offline/tutorial or when UdpPtr is null/disconnected): full C# feed state + SendSpit
    if (!fired && valid_core(core_inst) && il2cpp::is_readable_mem(core_inst, 0x200)) {
        if (g_off_last_spit >= 0x20) {
            if (g_type_last_spit == 0x0d) il2cpp::write_field<double>(core_inst, g_off_last_spit, 0.0);
            else if (g_type_last_spit == 0x0c) il2cpp::write_field<float>(core_inst, g_off_last_spit, 0.0f);
        }
        if (!g_csharp_feed_held && set_csharp_feed_state(core_inst, true)) {
            g_csharp_feed_held = true;
            g_mode_name = "CSharpFeed";
            fired = true;
        }
        if (call_send_spit(core_inst)) {
            if (!fired) g_mode_name = "SendSpit";
            fired = true;
        } else if (!fired && !g_click_disabled && g_m_free_click) {
            if (call_free_type_click(core_inst, true)) {
                call_free_type_click(core_inst, false);
                g_mode_name = "FreeClick";
                fired = true;
            }
        } else if (!fired && !g_free_disabled && g_m_free_press) {
            if (call_free_type_press(core_inst, true)) {
                g_was_pressed = true;
                g_mode_name = "FreeHold";
                fired = true;
            }
        }
    }

    if (fired) {
        uint32_t cnt = g_sent_count.fetch_add(1) + 1;
        if (cnt == 1 || (cnt % 50) == 0) {
            bob_log::logf("[spit] cnt=%u mode=%s udp=%p tr=%p ret=%d csHeld=%d",
                          cnt, g_mode_name, dbg_udp, dbg_tr, (int)dbg_opt_ret, g_csharp_feed_held ? 1 : 0);
        }
    }
    return fired;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    if (self_pid == 0 || !il2cpp::is_valid_ptr(core_inst)) {
        g_was_pressed = false;
        g_csharp_feed_held = false;
        g_active_want = false;
        g_burst_rem.store(0);
        return;
    }

    init_symbols();
    const auto& cfg = bob_cfg::get();
    bool burst = (g_burst_rem.load() > 0);
    bool want = (g_holding.load() || cfg.spit_enabled || burst);

    if (!want) {
        if (g_csharp_feed_held && valid_core(core_inst)) {
            set_csharp_feed_state(core_inst, false);
        }
        if (g_was_pressed && valid_core(core_inst)) {
            call_free_type_press(core_inst, false);
        }
        g_csharp_feed_held = false;
        g_was_pressed = false;
        g_active_want = false;
        return;
    }

    int base_ms = (cfg.spit_ms > 0) ? cfg.spit_ms : (1000 / (cfg.spit_rate > 0 ? cfg.spit_rate : 16));
    int delay_ms = base_ms + next_jitter(cfg.spit_jitter_ms);
    if (delay_ms < 12) delay_ms = 12;

    if (!g_active_want || (now_ms - g_last_fire_ms >= (uint64_t)delay_ms)) {
        g_active_want = true;
        g_last_fire_ms = now_ms;
        fire_once(core_inst, self_pid);
        if (burst) {
            int rem = g_burst_rem.fetch_sub(1) - 1;
            if (rem <= 0) g_burst_rem.store(0);
        }
    }
}

} // namespace spit_mod
