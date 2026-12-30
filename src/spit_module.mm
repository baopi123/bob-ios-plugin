#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include "plugin_log.h"
#include <atomic>
#include <cstdlib>
#include <cstring>

namespace spit_mod {

namespace {
// Verified iOS 19.6.4 UnityFramework native signatures:
//   _UdpSend (0x1c3d178): int UdpSend(void* sceneMgr, uint16_t cmd, const uint8_t* data, uint32_t len, uint8_t flag)
//   SceneMgr::sendFeedCmd (0x1c41208): void sendFeedCmd(void* sceneMgr, uint32_t feedType)
using fn_udp_send_t      = int (*)(void*, uint16_t, const uint8_t*, uint32_t, uint8_t);
using fn_send_feed_cmd_t = void (*)(void*, uint32_t);

fn_udp_send_t      g_fn_udp_send = nullptr;
fn_send_feed_cmd_t g_fn_send_feed_cmd = nullptr;

il2cpp::Class*            g_cls_core = nullptr;
il2cpp::Class*            g_cls_net_udp = nullptr;
il2cpp::Class*            g_cls_net_upd = nullptr;
il2cpp::Class*            g_cls_ui_net = nullptr;
const il2cpp::MethodInfo* g_m_auto_spiting = nullptr;
const il2cpp::MethodInfo* g_m_free_press = nullptr;
int                       g_free_press_ptype = -1;
size_t                    g_off_last_spit = 0;
int                       g_type_last_spit = -1;

void*    g_cached_mgr = nullptr;
uint64_t g_last_mgr_probe_ms = 0;
int      g_mgr_probe_fails = 0;

std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_tick_ms = 0;
uint64_t              g_last_fire_ms = 0;
uint32_t              g_rng_state = 0x13579bdfu;
bool                  g_was_pressed = false;
int                   g_spit0_exc_streak = 0;
bool                  g_spit0_disabled = false;
const char*           g_mode_name = "NONE";

bool is_safe_primitive_ret(int rt) {
    return (rt == 0x01 || rt == 0x02 || rt == 0x08 || rt == 0x09 || rt == 0x0a || rt == 0x0b);
}

bool valid_core(void* core_inst) {
    if (!g_cls_core || !il2cpp::is_valid_ptr(core_inst)) return false;
    return il2cpp::is_instance_of(core_inst, g_cls_core);
}

// 6-point SceneMgr* verification (iOS 19.6.4 SceneMgr::SceneMgr @ 0x1c3e5e0..0x1c3e668):
//   [ptr + 0x110] == 0x32aaaba7ULL (Darwin _PTHREAD_MUTEX_SIG_init #1)
//   [ptr + 0x228] == 0x32aaaba7ULL (Darwin _PTHREAD_MUTEX_SIG_init #2)
//   [ptr + 0x2d0] == 0x32aaaba7ULL (Darwin _PTHREAD_MUTEX_SIG_init #3)
//   [ptr + 0x3e2] == 1             (is_connected atomic<uint8_t>)
//   [ptr + 0x000] -> JeUdpClient* with readable vtable
bool is_verified_scene_mgr(void* p) {
    if (!il2cpp::is_readable_mem(p, 0x3f0)) return false;
    const uint8_t* base = reinterpret_cast<const uint8_t*>(p);
    uint64_t sig1 = 0, sig2 = 0, sig3 = 0;
    memcpy(&sig1, base + 0x110, sizeof(sig1));
    memcpy(&sig2, base + 0x228, sizeof(sig2));
    memcpy(&sig3, base + 0x2d0, sizeof(sig3));
    if (sig1 != 0x32aaaba7ULL || sig2 != 0x32aaaba7ULL || sig3 != 0x32aaaba7ULL) return false;
    if (base[0x3e2] != 1) return false;
    void* udp_cli = nullptr;
    memcpy(&udp_cli, base, sizeof(udp_cli));
    if (!il2cpp::is_readable_mem(udp_cli, 0x60)) return false;
    void* vtbl = nullptr;
    memcpy(&vtbl, udp_cli, sizeof(vtbl));
    return il2cpp::is_readable_mem(vtbl, 0x58);
}

// Read static singleton field only (never invoke get_Instance() from CADisplayLink to avoid lock/re-init freezes)
void* get_existing_singleton_field_only(il2cpp::Class* klass) {
    if (!klass) return nullptr;
    il2cpp::FieldInfo* f = il2cpp::find_singleton_field(klass);
    if (!f || !il2cpp::field_is_static(f)) return nullptr;
    void* inst = nullptr;
    if (!il2cpp::get_static_field_value(f, &inst)) return nullptr;
    return il2cpp::is_readable_mem(inst, 16) ? inst : nullptr;
}

void* resolve_scene_mgr(uint64_t now_ms, void* core_inst) {
    if (g_cached_mgr && is_verified_scene_mgr(g_cached_mgr)) {
        return g_cached_mgr;
    }
    g_cached_mgr = nullptr;

    // 0. Fast path: already captured SceneMgr*
    if (void* cap = il2cpp::get_captured_scene_mgr()) {
        if (is_verified_scene_mgr(cap)) {
            g_cached_mgr = cap;
            g_mgr_probe_fails = 0;
            return cap;
        }
    }

    // Cap failed scans per match & throttle to >= 2000ms to prevent main-thread stalls
    if (g_mgr_probe_fails >= 3) return nullptr;
    if (now_ms > 0 && g_last_mgr_probe_ms > 0 && now_ms - g_last_mgr_probe_ms < 2000) return nullptr;
    g_last_mgr_probe_ms = now_ms;

    // 1. Existing NetUdpClient singleton (field-only, no get_Instance invoke, no blind static object tree walk)
    if (g_cls_net_udp) {
        if (void* net_inst = get_existing_singleton_field_only(g_cls_net_udp)) {
            if (void* mgr = il2cpp::find_native_ptr_field(net_inst, is_verified_scene_mgr)) {
                g_cached_mgr = mgr;
                g_mgr_probe_fails = 0;
                bob_log::logf("SceneMgr found via NetUdpClient singleton: %p", mgr);
                return mgr;
            }
        }
        if (valid_core(core_inst)) {
            if (void* cli = il2cpp::find_member_object_by_class(core_inst, g_cls_net_udp)) {
                if (void* mgr = il2cpp::find_native_ptr_field(cli, is_verified_scene_mgr)) {
                    g_cached_mgr = mgr;
                    g_mgr_probe_fails = 0;
                    return mgr;
                }
            }
        }
    }
    // 2. NetworkUpdater & UINetData existing singletons (field-only)
    il2cpp::Class* extra_owners[2] = { g_cls_net_upd, g_cls_ui_net };
    for (il2cpp::Class* oc : extra_owners) {
        if (!oc) continue;
        if (void* inst = get_existing_singleton_field_only(oc)) {
            if (void* mgr = il2cpp::find_native_ptr_field(inst, is_verified_scene_mgr)) {
                g_cached_mgr = mgr;
                g_mgr_probe_fails = 0;
                return mgr;
            }
            if (g_cls_net_udp) {
                if (void* cli = il2cpp::find_member_object_by_class(inst, g_cls_net_udp)) {
                    if (void* mgr = il2cpp::find_native_ptr_field(cli, is_verified_scene_mgr)) {
                        g_cached_mgr = mgr;
                        g_mgr_probe_fails = 0;
                        return mgr;
                    }
                }
            }
        }
    }
    // 3. Direct pointer-sized field check on GameCoreCenter
    if (valid_core(core_inst)) {
        if (void* mgr = il2cpp::find_native_ptr_field(core_inst, is_verified_scene_mgr)) {
            g_cached_mgr = mgr;
            g_mgr_probe_fails = 0;
            return mgr;
        }
    }
    g_mgr_probe_fails++;
    return nullptr;
}

bool call_free_type_press(void* core_inst, bool pressed) {
    if (!g_m_free_press || !valid_core(core_inst)) return false;
    void* target = il2cpp::method_is_static(g_m_free_press) ? nullptr : core_inst;
    il2cpp::Object* exc = nullptr;
    if (g_free_press_ptype == 0x02) {
        uint8_t b = pressed ? 1 : 0;
        void* args[1] = { &b };
        il2cpp::runtime_invoke(g_m_free_press, target, args, &exc);
        return (exc == nullptr);
    }
    if (g_free_press_ptype == 0x08) {
        int32_t v = pressed ? 1 : 0;
        void* args[1] = { &v };
        il2cpp::runtime_invoke(g_m_free_press, target, args, &exc);
        return (exc == nullptr);
    }
    return false;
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
    if (!g_fn_udp_send) {
        g_fn_udp_send = (fn_udp_send_t)il2cpp::resolve_uf_symbol("UdpSend");
    }
    if (!g_fn_send_feed_cmd) {
        g_fn_send_feed_cmd = (fn_send_feed_cmd_t)il2cpp::resolve_uf_symbol("SceneMgr_sendFeedCmd");
    }
    if (!g_cls_net_udp) {
        g_cls_net_udp = il2cpp::find_class("UnityNetwork", "NetUdpClient");
    }
    if (!g_cls_net_upd) {
        g_cls_net_upd = il2cpp::find_class("", "NetworkUpdater");
    }
    if (!g_cls_ui_net) {
        g_cls_ui_net = il2cpp::find_class("", "UINetData");
    }
    if (!g_cls_core) {
        const auto& sym = cloud_upd::symbols();
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            if (const il2cpp::MethodInfo* mi = il2cpp::find_method(g_cls_core, "FreeTypePress", 1)) {
                int pt = il2cpp::method_param_type(mi, 0);
                int rt = il2cpp::method_return_type(mi);
                if ((pt == 0x02 || pt == 0x08) && is_safe_primitive_ret(rt)) {
                    g_m_free_press = mi;
                    g_free_press_ptype = pt;
                }
            }
            if (const il2cpp::MethodInfo* ma = il2cpp::find_method(g_cls_core, "AutoSpiting", 0)) {
                if (is_safe_primitive_ret(il2cpp::method_return_type(ma))) {
                    g_m_auto_spiting = ma;
                }
            }
            if (il2cpp::FieldInfo* f_cd = il2cpp::find_field(g_cls_core, "lastSendSpiting")) {
                if (!il2cpp::field_is_static(f_cd)) {
                    size_t off = il2cpp::get_field_offset(f_cd);
                    int ft = il2cpp::field_type_enum(f_cd);
                    if (off >= 0x20 && off < 0x2000 && (ft == 0x0d || ft == 0x0c)) {
                        g_off_last_spit = off;
                        g_type_last_spit = ft;
                    }
                }
            }
            if (g_fn_send_feed_cmd || g_fn_udp_send) g_mode_name = "UdpFeed";
            else if (g_m_auto_spiting) g_mode_name = "AutoSpit";
            else if (g_m_free_press)   g_mode_name = "FreePress";
        }
    }
}

bool is_ready() {
    return g_fn_send_feed_cmd != nullptr || g_fn_udp_send != nullptr ||
           g_m_auto_spiting != nullptr || g_m_free_press != nullptr;
}

const char* mode_tag() { return g_mode_name; }
int cd_field_count()   { return g_cached_mgr ? 1 : 0; }
void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }
void fire_burst(int count) { if (count > 0) g_burst_rem.store(count); }
uint32_t sent_count() { return g_sent_count.load(); }

bool fire_once(void* core_inst, uint32_t self_pid) {
    if (self_pid == 0 || !il2cpp::is_valid_ptr(core_inst)) return false;
    init_symbols();

    bool fired = false;

    // 1. Primary: verified live SceneMgr* -> _UdpSend (uses caller-owned 2-byte buffer, avoids mutating SceneMgr member vector)
    void* mgr = resolve_scene_mgr(g_last_tick_ms, core_inst);
    if (mgr && is_verified_scene_mgr(mgr)) {
        if (g_fn_udp_send) {
            static const uint8_t kMsgFeed2[2] = { 0x08, 0x02 };
            if (g_fn_udp_send(mgr, 0x2f, kMsgFeed2, 2, 0) >= 0) {
                g_mode_name = "Udp2F";
                fired = true;
            }
        } else if (g_fn_send_feed_cmd) {
            g_fn_send_feed_cmd(mgr, 2);
            g_mode_name = "FeedCmd";
            fired = true;
        }
    }

    // 2. Fallback: clean C# AutoSpiting / FreeTypePress (verify readable GameCoreCenter >= 0x200 before invoke)
    if (!fired && valid_core(core_inst) && il2cpp::is_readable_mem(core_inst, 0x200)) {
        if (g_off_last_spit >= 0x20) {
            if (g_type_last_spit == 0x0d) il2cpp::write_field<double>(core_inst, g_off_last_spit, 0.0);
            else if (g_type_last_spit == 0x0c) il2cpp::write_field<float>(core_inst, g_off_last_spit, 0.0f);
        }
        if (!g_spit0_disabled && g_m_auto_spiting) {
            bool is_st = il2cpp::method_is_static(g_m_auto_spiting);
            void* target = is_st ? nullptr : core_inst;
            il2cpp::Object* exc = nullptr;
            il2cpp::runtime_invoke(g_m_auto_spiting, target, nullptr, &exc);
            if (exc == nullptr) {
                g_spit0_exc_streak = 0;
                g_mode_name = "AutoSpit";
                fired = true;
            } else if (++g_spit0_exc_streak >= 3) {
                g_spit0_disabled = true;
            }
        }
        if (!fired && g_m_free_press) {
            if (g_was_pressed) {
                call_free_type_press(core_inst, false);
            }
            fired = call_free_type_press(core_inst, true);
            if (fired) {
                g_was_pressed = true;
                g_mode_name = "FreePulse";
            }
        }
    }

    if (fired) {
        uint32_t cnt = g_sent_count.fetch_add(1) + 1;
        if (cnt == 1 || (cnt % 50) == 0) {
            bob_log::logf("[spit] cnt=%u mode=%s mgr=%p off_cd=0x%llx auto=%p free=%p",
                          cnt, g_mode_name, g_cached_mgr, (unsigned long long)g_off_last_spit,
                          (const void*)g_m_auto_spiting, (const void*)g_m_free_press);
        }
    }
    return fired;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    g_last_tick_ms = now_ms;
    const auto& cfg = bob_cfg::get();
    bool burst = (g_burst_rem.load() > 0);
    bool want = (g_holding.load() || cfg.spit_enabled || burst);

    if (self_pid != 0 && il2cpp::is_valid_ptr(core_inst)) {
        if (!want) {
            if (g_was_pressed && valid_core(core_inst)) {
                call_free_type_press(core_inst, false);
                g_was_pressed = false;
            }
            return;
        }
        init_symbols();
        if (!g_cached_mgr) resolve_scene_mgr(now_ms, core_inst);
        if (g_cached_mgr && g_was_pressed && valid_core(core_inst)) {
            call_free_type_press(core_inst, false);
            g_was_pressed = false;
        }
    } else {
        g_cached_mgr = nullptr;
        g_mgr_probe_fails = 0;
        g_was_pressed = false;
        return;
    }

    if (!want || self_pid == 0) return;

    int base_ms = (cfg.spit_ms > 0) ? cfg.spit_ms : (1000 / (cfg.spit_rate > 0 ? cfg.spit_rate : 16));
    int delay_ms = base_ms + next_jitter(cfg.spit_jitter_ms);
    if (delay_ms < 20) delay_ms = 20;

    if (now_ms - g_last_fire_ms >= (uint64_t)delay_ms) {
        g_last_fire_ms = now_ms;
        fire_once(core_inst, self_pid);
        if (burst) {
            int rem = g_burst_rem.load();
            if (rem > 0) g_burst_rem.store(rem - 1);
        }
    }
}

} // namespace spit_mod
