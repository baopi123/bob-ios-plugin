#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include "plugin_log.h"
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <cstring>

namespace spit_mod {

namespace {
// Verified iOS 19.6.4 UnityFramework native signatures:
//   _UdpSend (0x1c3d178): int UdpSend(void* sceneMgr, uint16_t cmd, const uint8_t* data, uint32_t len, uint8_t flag)
//   SceneMgr::sendFeedCmd (0x1c41208): void sendFeedCmd(void* sceneMgr, uint32_t feedType)
using fn_udp_send_t      = int (*)(void*, uint16_t, const uint8_t*, uint32_t, uint8_t);
using fn_send_feed_cmd_t = void (*)(void*, uint32_t);

struct CdField {
    size_t offset = 0;
    int    type_enum = -1; // 0x0d = double (8B), 0x0c = float (4B)
};

fn_udp_send_t      g_fn_udp_send = nullptr;
fn_send_feed_cmd_t g_fn_send_feed_cmd = nullptr;

il2cpp::Class*            g_cls_core = nullptr;
il2cpp::Class*            g_cls_net_udp = nullptr;
il2cpp::Class*            g_cls_room_sock = nullptr;
il2cpp::Class*            g_cls_net_mgr = nullptr;
il2cpp::Class*            g_cls_net_upd = nullptr;
il2cpp::Class*            g_cls_ui_net = nullptr;
size_t                    g_off_udp_ptr = 0;
il2cpp::FieldInfo*        g_f_inst_room = nullptr;

// Verified GameCoreCenter spit methods (StarCore 0x16a634..0x16a708 + iOS 19.6.4 runtime)
const il2cpp::MethodInfo* g_m_direct_spit = nullptr;  // SendSpit / PlayerSpiting / SendSpiting / OnFeed (0-arg)
const char*               g_direct_spit_tag = nullptr;
const il2cpp::MethodInfo* g_m_free_press = nullptr;   // FreeTypePress(bool/int)
int                       g_free_press_ptype = -1;
const il2cpp::MethodInfo* g_m_free_click = nullptr;   // FreeTypeClick(bool/int)
int                       g_free_click_ptype = -1;
const il2cpp::MethodInfo* g_m_auto_spiting = nullptr; // AutoSpiting() (0-arg, requires pressed state)

constexpr int kMaxCdFields = 8;
CdField g_cd_fields[kMaxCdFields];
int     g_cd_count = 0;
bool    g_logged_init = false;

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
bool                  g_was_clicked = false;
bool                  g_active_want = false;
int                   g_direct_exc_streak = 0;
bool                  g_direct_disabled = false;
int                   g_free_exc_streak = 0;
bool                  g_free_disabled = false;
int                   g_click_exc_streak = 0;
bool                  g_click_disabled = false;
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

bool str_icontains(const char* hay, const char* needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

void add_cd_field(size_t off, int ft) {
    if (g_cd_count >= kMaxCdFields || off < 0x20 || off >= 0x2000) return;
    if (ft != 0x0c && ft != 0x0d) return;
    for (int i = 0; i < g_cd_count; ++i) {
        if (g_cd_fields[i].offset == off) return;
    }
    g_cd_fields[g_cd_count++] = { off, ft };
}

void clear_spit_cd(void* core_inst) {
    if (g_cd_count <= 0 || !il2cpp::is_readable_mem(core_inst, 0x200)) return;
    for (int i = 0; i < g_cd_count; ++i) {
        if (g_cd_fields[i].type_enum == 0x0d) {
            il2cpp::write_field<double>(core_inst, g_cd_fields[i].offset, 0.0);
        } else if (g_cd_fields[i].type_enum == 0x0c) {
            il2cpp::write_field<float>(core_inst, g_cd_fields[i].offset, 0.0f);
        }
    }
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

void* extract_mgr_from_udp_client(void* cli) {
    if (!il2cpp::is_readable_mem(cli, 0x20)) return nullptr;
    if (g_off_udp_ptr >= 0x10 && g_off_udp_ptr < 0x1000 &&
        il2cpp::is_readable_mem(reinterpret_cast<const uint8_t*>(cli) + g_off_udp_ptr, 8)) {
        void* p = nullptr;
        if (il2cpp::read_field(cli, g_off_udp_ptr, p) && is_verified_scene_mgr(p)) {
            return p;
        }
    }
    return il2cpp::find_native_ptr_field(cli, is_verified_scene_mgr);
}

void* extract_mgr_from_room_owner(void* owner) {
    if (!il2cpp::is_readable_mem(owner, 0x20)) return nullptr;
    if (void* mgr = il2cpp::find_native_ptr_field(owner, is_verified_scene_mgr)) {
        return mgr;
    }
    if (g_cls_net_udp) {
        if (void* cli = il2cpp::find_member_object_by_class(owner, g_cls_net_udp)) {
            if (void* mgr = extract_mgr_from_udp_client(cli)) return mgr;
        }
    }
    if (g_cls_room_sock) {
        if (void* rs = il2cpp::find_member_object_by_class(owner, g_cls_room_sock)) {
            if (void* mgr = il2cpp::find_native_ptr_field(rs, is_verified_scene_mgr)) return mgr;
            if (g_cls_net_udp) {
                if (void* cli = il2cpp::find_member_object_by_class(rs, g_cls_net_udp)) {
                    if (void* mgr = extract_mgr_from_udp_client(cli)) return mgr;
                }
            }
        }
    }
    return nullptr;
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

    // 1. NetManager._instanceRoom -> RoomSocket -> NetUdpClient.UdpPtr (observed in live stack & StarCore 0x15904c/0x159ae8)
    if (g_f_inst_room && il2cpp::field_is_static(g_f_inst_room)) {
        void* room = nullptr;
        if (il2cpp::get_static_field_value(g_f_inst_room, &room) && il2cpp::is_readable_mem(room, 16)) {
            if (void* mgr = extract_mgr_from_room_owner(room)) {
                g_cached_mgr = mgr;
                g_mgr_probe_fails = 0;
                bob_log::logf("[spit] SceneMgr found via NetManager._instanceRoom: %p", mgr);
                return mgr;
            }
        }
    }

    // 2. NetworkUpdater / RoomSocket / NetUdpClient / UINetData existing singletons (field-only, 2-hop via RoomSocket)
    il2cpp::Class* owners[4] = { g_cls_net_upd, g_cls_room_sock, g_cls_net_udp, g_cls_ui_net };
    for (il2cpp::Class* oc : owners) {
        if (!oc) continue;
        if (void* inst = get_existing_singleton_field_only(oc)) {
            void* mgr = (oc == g_cls_net_udp) ? extract_mgr_from_udp_client(inst)
                                              : extract_mgr_from_room_owner(inst);
            if (mgr) {
                g_cached_mgr = mgr;
                g_mgr_probe_fails = 0;
                bob_log::logf("[spit] SceneMgr found via singleton: %p", mgr);
                return mgr;
            }
        }
    }

    // 3. GameCoreCenter member check
    if (valid_core(core_inst)) {
        if (void* mgr = extract_mgr_from_room_owner(core_inst)) {
            g_cached_mgr = mgr;
            g_mgr_probe_fails = 0;
            bob_log::logf("[spit] SceneMgr found via GameCoreCenter: %p", mgr);
            return mgr;
        }
    }
    g_mgr_probe_fails++;
    return nullptr;
}

bool call_bool_or_int_method(const il2cpp::MethodInfo* mi, int ptype, void* core_inst, bool val,
                             int& exc_streak, bool& disabled) {
    if (disabled || !mi || !valid_core(core_inst)) return false;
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

bool call_0arg_method(const il2cpp::MethodInfo* mi, void* core_inst, int& exc_streak, bool& disabled) {
    if (disabled || !mi || !valid_core(core_inst)) return false;
    void* target = il2cpp::method_is_static(mi) ? nullptr : core_inst;
    il2cpp::Object* exc = nullptr;
    il2cpp::runtime_invoke(mi, target, nullptr, &exc);
    if (exc != nullptr) {
        if (++exc_streak >= 3) disabled = true;
        return false;
    }
    exc_streak = 0;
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
    if (!g_fn_udp_send) {
        g_fn_udp_send = (fn_udp_send_t)il2cpp::resolve_uf_symbol("UdpSend");
    }
    if (!g_fn_send_feed_cmd) {
        g_fn_send_feed_cmd = (fn_send_feed_cmd_t)il2cpp::resolve_uf_symbol("SceneMgr_sendFeedCmd");
    }
    if (!g_cls_net_udp) {
        g_cls_net_udp = il2cpp::find_class("UnityNetwork", "NetUdpClient");
        if (g_cls_net_udp) {
            if (il2cpp::FieldInfo* fu = il2cpp::find_field(g_cls_net_udp, "UdpPtr")) {
                if (!il2cpp::field_is_static(fu)) {
                    g_off_udp_ptr = il2cpp::get_field_offset(fu);
                }
            }
        }
    }
    if (!g_cls_room_sock) {
        g_cls_room_sock = il2cpp::find_class("UnityNetwork", "RoomSocket");
    }
    if (!g_cls_net_mgr) {
        g_cls_net_mgr = il2cpp::find_class("", "NetManager");
        if (g_cls_net_mgr) {
            g_f_inst_room = il2cpp::find_field(g_cls_net_mgr, "_instanceRoom");
        }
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
            // 1. Direct single-shot 0-arg spit methods (StarCore 0x16a634 SendSpit)
            struct Cand0 { const char* name; const char* tag; };
            static const Cand0 kDirect0[] = {
                { "SendSpit",    "SendSpit"  },
                { "SendSpiting", "SendSpit0" },
                { "OnFeed",      "OnFeed"    },
            };
            for (const auto& c : kDirect0) {
                const il2cpp::MethodInfo* mi = il2cpp::find_method(g_cls_core, c.name, 0);
                if (mi && is_safe_primitive_ret(il2cpp::method_return_type(mi))) {
                    g_m_direct_spit = mi;
                    g_direct_spit_tag = c.tag;
                    break;
                }
            }

            // 2. Official button press / click methods (StarCore 0x16a6bc FreeTypePress / 0x16a6ec FreeTypeClick)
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

            // 3. AutoSpiting / PlayerSpiting (driven AFTER FreeTypePress(true) so pressed state is guaranteed active)
            if (const il2cpp::MethodInfo* ma = il2cpp::find_method(g_cls_core, "PlayerSpiting", 0)) {
                if (is_safe_primitive_ret(il2cpp::method_return_type(ma))) {
                    g_m_auto_spiting = ma;
                }
            }
            if (!g_m_auto_spiting) {
                if (const il2cpp::MethodInfo* ma = il2cpp::find_method(g_cls_core, "AutoSpiting", 0)) {
                    if (is_safe_primitive_ret(il2cpp::method_return_type(ma))) {
                        g_m_auto_spiting = ma;
                    }
                }
            }

            // 4. Verified non-static float/double spit cooldown fields (bounded to 256 fields)
            if (il2cpp::FieldInfo* f_cd = il2cpp::find_field(g_cls_core, "lastSendSpiting")) {
                if (!il2cpp::field_is_static(f_cd)) {
                    add_cd_field(il2cpp::get_field_offset(f_cd), il2cpp::field_type_enum(f_cd));
                }
            }
            void* iter = nullptr;
            int guard = 0;
            while (guard++ < 256) {
                il2cpp::FieldInfo* f = il2cpp::next_field(g_cls_core, &iter);
                if (!f) break;
                if (il2cpp::field_is_static(f)) continue;
                const char* fn = il2cpp::field_get_name(f);
                if (!fn) continue;
                int ft = il2cpp::field_type_enum(f);
                if ((ft == 0x0c || ft == 0x0d) &&
                    (str_icontains(fn, "spit") || str_icontains(fn, "feed")) &&
                    (str_icontains(fn, "last") || str_icontains(fn, "time") || str_icontains(fn, "cd") || str_icontains(fn, "delta")) &&
                    !str_icontains(fn, "max") && !str_icontains(fn, "total") && !str_icontains(fn, "count")) {
                    add_cd_field(il2cpp::get_field_offset(f), ft);
                }
            }

            if (g_m_direct_spit)       g_mode_name = g_direct_spit_tag;
            else if (g_m_free_press)   g_mode_name = "FreePulse";
            else if (g_m_free_click)   g_mode_name = "FreeClick";
            else if (g_m_auto_spiting) g_mode_name = "AutoSpit";

            if (!g_logged_init) {
                g_logged_init = true;
                bob_log::logf("[spit-init] direct=%s(%p) freePress=%p(pt=%d) freeClick=%p(pt=%d) auto=%p cd_cnt=%d cd0=0x%llx udpOff=0x%llx roomCls=%p roomFld=%p",
                              g_direct_spit_tag ? g_direct_spit_tag : "none", (const void*)g_m_direct_spit,
                              (const void*)g_m_free_press, g_free_press_ptype,
                              (const void*)g_m_free_click, g_free_click_ptype,
                              (const void*)g_m_auto_spiting, g_cd_count,
                              (unsigned long long)(g_cd_count > 0 ? g_cd_fields[0].offset : 0),
                              (unsigned long long)g_off_udp_ptr,
                              (const void*)g_cls_room_sock, (const void*)g_f_inst_room);
            }
        }
    }
}

bool is_ready() {
    return g_fn_send_feed_cmd != nullptr || g_fn_udp_send != nullptr ||
           g_m_direct_spit != nullptr || g_m_free_press != nullptr ||
           g_m_free_click != nullptr || g_m_auto_spiting != nullptr;
}

const char* mode_tag() { return g_mode_name; }
int cd_field_count()   { return g_cached_mgr ? 1 : g_cd_count; }
void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }
void fire_burst(int count) { if (count > 0) g_burst_rem.store(count); }
uint32_t sent_count() { return g_sent_count.load(); }

bool fire_once(void* core_inst, uint32_t self_pid) {
    if (self_pid == 0 || !il2cpp::is_valid_ptr(core_inst)) return false;
    init_symbols();

    bool fired = false;

    // 1. Primary: verified live SceneMgr* -> _UdpSend / sendFeedCmd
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

    // 2. C# pipeline (clear all verified spit cooldowns first)
    if (!fired && valid_core(core_inst) && il2cpp::is_readable_mem(core_inst, 0x200)) {
        clear_spit_cd(core_inst);

        // 2a. Direct single-shot 0-arg method (SendSpit / PlayerSpiting / SendSpiting / OnFeed)
        if (!g_direct_disabled && g_m_direct_spit) {
            if (call_0arg_method(g_m_direct_spit, core_inst, g_direct_exc_streak, g_direct_disabled)) {
                g_mode_name = g_direct_spit_tag;
                fired = true;
            }
        }

        // 2b. Official button edge pulse FreeTypePress(false->true), then drive AutoSpiting() while pressed=true
        if (!fired && !g_free_disabled && g_m_free_press) {
            if (g_was_pressed) {
                call_free_type_press(core_inst, false);
            }
            if (call_free_type_press(core_inst, true)) {
                g_was_pressed = true;
                if (!g_spit0_disabled && g_m_auto_spiting) {
                    clear_spit_cd(core_inst);
                    call_0arg_method(g_m_auto_spiting, core_inst, g_spit0_exc_streak, g_spit0_disabled);
                }
                g_mode_name = "FreePulse";
                fired = true;
            }
        }

        // 2c. Official click pulse FreeTypeClick(false->true)
        if (!fired && !g_click_disabled && g_m_free_click) {
            if (g_was_clicked) {
                call_free_type_click(core_inst, false);
            }
            if (call_free_type_click(core_inst, true)) {
                g_was_clicked = true;
                g_mode_name = "FreeClick";
                fired = true;
            }
        }

        // 2d. Last resort: AutoSpiting() alone (only if none of the above exist)
        if (!fired && !g_spit0_disabled && g_m_auto_spiting) {
            if (call_0arg_method(g_m_auto_spiting, core_inst, g_spit0_exc_streak, g_spit0_disabled)) {
                g_mode_name = "AutoSpit";
                fired = true;
            }
        }
    }

    if (fired) {
        uint32_t cnt = g_sent_count.fetch_add(1) + 1;
        if (cnt == 1 || (cnt % 50) == 0) {
            bob_log::logf("[spit] cnt=%u mode=%s mgr=%p cd_cnt=%d direct=%p free=%p auto=%p",
                          cnt, g_mode_name, g_cached_mgr, g_cd_count,
                          (const void*)g_m_direct_spit, (const void*)g_m_free_press,
                          (const void*)g_m_auto_spiting);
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
            if (valid_core(core_inst)) {
                if (g_was_pressed) {
                    call_free_type_press(core_inst, false);
                    g_was_pressed = false;
                }
                if (g_was_clicked) {
                    call_free_type_click(core_inst, false);
                    g_was_clicked = false;
                }
            } else {
                g_was_pressed = false;
                g_was_clicked = false;
            }
            g_active_want = false;
            return;
        }
        init_symbols();
        if (!g_cached_mgr) resolve_scene_mgr(now_ms, core_inst);
        if (g_cached_mgr && valid_core(core_inst)) {
            if (g_was_pressed) { call_free_type_press(core_inst, false); g_was_pressed = false; }
            if (g_was_clicked) { call_free_type_click(core_inst, false); g_was_clicked = false; }
        }
    } else {
        g_cached_mgr = nullptr;
        g_mgr_probe_fails = 0;
        g_was_pressed = false;
        g_was_clicked = false;
        g_active_want = false;
        return;
    }

    if (!want || self_pid == 0) return;

    int base_ms = (cfg.spit_ms > 0) ? cfg.spit_ms : (1000 / (cfg.spit_rate > 0 ? cfg.spit_rate : 16));
    int delay_ms = base_ms + next_jitter(cfg.spit_jitter_ms);
    if (delay_ms < 20) delay_ms = 20;

    // Immediate first shot on press/burst start, then exact delay_ms cadence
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
