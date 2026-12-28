#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <atomic>
#include <cstdlib>
#include <cstring>

namespace spit_mod {

namespace {
// Verified iOS 19.6.4 UnityFramework native signatures:
//   _UdpSend (0x1c3d178): int UdpSend(void* sceneMgr, uint16_t cmd, const uint8_t* data, uint32_t len, uint8_t flag)
//   SceneMgr::sendFeedCmd (0x1c41208): void sendFeedCmd(void* sceneMgr, uint32_t feedType)
//   _SendSceneCmd (0x27dd08): int SendSceneCmd(int p0, int p1, int p2, int p3)
using fn_udp_send_t       = int (*)(void*, uint16_t, const uint8_t*, uint32_t, uint8_t);
using fn_send_feed_cmd_t  = void (*)(void*, uint32_t);
using fn_send_scene_cmd_t = int (*)(int, int, int, int);

fn_udp_send_t       g_fn_udp_send = nullptr;
fn_send_feed_cmd_t  g_fn_send_feed_cmd = nullptr;
fn_send_scene_cmd_t g_fn_send_scene_cmd = nullptr;

il2cpp::Class*            g_cls_core = nullptr;
il2cpp::Class*            g_cls_udp = nullptr;
il2cpp::Class*            g_cls_net_upd = nullptr;
const il2cpp::MethodInfo* g_m_send_spiting = nullptr;
const il2cpp::MethodInfo* g_m_send_spiting_min = nullptr;
const il2cpp::MethodInfo* g_m_on_feed = nullptr;
const il2cpp::MethodInfo* g_m_send_spit = nullptr;

size_t g_off_last_spit = 0;       // lastSendSpiting
size_t g_off_last_spit_min = 0;   // lastSendSpitingMin
size_t g_off_spit_dt = 0;         // SpitingDeltaTime
size_t g_off_auto_spit = 0;       // AutoSpiting (bool)
size_t g_off_player_spit = 0;     // PlayerSpiting (bool)
size_t g_off_free_spit = 0;       // FreeTypeSpiting (bool)

void*    g_scene_mgr_cache = nullptr;
uint64_t g_last_probe_ms = 0;

std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_fire_ms = 0;
uint32_t              g_rng_state = 0x13579bdfu;
bool                  g_was_spit_flags_on = false;
const char*           g_mode_name = "NONE";

// Ironclad 4-point SceneMgr* validation verified from iOS 19.6.4 SceneMgr::SceneMgr (0x1c3e5e0):
//   [ptr + 0x000] = JeUdpClient* (valid readable heap pointer with readable vtable)
//   [ptr + 0x110] = 0x32aaaba7ULL (Darwin _PTHREAD_MUTEX_SIG_init #1)
//   [ptr + 0x228] = 0x32aaaba7ULL (Darwin _PTHREAD_MUTEX_SIG_init #2)
//   [ptr + 0x3e2] = atomic<uint8_t> is_connected == 1
bool is_connected_scene_mgr(void* p) {
    if (!il2cpp::is_readable_mem(p, 0x3f0)) return false;
    const uint8_t* base = reinterpret_cast<const uint8_t*>(p);
    uint64_t sig1 = 0, sig2 = 0;
    memcpy(&sig1, base + 0x110, sizeof(sig1));
    memcpy(&sig2, base + 0x228, sizeof(sig2));
    if (sig1 != 0x32aaaba7ULL || sig2 != 0x32aaaba7ULL) return false;
    if (base[0x3e2] != 1) return false;
    void* udp_cli = nullptr;
    memcpy(&udp_cli, base, sizeof(udp_cli));
    if (!il2cpp::is_readable_mem(udp_cli, 0x60)) return false;
    void* vtbl = nullptr;
    memcpy(&vtbl, udp_cli, sizeof(vtbl));
    return il2cpp::is_readable_mem(vtbl, 0x58);
}

void* resolve_scene_mgr(uint64_t now_ms, void* core_inst) {
    // 0. Highest-priority: official SceneMgr* captured directly from UdpConnect/UdpRecv/UdpSendOpt
    if (void* cap = il2cpp::get_captured_scene_mgr()) {
        if (is_connected_scene_mgr(cap)) {
            g_scene_mgr_cache = cap;
            return cap;
        }
    }
    if (g_scene_mgr_cache && is_connected_scene_mgr(g_scene_mgr_cache)) {
        return g_scene_mgr_cache;
    }
    g_scene_mgr_cache = nullptr;
    if (now_ms != 0 && now_ms - g_last_probe_ms < 500) return nullptr;
    g_last_probe_ms = now_ms;

    void* found = nullptr;
    // 1. Safe pointer-only scan on UnityNetwork.NetUdpClient with 4-point mutex-sig verification
    if (g_cls_udp) {
        found = il2cpp::find_static_native_ptr_field(g_cls_udp, is_connected_scene_mgr);
        if (!found) {
            if (void* udp_obj = il2cpp::get_singleton(g_cls_udp)) {
                found = il2cpp::find_native_ptr_field(udp_obj, is_connected_scene_mgr);
            }
        }
    }
    // 2. NetworkUpdater.instance -> NetUdpClient -> SceneMgr*
    if (!found && g_cls_net_upd) {
        if (void* net = il2cpp::get_singleton(g_cls_net_upd)) {
            if (g_cls_udp) {
                if (void* udp_obj = il2cpp::find_member_object_by_class(net, g_cls_udp)) {
                    found = il2cpp::find_native_ptr_field(udp_obj, is_connected_scene_mgr);
                }
            }
            if (!found) {
                found = il2cpp::find_native_ptr_field(net, is_connected_scene_mgr);
            }
        }
    }
    // 3. GameCoreCenter.instance -> NetUdpClient -> SceneMgr*
    if (!found && il2cpp::is_valid_ptr(core_inst)) {
        if (g_cls_udp) {
            if (void* udp_obj = il2cpp::find_member_object_by_class(core_inst, g_cls_udp)) {
                found = il2cpp::find_native_ptr_field(udp_obj, is_connected_scene_mgr);
            }
        }
        if (!found) {
            found = il2cpp::find_native_ptr_field(core_inst, is_connected_scene_mgr);
        }
    }
    g_scene_mgr_cache = found;
    return found;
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
    if (!g_fn_send_scene_cmd) {
        g_fn_send_scene_cmd = (fn_send_scene_cmd_t)il2cpp::resolve_uf_symbol("SendSceneCmd");
    }
    if (!g_cls_udp) {
        g_cls_udp = il2cpp::find_class("UnityNetwork", "NetUdpClient");
        if (!g_cls_udp) g_cls_udp = il2cpp::find_class("", "NetUdpClient");
    }
    if (!g_cls_net_upd) {
        g_cls_net_upd = il2cpp::find_class("", "NetworkUpdater");
    }
    if (!g_cls_core) {
        const auto& sym = cloud_upd::symbols();
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_m_send_spiting     = il2cpp::find_method(g_cls_core, "SendSpiting", 0);
            g_m_send_spiting_min = il2cpp::find_method(g_cls_core, "SendSpitingMin", 0);
            g_m_on_feed          = il2cpp::find_method(g_cls_core, "OnFeed", 0);
            g_m_send_spit        = il2cpp::find_method(g_cls_core, "SendSpit", 0);

            g_off_last_spit     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "lastSendSpiting"));
            g_off_last_spit_min = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "lastSendSpitingMin"));
            g_off_spit_dt       = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "SpitingDeltaTime"));
            g_off_auto_spit     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "AutoSpiting"));
            g_off_player_spit   = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "PlayerSpiting"));
            g_off_free_spit     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "FreeTypeSpiting"));

            if (g_m_send_spiting)            g_mode_name = "Spiting";
            else if (g_m_send_spiting_min)   g_mode_name = "SpitMin";
            else if (g_m_on_feed)            g_mode_name = "OnFeed";
            else if (g_off_player_spit || g_off_auto_spit) g_mode_name = "Flag";
            else if (g_m_send_spit)          g_mode_name = "SendSpit";
        }
    }
    if (strcmp(g_mode_name, "NONE") == 0 && (g_fn_udp_send || g_fn_send_feed_cmd)) {
        g_mode_name = "UdpReady";
    }
}

bool is_ready() {
    return g_fn_udp_send || g_fn_send_feed_cmd || g_m_send_spiting || g_m_send_spiting_min ||
           g_m_on_feed || g_m_send_spit || g_off_player_spit || g_off_auto_spit;
}

const char* mode_tag() { return g_mode_name; }
void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }
void fire_burst(int count) { if (count > 0) g_burst_rem.store(count); }
uint32_t sent_count() { return g_sent_count.load(); }

bool fire_once(void* core_inst, uint32_t self_pid) {
    if (self_pid == 0) return false;
    init_symbols();

    bool fired = false;

    // 1. Primary native path: _UdpSend(sceneMgr, 0x2f, {0x08, 0x02}, 2, 0)
    //    Bypasses _UdpSend's cmd==8 frequency ring-buffer check at 0x1c3d1a8.
    void* scene_mgr = resolve_scene_mgr(g_last_fire_ms, core_inst);
    if (scene_mgr) {
        if (g_fn_udp_send) {
            static const uint8_t kMsgFeed2[2] = { 0x08, 0x02 };
            int rc = g_fn_udp_send(scene_mgr, 0x2f, kMsgFeed2, 2, 0);
            if (rc >= 0) {
                g_mode_name = "Udp2F";
                fired = true;
            }
        }
        if (!fired && g_fn_send_feed_cmd) {
            g_fn_send_feed_cmd(scene_mgr, 2);
            g_mode_name = "FeedCmd";
            fired = true;
        }
    }

    // 2. Fallback: GameCoreCenter native IL2CPP spit methods + CD reset
    if (il2cpp::is_valid_ptr(core_inst)) {
        if (g_off_last_spit)     il2cpp::write_field<float>(core_inst, g_off_last_spit, 0.0f);
        if (g_off_last_spit_min) il2cpp::write_field<float>(core_inst, g_off_last_spit_min, 0.0f);

        if (!fired) {
            if (g_m_send_spiting) {
                il2cpp::runtime_invoke(g_m_send_spiting, core_inst, nullptr);
                g_mode_name = "Spiting";
                fired = true;
            } else if (g_m_send_spiting_min) {
                il2cpp::runtime_invoke(g_m_send_spiting_min, core_inst, nullptr);
                g_mode_name = "SpitMin";
                fired = true;
            } else if (g_m_on_feed) {
                il2cpp::runtime_invoke(g_m_on_feed, core_inst, nullptr);
                g_mode_name = "OnFeed";
                fired = true;
            } else if (g_m_send_spit) {
                il2cpp::runtime_invoke(g_m_send_spit, core_inst, nullptr);
                g_mode_name = "SendSpit";
                fired = true;
            }
        }
    }

    if (fired) g_sent_count.fetch_add(1);
    return fired;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    if (self_pid == 0) {
        g_scene_mgr_cache = nullptr;
    }
    const auto& cfg = bob_cfg::get();
    bool burst = (g_burst_rem.load() > 0);
    bool want = (g_holding.load() || cfg.spit_enabled || burst);

    // Keep GameCoreCenter native spit state flags synchronized while spitting
    if (il2cpp::is_valid_ptr(core_inst) && self_pid != 0) {
        if (want) {
            if (g_off_spit_dt) {
                float dt = (cfg.spit_ms > 10 ? cfg.spit_ms : 12) / 1000.0f;
                il2cpp::write_field<float>(core_inst, g_off_spit_dt, dt);
            }
            if (g_off_player_spit) il2cpp::write_field<uint8_t>(core_inst, g_off_player_spit, 1);
            if (g_off_auto_spit)   il2cpp::write_field<uint8_t>(core_inst, g_off_auto_spit, 1);
            if (g_off_free_spit)   il2cpp::write_field<uint8_t>(core_inst, g_off_free_spit, 1);
            g_was_spit_flags_on = true;
        } else if (g_was_spit_flags_on) {
            if (g_off_player_spit) il2cpp::write_field<uint8_t>(core_inst, g_off_player_spit, 0);
            if (g_off_auto_spit)   il2cpp::write_field<uint8_t>(core_inst, g_off_auto_spit, 0);
            if (g_off_free_spit)   il2cpp::write_field<uint8_t>(core_inst, g_off_free_spit, 0);
            g_was_spit_flags_on = false;
        }
    }

    if (!want) return;

    int base_ms = (cfg.spit_ms > 0) ? cfg.spit_ms : (1000 / (cfg.spit_rate > 0 ? cfg.spit_rate : 15));
    int delay_ms = base_ms + next_jitter(cfg.spit_jitter_ms);
    if (delay_ms < 12) delay_ms = 12;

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
