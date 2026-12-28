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
using fn_udp_send_t      = int (*)(void*, uint16_t, const uint8_t*, uint32_t, uint8_t);
using fn_send_feed_cmd_t = void (*)(void*, uint32_t);

fn_udp_send_t      g_fn_udp_send = nullptr;
fn_send_feed_cmd_t g_fn_send_feed_cmd = nullptr;

// Verified from live binary analysis (0x3ba8bc..0x3baa04):
//   GameCoreCenter.FreeTypePress(bool)  [1-arg method]
//   GameCoreCenter.AutoSpiting()        [0-arg method]
//   GameCoreCenter.lastSendSpiting      [float field]
il2cpp::Class*            g_cls_core = nullptr;
const il2cpp::MethodInfo* g_m_free_press = nullptr;
int                       g_free_press_ptype = -1;
const il2cpp::MethodInfo* g_m_auto_spiting = nullptr;
const il2cpp::MethodInfo* g_m_send_spiting = nullptr;
const il2cpp::MethodInfo* g_m_on_feed = nullptr;

size_t g_off_last_spit = 0;       // lastSendSpiting (float)
size_t g_off_last_spit_min = 0;   // lastSendSpitingMin (float)
size_t g_off_spit_dt = 0;         // SpitingDeltaTime (float)

std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_fire_ms = 0;
uint32_t              g_rng_state = 0x13579bdfu;
bool                  g_was_pressed = false;
const char*           g_mode_name = "NONE";

// Ironclad 4-point SceneMgr* check verified from iOS 19.6.4 SceneMgr::SceneMgr (0x1c3e5e0):
//   [ptr + 0x110] == 0x32aaaba7ULL (Darwin _PTHREAD_MUTEX_SIG_init #1)
//   [ptr + 0x228] == 0x32aaaba7ULL (Darwin _PTHREAD_MUTEX_SIG_init #2)
//   [ptr + 0x3e2] == 1             (is_connected atomic<uint8_t>)
//   [ptr + 0x000] -> JeUdpClient* with readable vtable
bool is_verified_scene_mgr(void* p) {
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

void call_free_type_press(void* core_inst, bool pressed) {
    if (!g_m_free_press || !il2cpp::is_valid_ptr(core_inst)) return;
    if (g_free_press_ptype == 0x02) { // System.Boolean
        uint8_t b = pressed ? 1 : 0;
        void* args[1] = { &b };
        il2cpp::runtime_invoke(g_m_free_press, core_inst, args);
    } else if (g_free_press_ptype == 0x08) { // System.Int32
        int32_t v = pressed ? 1 : 0;
        void* args[1] = { &v };
        il2cpp::runtime_invoke(g_m_free_press, core_inst, args);
    }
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
    if (!g_cls_core) {
        const auto& sym = cloud_upd::symbols();
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_m_free_press = il2cpp::find_method(g_cls_core, "FreeTypePress", 1);
            if (g_m_free_press) {
                g_free_press_ptype = il2cpp::method_param_type(g_m_free_press, 0);
            }
            g_m_auto_spiting = il2cpp::find_method(g_cls_core, "AutoSpiting", 0);
            g_m_send_spiting = il2cpp::find_method(g_cls_core, "SendSpiting", 0);
            g_m_on_feed      = il2cpp::find_method(g_cls_core, "OnFeed", 0);

            g_off_last_spit     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "lastSendSpiting"));
            g_off_last_spit_min = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "lastSendSpitingMin"));
            g_off_spit_dt       = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "SpitingDeltaTime"));

            if (g_m_auto_spiting)      g_mode_name = "AutoSpit";
            else if (g_m_free_press)   g_mode_name = "FreePress";
            else if (g_m_send_spiting) g_mode_name = "Spiting";
            else if (g_m_on_feed)      g_mode_name = "OnFeed";
        }
    }
}

bool is_ready() {
    return g_m_auto_spiting || g_m_free_press || g_m_send_spiting || g_m_on_feed || g_fn_udp_send;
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

    // 1. Official captured SceneMgr* only (zero blind scanning -> zero crash risk)
    void* cap_mgr = il2cpp::get_captured_scene_mgr();
    if (cap_mgr && is_verified_scene_mgr(cap_mgr)) {
        if (g_fn_udp_send) {
            static const uint8_t kMsgFeed2[2] = { 0x08, 0x02 };
            int rc = g_fn_udp_send(cap_mgr, 0x2f, kMsgFeed2, 2, 0);
            if (rc >= 0) {
                g_mode_name = "Udp2F";
                fired = true;
            }
        }
        if (!fired && g_fn_send_feed_cmd) {
            g_fn_send_feed_cmd(cap_mgr, 2);
            g_mode_name = "FeedCmd";
            fired = true;
        }
    }

    // 2. Official C# pipeline: clear lastSendSpiting CD + AutoSpiting() / FreeTypePress(true)
    if (!fired && il2cpp::is_valid_ptr(core_inst)) {
        if (g_off_last_spit)     il2cpp::write_field<float>(core_inst, g_off_last_spit, 0.0f);
        if (g_off_last_spit_min) il2cpp::write_field<float>(core_inst, g_off_last_spit_min, 0.0f);

        if (g_m_auto_spiting) {
            il2cpp::runtime_invoke(g_m_auto_spiting, core_inst, nullptr);
            g_mode_name = "AutoSpit";
            fired = true;
        } else if (g_m_send_spiting) {
            il2cpp::runtime_invoke(g_m_send_spiting, core_inst, nullptr);
            g_mode_name = "Spiting";
            fired = true;
        } else if (g_m_on_feed) {
            il2cpp::runtime_invoke(g_m_on_feed, core_inst, nullptr);
            g_mode_name = "OnFeed";
            fired = true;
        } else if (g_m_free_press) {
            call_free_type_press(core_inst, true);
            g_mode_name = "FreePress";
            fired = true;
        }
    }

    if (fired) g_sent_count.fetch_add(1);
    return fired;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    const auto& cfg = bob_cfg::get();
    bool burst = (g_burst_rem.load() > 0);
    bool want = (g_holding.load() || cfg.spit_enabled || burst);

    // Synchronize FreeTypePress(true/false) edge transitions so Unity's own input state stays clean
    if (il2cpp::is_valid_ptr(core_inst) && self_pid != 0) {
        if (want && !g_was_pressed) {
            if (g_off_spit_dt) {
                float dt = (cfg.spit_ms > 10 ? cfg.spit_ms : 12) / 1000.0f;
                il2cpp::write_field<float>(core_inst, g_off_spit_dt, dt);
            }
            call_free_type_press(core_inst, true);
            g_was_pressed = true;
        } else if (!want && g_was_pressed) {
            call_free_type_press(core_inst, false);
            g_was_pressed = false;
        }
    } else if (g_was_pressed) {
        g_was_pressed = false;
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
