#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <atomic>

namespace spit_mod {

namespace {
// Verified from iOS UnityFramework _SendSceneCmd @ 0x27dd08 (ext=True):
// int SendSceneCmd(uint32_t userid, int cmd, int power, int way)
// Verified from libts_core_3.10.so @ 0x3bd060: cmd = 8, power = 0, way = 0
using fn_send_scene_cmd_t = int (*)(uint32_t, int, int, int);

fn_send_scene_cmd_t g_fn_send_scene_cmd = nullptr;
std::atomic<bool>     g_holding{false};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_fire_ms = 0;
} // namespace

void init_symbols() {
    if (!g_fn_send_scene_cmd) {
        g_fn_send_scene_cmd = (fn_send_scene_cmd_t)il2cpp::resolve_uf_symbol("SendSceneCmd");
    }
}

bool is_ready() { return g_fn_send_scene_cmd != nullptr; }
void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }
uint32_t sent_count() { return g_sent_count.load(); }

bool fire_once(uint32_t self_pid) {
    init_symbols();
    if (!g_fn_send_scene_cmd) return false;
    int cmd = cloud_upd::symbols().spit_cmd_id; // default 8
    g_fn_send_scene_cmd(self_pid, cmd, 0, 0);
    g_sent_count.fetch_add(1);
    return true;
}

void tick_frame(uint64_t now_ms, uint32_t self_pid) {
    const auto& cfg = bob_cfg::get();
    if (!g_holding.load() && !cfg.spit_enabled) return;

    int delay_ms = (cfg.spit_ms > 0) ? cfg.spit_ms : (1000 / (cfg.spit_rate > 0 ? cfg.spit_rate : 15));
    if (delay_ms < 12) delay_ms = 12;

    if (now_ms - g_last_fire_ms >= (uint64_t)delay_ms) {
        g_last_fire_ms = now_ms;
        fire_once(self_pid);
    }
}

} // namespace spit_mod
