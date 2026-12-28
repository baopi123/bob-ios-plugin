#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <atomic>
#include <cstdlib>

namespace spit_mod {

namespace {
// Verified from iOS UnityFramework _SendSceneCmd @ 0x27dd08 (ext=True):
// int SendSceneCmd(uint32_t userid, int cmd, int power, int way)
using fn_send_scene_cmd_t = int (*)(uint32_t, int, int, int);

fn_send_scene_cmd_t   g_fn_send_scene_cmd = nullptr;
std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_fire_ms = 0;
uint32_t              g_rng_state = 0x13579bdfu;

int next_jitter(int max_jitter) {
    if (max_jitter <= 0) return 0;
    // Fast xorshift32
    uint32_t x = g_rng_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    g_rng_state = x;
    int span = max_jitter * 2 + 1;
    return (int)(x % (uint32_t)span) - max_jitter;
}
} // namespace

void init_symbols() {
    if (!g_fn_send_scene_cmd) {
        g_fn_send_scene_cmd = (fn_send_scene_cmd_t)il2cpp::resolve_uf_symbol("SendSceneCmd");
    }
}

bool is_ready() { return g_fn_send_scene_cmd != nullptr; }
void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }
void fire_burst(int count) { if (count > 0) g_burst_rem.store(count); }
uint32_t sent_count() { return g_sent_count.load(); }

bool fire_once(uint32_t self_pid) {
    if (self_pid == 0) return false;
    init_symbols();
    if (!g_fn_send_scene_cmd) return false;
    int cmd = cloud_upd::symbols().spit_cmd_id; // default 8
    g_fn_send_scene_cmd(self_pid, cmd, 0, 0);
    g_sent_count.fetch_add(1);
    return true;
}

void tick_frame(uint64_t now_ms, uint32_t self_pid) {
    const auto& cfg = bob_cfg::get();
    bool burst = (g_burst_rem.load() > 0);
    if (!g_holding.load() && !cfg.spit_enabled && !burst) return;

    int base_ms = (cfg.spit_ms > 0) ? cfg.spit_ms : (1000 / (cfg.spit_rate > 0 ? cfg.spit_rate : 15));
    int delay_ms = base_ms + next_jitter(cfg.spit_jitter_ms);
    if (delay_ms < 12) delay_ms = 12;

    if (now_ms - g_last_fire_ms >= (uint64_t)delay_ms) {
        g_last_fire_ms = now_ms;
        fire_once(self_pid);
        if (burst) {
            int rem = g_burst_rem.load();
            if (rem > 0) g_burst_rem.store(rem - 1);
        }
    }
}

} // namespace spit_mod
