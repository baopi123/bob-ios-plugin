#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <atomic>
#include <cstdlib>
#include <cstring>

namespace spit_mod {

namespace {
// Fallback C export: int SendSceneCmd(uint32_t userid, int cmd, int power, int way)
using fn_send_scene_cmd_t = int (*)(uint32_t, int, int, int);

fn_send_scene_cmd_t       g_fn_send_scene_cmd = nullptr;

// Native C# match spit path on GameCoreCenter (same UDP pipeline as SendDevide)
il2cpp::Class*            g_cls_core = nullptr;
const il2cpp::MethodInfo* g_m_send_spit_0 = nullptr;     // SendSpit() / SendSpiting() / SendSpitingMin()
const il2cpp::MethodInfo* g_m_send_spit_1 = nullptr;     // SendSpit(bool) / SendSpiting(bool)
size_t                    g_off_last_spit = 0;           // lastSendSpiting (float/double CD)
size_t                    g_off_last_spit_min = 0;       // lastSendSpitingMin
size_t                    g_off_spit_dt = 0;             // SpitingDeltaTime (float)
size_t                    g_off_auto_spit = 0;           // AutoSpiting (bool)
size_t                    g_off_player_spit = 0;         // PlayerSpiting (bool)

std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_fire_ms = 0;
uint32_t              g_rng_state = 0x13579bdfu;
bool                  g_was_auto_spit = false;
const char*           g_mode_name = "NONE";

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
    if (!g_fn_send_scene_cmd) {
        g_fn_send_scene_cmd = (fn_send_scene_cmd_t)il2cpp::resolve_uf_symbol("SendSceneCmd");
    }
    if (!g_cls_core) {
        const auto& sym = cloud_upd::symbols();
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            // Try 0-arg native match spit methods first
            static const char* kSpit0[] = { "SendSpit", "SendSpiting", "SendSpitingMin", "OnFeed", "Feed", "SendFeed" };
            for (const char* name : kSpit0) {
                g_m_send_spit_0 = il2cpp::find_method(g_cls_core, name, 0);
                if (g_m_send_spit_0) { g_mode_name = name; break; }
            }
            if (!g_m_send_spit_0) {
                static const char* kSpit1[] = { "SendSpit", "SendSpiting", "SendSpitingMin", "OnFeed" };
                for (const char* name : kSpit1) {
                    g_m_send_spit_1 = il2cpp::find_method(g_cls_core, name, 1);
                    if (g_m_send_spit_1) { g_mode_name = name; break; }
                }
            }
            g_off_last_spit     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "lastSendSpiting"));
            g_off_last_spit_min = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "lastSendSpitingMin"));
            g_off_spit_dt       = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "SpitingDeltaTime"));
            g_off_auto_spit     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "AutoSpiting"));
            g_off_player_spit   = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "PlayerSpiting"));
            if (!g_m_send_spit_0 && !g_m_send_spit_1) {
                if (g_off_auto_spit || g_off_player_spit) g_mode_name = "AutoSpit";
                else if (g_fn_send_scene_cmd) g_mode_name = "CMD";
            }
        }
    }
    if (strcmp(g_mode_name, "NONE") == 0 && g_fn_send_scene_cmd) {
        g_mode_name = "CMD";
    }
}

bool is_ready() { return g_m_send_spit_0 != nullptr || g_m_send_spit_1 != nullptr || g_off_auto_spit != 0 || g_off_player_spit != 0 || g_fn_send_scene_cmd != nullptr; }

const char* mode_tag() { return g_mode_name; }

void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }
void fire_burst(int count) { if (count > 0) g_burst_rem.store(count); }
uint32_t sent_count() { return g_sent_count.load(); }

bool fire_once(void* core_inst, uint32_t self_pid) {
    if (self_pid == 0) return false;
    init_symbols();

    // 1. Primary: invoke native GameCoreCenter C# spit method (works in all real online matches)
    if (il2cpp::is_valid_ptr(core_inst)) {
        // Clear internal spit cooldown timer so high-speed spit is never gated
        if (g_off_last_spit)     il2cpp::write_field<float>(core_inst, g_off_last_spit, 0.0f);
        if (g_off_last_spit_min) il2cpp::write_field<float>(core_inst, g_off_last_spit_min, 0.0f);
        if (g_m_send_spit_0) {
            il2cpp::runtime_invoke(g_m_send_spit_0, core_inst, nullptr);
            g_sent_count.fetch_add(1);
            return true;
        }
        if (g_m_send_spit_1) {
            uint8_t flag = 1;
            void* args[1] = { &flag };
            il2cpp::runtime_invoke(g_m_send_spit_1, core_inst, args);
            g_sent_count.fetch_add(1);
            return true;
        }
    }

    // 2. Fallback: direct C SendSceneCmd
    if (g_fn_send_scene_cmd) {
        int cmd = cloud_upd::symbols().spit_cmd_id; // default 8
        g_fn_send_scene_cmd(self_pid, cmd, 0, 0);
        g_sent_count.fetch_add(1);
        return true;
    }
    return false;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    const auto& cfg = bob_cfg::get();
    bool burst = (g_burst_rem.load() > 0);
    bool want = (g_holding.load() || cfg.spit_enabled || burst);

    // Sync native AutoSpiting / PlayerSpiting state flags on GameCoreCenter when holding/releasing
    if (il2cpp::is_valid_ptr(core_inst) && self_pid != 0) {
        if (want) {
            if (g_off_spit_dt) {
                float dt = (cfg.spit_ms > 10 ? cfg.spit_ms : 12) / 1000.0f;
                il2cpp::write_field<float>(core_inst, g_off_spit_dt, dt);
            }
            if (!g_m_send_spit_0 && !g_m_send_spit_1) {
                if (g_off_auto_spit)   il2cpp::write_field<uint8_t>(core_inst, g_off_auto_spit, 1);
                if (g_off_player_spit) il2cpp::write_field<uint8_t>(core_inst, g_off_player_spit, 1);
                g_was_auto_spit = true;
            }
        } else if (g_was_auto_spit) {
            if (g_off_auto_spit)   il2cpp::write_field<uint8_t>(core_inst, g_off_auto_spit, 0);
            if (g_off_player_spit) il2cpp::write_field<uint8_t>(core_inst, g_off_player_spit, 0);
            g_was_auto_spit = false;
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
