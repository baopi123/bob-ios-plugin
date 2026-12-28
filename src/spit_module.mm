#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <atomic>
#include <cstdlib>
#include <cstring>

namespace spit_mod {

namespace {
using fn_send_scene_cmd_t = int (*)(uint32_t, int, int, int);
fn_send_scene_cmd_t       g_fn_send_scene_cmd = nullptr;

il2cpp::Class*            g_cls_core = nullptr;
il2cpp::Class*            g_cls_udp = nullptr;
il2cpp::Class*            g_cls_net_upd = nullptr;
const il2cpp::MethodInfo* g_m_user_opt_1 = nullptr;
const il2cpp::MethodInfo* g_m_user_opt_2 = nullptr;
const il2cpp::MethodInfo* g_m_user_opt_0 = nullptr;
const il2cpp::MethodInfo* g_m_send_spiting = nullptr;
const il2cpp::MethodInfo* g_m_send_spiting_min = nullptr;
const il2cpp::MethodInfo* g_m_on_feed = nullptr;
const il2cpp::MethodInfo* g_m_send_spit = nullptr;

size_t                    g_off_last_spit = 0;       // lastSendSpiting
size_t                    g_off_last_spit_min = 0;   // lastSendSpitingMin
size_t                    g_off_spit_dt = 0;         // SpitingDeltaTime
size_t                    g_off_auto_spit = 0;       // AutoSpiting (bool)
size_t                    g_off_player_spit = 0;     // PlayerSpiting (bool)
size_t                    g_off_free_spit = 0;       // FreeTypeSpiting (bool)

void*                     g_udp_inst = nullptr;

void* resolve_udp_client(void* core_inst) {
    if (il2cpp::is_valid_ptr(g_udp_inst)) return g_udp_inst;
    if (!g_cls_udp) return nullptr;
    // 1. Direct singleton on NetUdpClient
    void* inst = il2cpp::get_singleton(g_cls_udp);
    if (il2cpp::is_valid_ptr(inst)) { g_udp_inst = inst; return g_udp_inst; }
    // 2. Member inside NetworkUpdater.instance
    if (g_cls_net_upd) {
        void* net = il2cpp::get_singleton(g_cls_net_upd);
        if (il2cpp::is_valid_ptr(net)) {
            inst = il2cpp::find_member_object_by_class(net, g_cls_udp);
            if (il2cpp::is_valid_ptr(inst)) { g_udp_inst = inst; return g_udp_inst; }
        }
    }
    // 3. Member inside GameCoreCenter.instance
    if (il2cpp::is_valid_ptr(core_inst)) {
        inst = il2cpp::find_member_object_by_class(core_inst, g_cls_udp);
        if (il2cpp::is_valid_ptr(inst)) { g_udp_inst = inst; return g_udp_inst; }
    }
    return nullptr;
}

std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_fire_ms = 0;
uint32_t              g_rng_state = 0x13579bdfu;
bool                  g_was_spit_flags_on = false;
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
    if (!g_cls_udp) {
        g_cls_udp = il2cpp::find_class("UnityNetwork", "NetUdpClient");
        if (!g_cls_udp) g_cls_udp = il2cpp::find_class("", "NetUdpClient");
        if (g_cls_udp) {
            g_m_user_opt_1 = il2cpp::find_method(g_cls_udp, "UserOpt", 1);
            g_m_user_opt_2 = il2cpp::find_method(g_cls_udp, "UserOpt", 2);
            g_m_user_opt_0 = il2cpp::find_method(g_cls_udp, "UserOpt", 0);
        }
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

            if (g_m_user_opt_1 || g_m_user_opt_2) g_mode_name = "UserOpt";
            else if (g_m_send_spiting)            g_mode_name = "Spiting";
            else if (g_m_send_spiting_min)        g_mode_name = "SpitMin";
            else if (g_m_on_feed)                 g_mode_name = "OnFeed";
            else if (g_off_player_spit || g_off_auto_spit) g_mode_name = "Flag+Spit";
            else if (g_m_send_spit)               g_mode_name = "SendSpit";
            else if (g_fn_send_scene_cmd)         g_mode_name = "CMD";
        }
    }
    if (strcmp(g_mode_name, "NONE") == 0 && g_fn_send_scene_cmd) {
        g_mode_name = "CMD";
    }
}

bool is_ready() {
    return g_m_send_spiting || g_m_send_spiting_min || g_m_on_feed || g_m_send_spit ||
           g_off_player_spit || g_off_auto_spit || g_fn_send_scene_cmd;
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

    // 1. Tianshu 1:1 path: UnityNetwork.NetUdpClient.UserOpt(2) (protobuf {0x08, 0x02} = Spit)
    if (g_m_user_opt_1 || g_m_user_opt_2) {
        void* udp = resolve_udp_client(core_inst);
        if (il2cpp::is_valid_ptr(udp)) {
            int32_t opt_spit = 2;
            int32_t zero = 0;
            if (g_m_user_opt_1) {
                void* params[1] = { &opt_spit };
                il2cpp::runtime_invoke(g_m_user_opt_1, udp, params);
                fired = true;
            } else if (g_m_user_opt_2) {
                void* params[2] = { &opt_spit, &zero };
                il2cpp::runtime_invoke(g_m_user_opt_2, udp, params);
                fired = true;
            }
        }
    }

    if (il2cpp::is_valid_ptr(core_inst)) {
        // Clear CD timers (write float 0.0f)
        if (g_off_last_spit)     il2cpp::write_field<float>(core_inst, g_off_last_spit, 0.0f);
        if (g_off_last_spit_min) il2cpp::write_field<float>(core_inst, g_off_last_spit_min, 0.0f);

        // 2. Prefer SendSpiting / SendSpitingMin / OnFeed over bare SendSpit
        if (!fired) {
            if (g_m_send_spiting) {
                il2cpp::runtime_invoke(g_m_send_spiting, core_inst, nullptr);
                fired = true;
            } else if (g_m_send_spiting_min) {
                il2cpp::runtime_invoke(g_m_send_spiting_min, core_inst, nullptr);
                fired = true;
            } else if (g_m_on_feed) {
                il2cpp::runtime_invoke(g_m_on_feed, core_inst, nullptr);
                fired = true;
            } else if (g_m_send_spit) {
                il2cpp::runtime_invoke(g_m_send_spit, core_inst, nullptr);
                fired = true;
            }
        }
    }

    // Co-trigger C SendSceneCmd as fallback when no SendSpiting/OnFeed exists
    if (!fired && g_fn_send_scene_cmd) {
        int cmd = cloud_upd::symbols().spit_cmd_id;
        g_fn_send_scene_cmd(self_pid, cmd, 0, 0);
        fired = true;
    }

    if (fired) g_sent_count.fetch_add(1);
    return fired;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    const auto& cfg = bob_cfg::get();
    bool burst = (g_burst_rem.load() > 0);
    bool want = (g_holding.load() || cfg.spit_enabled || burst);

    // ALWAYS drive GameCoreCenter native spit state flags (PlayerSpiting / AutoSpiting / SpitingDeltaTime)
    // so Unity's own match Update() ejects spores via the real UDP NetUdpClient.UserOpt pipeline!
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
