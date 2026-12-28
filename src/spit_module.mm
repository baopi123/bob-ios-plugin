#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <atomic>
#include <unistd.h>

namespace spit_mod {

namespace {
std::atomic<bool> g_holding{false};
il2cpp::Class* g_cls_ext = nullptr;
const il2cpp::MethodInfo* g_m_send_cmd = nullptr;
} // namespace

void init_symbols() {
    if (!g_cls_ext) {
        const auto& sym = cloud_upd::symbols();
        g_cls_ext = il2cpp::find_class("", sym.ext_dll_class.c_str());
        if (g_cls_ext) {
            g_m_send_cmd = il2cpp::find_method(g_cls_ext, sym.send_scene_cmd_method.c_str(), 3);
        }
    }
}

void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }

void fire_once() {
    init_symbols();
    if (!g_m_send_cmd) return;
    const auto& sym = cloud_upd::symbols();
    int cmd   = sym.spit_cmd_id;
    int power = 1;
    int way   = 0;
    void* args[3] = { &cmd, &power, &way };
    il2cpp::runtime_invoke(g_m_send_cmd, nullptr, args);
}

void tick_step() {
    const auto& cfg = bob_cfg::get();
    if (!g_holding.load() && !cfg.spit_enabled) return;

    fire_once();
    int delay_ms = (cfg.spit_ms > 0) ? cfg.spit_ms : (1000 / (cfg.spit_rate > 0 ? cfg.spit_rate : 10));
    if (delay_ms < 10) delay_ms = 10;
    usleep(delay_ms * 1000);
}

} // namespace spit_mod
