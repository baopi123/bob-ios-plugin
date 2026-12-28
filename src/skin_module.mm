#include "skin_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <atomic>

namespace skin_mod {

namespace {
il2cpp::Class*     g_cls_res = nullptr;
il2cpp::FieldInfo* g_f_disable_skin = nullptr;

il2cpp::Class*     g_cls_player = nullptr;
size_t             g_off_icon_id = 0;
size_t             g_off_morph_id = 0;
size_t             g_off_team_key_id = 0;

std::atomic<int32_t> g_icon_id{0};
std::atomic<int32_t> g_morph_id{0};
std::atomic<int32_t> g_team_key_id{0};
} // namespace

void init_symbols() {
    const auto& sym = cloud_upd::symbols();
    if (!g_cls_res) {
        g_cls_res = il2cpp::find_class("", sym.res_mgr_class.c_str());
        if (g_cls_res) {
            g_f_disable_skin = il2cpp::find_field(g_cls_res, sym.disable_skin_field.c_str());
        }
    }
    if (!g_cls_player) {
        g_cls_player = il2cpp::find_class("", "PlayerBase");
        if (g_cls_player) {
            g_off_icon_id     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "IconID"));
            g_off_morph_id    = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "MorphKeySkinID"));
            g_off_team_key_id = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "BallTeamKeySkinID"));
        }
    }
}

void apply_skinless(bool enabled) {
    init_symbols();
    if (!g_f_disable_skin) return;
    uint8_t flag = enabled ? 1 : 0;
    il2cpp::set_static_field_value(g_f_disable_skin, &flag);
}

void set_custom_skin_ids(int32_t icon_id, int32_t morph_id, int32_t team_key_id) {
    g_icon_id.store(icon_id);
    g_morph_id.store(morph_id);
    g_team_key_id.store(team_key_id);
}

void restore_default() {
    g_icon_id.store(0);
    g_morph_id.store(0);
    g_team_key_id.store(0);
    apply_skinless(false);
}

void tick_apply() {
    apply_skinless(bob_cfg::get().skinless);
}

} // namespace skin_mod
