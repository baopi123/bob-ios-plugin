#include "skin_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <cmath>

namespace skin_mod {

namespace {
il2cpp::Class*     g_cls_res = nullptr;
il2cpp::FieldInfo* g_f_disable_skin = nullptr;

il2cpp::Class*     g_cls_draw = nullptr;
il2cpp::FieldInfo* g_f_atime = nullptr;

il2cpp::Class*     g_cls_snay = nullptr;
il2cpp::FieldInfo* g_f_radius_ani = nullptr;

// Real-time local PlayerBase skin override & name scale (from verified TSBM1 table)
il2cpp::Class*     g_cls_core = nullptr;
size_t             g_off_ball_list = 0; // GameCoreCenter.BallUpdateList (List<ControlBase>)

il2cpp::Class*     g_cls_ctrl = nullptr;
size_t             g_off_ctrl_pid = 0;    // ControlBase.PlayerID (uint64)
size_t             g_off_ctrl_player = 0; // ControlBase.Player (PlayerBase*)

il2cpp::Class*     g_cls_ctrl_player = nullptr;
size_t             g_off_tname = 0;       // ControlPlayerBase.TName
const il2cpp::MethodInfo* g_m_set_icon = nullptr; // ControlPlayerBase.SetIcon()

il2cpp::Class*     g_cls_player = nullptr;
size_t             g_off_icon_id = 0;     // PlayerBase.IconID
size_t             g_off_morph_id = 0;    // PlayerBase.MorphKeySkinID
size_t             g_off_team_id = 0;     // PlayerBase.BallTeamKeySkinID

il2cpp::Class*     g_cls_name_scale = nullptr;
size_t             g_off_name_text = 0;   // TargetNameScale2.NameText

il2cpp::Class*     g_cls_lelable = nullptr;
size_t             g_off_self_tf = 0;     // LeLable.SelfTF

il2cpp::Class*     g_cls_tf = nullptr;
const il2cpp::MethodInfo* g_m_set_local_scale = nullptr;

bool  g_has_orig_atime = false;
float g_orig_atime = 0.0f;
bool  g_has_orig_snay = false;
float g_orig_snay = 0.0f;

int   g_last_applied_icon = -1;
int   g_last_applied_morph = -1;
int   g_last_applied_team = -1;
int   g_last_skinless = -1;
uint32_t g_frame_div = 0;

// IL2CPP List<T> layout on arm64: +0x10 = _items (Il2CppArray*), +0x18 = _size (int32)
// Il2CppArray<void*> layout on arm64: +0x18 = max_length, +0x20 = data[0]
void iterate_balls(void* core_inst, uint64_t self_pid64, bool do_skin, bool do_name_scale, float name_scale) {
    if (!core_inst || !g_off_ball_list) return;
    void* list_obj = nullptr;
    if (!il2cpp::read_field(core_inst, g_off_ball_list, list_obj) || !list_obj) return;

    void* items_arr = nullptr;
    int32_t count = 0;
    if (!il2cpp::read_field(list_obj, 0x10, items_arr) || !items_arr) return;
    if (!il2cpp::read_field(list_obj, 0x18, count) || count <= 0 || count > 512) return;

    const auto& cfg = bob_cfg::get();
    bool skin_changed = (cfg.custom_icon_id != g_last_applied_icon ||
                         cfg.custom_morph_id != g_last_applied_morph ||
                         cfg.custom_team_id != g_last_applied_team);

    for (int32_t i = 0; i < count; ++i) {
        void* ball = nullptr;
        if (!il2cpp::read_field(items_arr, 0x20 + (size_t)i * 8, ball) || !ball) continue;

        // 1. Real-time local PlayerBase skin override for own balls
        if (do_skin && g_off_ctrl_pid && g_off_ctrl_player && self_pid64 != 0) {
            uint64_t pid = 0;
            if (il2cpp::read_field(ball, g_off_ctrl_pid, pid) && pid == self_pid64) {
                void* player = nullptr;
                if (il2cpp::read_field(ball, g_off_ctrl_player, player) && player) {
                    if (cfg.custom_icon_id > 0 && g_off_icon_id) {
                        il2cpp::write_field<int32_t>(player, g_off_icon_id, cfg.custom_icon_id);
                    }
                    if (cfg.custom_morph_id > 0 && g_off_morph_id) {
                        il2cpp::write_field<int32_t>(player, g_off_morph_id, cfg.custom_morph_id);
                    }
                    if (cfg.custom_team_id > 0 && g_off_team_id) {
                        il2cpp::write_field<int32_t>(player, g_off_team_id, cfg.custom_team_id);
                    }
                    if (skin_changed && g_m_set_icon) {
                        il2cpp::runtime_invoke(g_m_set_icon, ball, nullptr);
                    }
                }
            }
        }

        // 2. Big-FOV ball name scale synchronization
        if (do_name_scale && g_off_tname && g_off_name_text && g_off_self_tf && g_m_set_local_scale) {
            void* tname = nullptr;
            void* ntext = nullptr;
            void* tf = nullptr;
            if (il2cpp::read_field(ball, g_off_tname, tname) && tname &&
                il2cpp::read_field(tname, g_off_name_text, ntext) && ntext &&
                il2cpp::read_field(ntext, g_off_self_tf, tf) && tf) {
                il2cpp::Vector3 sc = { name_scale, name_scale, 1.0f };
                void* args[1] = { &sc };
                il2cpp::runtime_invoke(g_m_set_local_scale, tf, args);
            }
        }
    }

    if (do_skin && skin_changed) {
        g_last_applied_icon  = cfg.custom_icon_id;
        g_last_applied_morph = cfg.custom_morph_id;
        g_last_applied_team  = cfg.custom_team_id;
    }
}
} // namespace

void init_symbols() {
    const auto& sym = cloud_upd::symbols();
    if (!g_cls_res) {
        g_cls_res = il2cpp::find_class("", sym.res_mgr_class.c_str());
        if (g_cls_res) g_f_disable_skin = il2cpp::find_field(g_cls_res, sym.disable_skin_field.c_str());
    }
    if (!g_cls_draw) {
        g_cls_draw = il2cpp::find_class("", "DrawCircle");
        if (g_cls_draw) g_f_atime = il2cpp::find_field(g_cls_draw, "ATime");
    }
    if (!g_cls_snay) {
        g_cls_snay = il2cpp::find_class("Config.ConfigObj", "SnayBallConfig");
        if (g_cls_snay) g_f_radius_ani = il2cpp::find_field(g_cls_snay, "radiusanitimeFen");
    }
    if (!g_cls_core) {
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) g_off_ball_list = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "BallUpdateList"));
    }
    if (!g_cls_ctrl) {
        g_cls_ctrl = il2cpp::find_class("", "ControlBase");
        if (g_cls_ctrl) {
            g_off_ctrl_pid    = il2cpp::get_field_offset(il2cpp::find_field(g_cls_ctrl, "PlayerID"));
            g_off_ctrl_player = il2cpp::get_field_offset(il2cpp::find_field(g_cls_ctrl, "Player"));
        }
    }
    if (!g_cls_ctrl_player) {
        g_cls_ctrl_player = il2cpp::find_class("", "ControlPlayerBase");
        if (g_cls_ctrl_player) {
            g_off_tname  = il2cpp::get_field_offset(il2cpp::find_field(g_cls_ctrl_player, "TName"));
            g_m_set_icon = il2cpp::find_method(g_cls_ctrl_player, "SetIcon", 0);
        }
    }
    if (!g_cls_player) {
        g_cls_player = il2cpp::find_class("", "PlayerBase");
        if (g_cls_player) {
            g_off_icon_id  = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "IconID"));
            g_off_morph_id = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "MorphKeySkinID"));
            g_off_team_id  = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "BallTeamKeySkinID"));
        }
    }
    if (!g_cls_name_scale) {
        g_cls_name_scale = il2cpp::find_class("", "TargetNameScale2");
        if (g_cls_name_scale) g_off_name_text = il2cpp::get_field_offset(il2cpp::find_field(g_cls_name_scale, "NameText"));
    }
    if (!g_cls_lelable) {
        g_cls_lelable = il2cpp::find_class("", "LeLable");
        if (g_cls_lelable) g_off_self_tf = il2cpp::get_field_offset(il2cpp::find_field(g_cls_lelable, "SelfTF"));
    }
    if (!g_cls_tf) {
        g_cls_tf = il2cpp::find_class("UnityEngine", "Transform");
        if (g_cls_tf) g_m_set_local_scale = il2cpp::find_method(g_cls_tf, "set_localScale", 1);
    }
}

bool is_ready() { return g_f_disable_skin != nullptr; }

void apply_skinless(bool enabled) {
    init_symbols();
    if (!g_f_disable_skin) return;
    int flag_int = enabled ? 1 : 0;
    if (flag_int == g_last_skinless) return;
    uint8_t flag = enabled ? 1 : 0;
    if (il2cpp::set_static_field_value(g_f_disable_skin, &flag)) {
        g_last_skinless = flag_int;
    }
}

void restore_default() {
    g_last_skinless = -1;
    apply_skinless(false);
    g_last_applied_icon = g_last_applied_morph = g_last_applied_team = -1;
    if (g_f_atime && g_has_orig_atime) {
        float v = g_orig_atime;
        il2cpp::set_static_field_value(g_f_atime, &v);
    }
    if (g_f_radius_ani && g_has_orig_snay) {
        float v = g_orig_snay;
        il2cpp::set_static_field_value(g_f_radius_ani, &v);
    }
}

void tick_apply(bool in_match, void* core_inst, uint64_t self_pid64) {
    const auto& cfg = bob_cfg::get();

    // 1. 去皮：支持「仅对局去皮（大厅保留皮肤好看，对局秒切去皮提帧）」
    bool want_skinless = cfg.skinless && (!cfg.skinless_in_match || in_match);
    apply_skinless(want_skinless);

    // 2. 合球动画时长
    if (g_f_atime) {
        if (!g_has_orig_atime && il2cpp::get_static_field_value(g_f_atime, &g_orig_atime) && g_orig_atime > 0.0f) {
            g_has_orig_atime = true;
        }
        if (cfg.merge_anim > 0.005f && cfg.merge_anim < 0.145f) {
            float v = cfg.merge_anim;
            il2cpp::set_static_field_value(g_f_atime, &v);
        } else if (g_has_orig_atime && cfg.merge_anim >= 0.145f) {
            float v = g_orig_atime;
            il2cpp::set_static_field_value(g_f_atime, &v);
        }
    }
    if (g_f_radius_ani) {
        if (!g_has_orig_snay && il2cpp::get_static_field_value(g_f_radius_ani, &g_orig_snay) && g_orig_snay > 0.0f) {
            g_has_orig_snay = true;
        }
        if (cfg.merge_anim > 0.005f && cfg.merge_anim < 0.145f) {
            float v = cfg.merge_anim;
            il2cpp::set_static_field_value(g_f_radius_ani, &v);
        } else if (g_has_orig_snay && cfg.merge_anim >= 0.145f) {
            float v = g_orig_snay;
            il2cpp::set_static_field_value(g_f_radius_ani, &v);
        }
    }

    // 3. 每 6 帧扫描一次球表执行「自身皮肤美化」与「大视野名字缩放」（零性能损耗）
    if (in_match && ((++g_frame_div % 6) == 0)) {
        bool do_skin = cfg.skin_override && !want_skinless &&
                       (cfg.custom_icon_id > 0 || cfg.custom_morph_id > 0 || cfg.custom_team_id > 0);
        bool do_name = (cfg.name_size > 1.02f || cfg.name_size < 0.98f);
        if (do_skin || do_name) {
            iterate_balls(core_inst, self_pid64, do_skin, do_name, cfg.name_size);
        }
    }
}

} // namespace skin_mod
