#include "skin_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <set>
#include <unordered_set>

namespace skin_mod {

namespace {
il2cpp::Class*            g_cls_res = nullptr;
il2cpp::FieldInfo*        g_f_res_inst = nullptr;
const il2cpp::MethodInfo* g_m_res_inst = nullptr;
il2cpp::FieldInfo*        g_f_disable_skin = nullptr;
bool                      g_disable_skin_is_static = true;
size_t                    g_off_disable_skin = 0;

il2cpp::Class*            g_cls_draw = nullptr;
il2cpp::FieldInfo*        g_f_atime = nullptr;
bool                      g_atime_is_static = true;
size_t                    g_off_atime = 0;

il2cpp::Class*            g_cls_snay = nullptr;
il2cpp::FieldInfo*        g_f_radius_ani = nullptr;

il2cpp::Class*            g_cls_core = nullptr;
size_t                    g_off_ball_list = 0; // GameCoreCenter.BallUpdateList

il2cpp::Class*            g_cls_ctrl = nullptr;
size_t                    g_off_ctrl_pid = 0;    // ControlBase.PlayerID (uint64)
size_t                    g_off_ctrl_player = 0; // ControlBase.Player (PlayerBase*)
size_t                    g_off_ctrl_dc = 0;     // ControlBase.SelfDC (DrawCircle*)

il2cpp::Class*            g_cls_ctrl_player = nullptr;
size_t                    g_off_tname = 0;       // ControlPlayerBase.TName
const il2cpp::MethodInfo* g_m_set_icon = nullptr; // ControlPlayerBase.SetIcon()

il2cpp::Class*            g_cls_player = nullptr;
size_t                    g_off_icon_id = 0;     // PlayerBase.IconID
size_t                    g_off_morph_id = 0;    // PlayerBase.MorphKeySkinID
size_t                    g_off_team_id = 0;     // PlayerBase.BallTeamKeySkinID
size_t                    g_off_baozi_list = 0;  // PlayerBase.BallBaoZiList
size_t                    g_off_key_list = 0;    // PlayerBase.BallKeySkinList
size_t                    g_off_peishi_list = 0; // PlayerBase.BallPeiShiIDList
size_t                    g_off_yinhen_list = 0; // PlayerBase.BallYinHenIDList
size_t                    g_off_wuqi_list = 0;   // PlayerBase.BallMoingWuQiList

il2cpp::Class*     g_cls_name_scale = nullptr;
size_t             g_off_name_text = 0;   // TargetNameScale2.NameText

il2cpp::Class*     g_cls_lelable = nullptr;
size_t             g_off_self_tf = 0;     // LeLable.SelfTF

il2cpp::Class*     g_cls_tf = nullptr;
const il2cpp::MethodInfo* g_m_set_local_scale = nullptr;

// ShopConfig catalog reflection
il2cpp::Class*     g_cls_shop_cfg = nullptr;
il2cpp::FieldInfo* g_f_equip_dict = nullptr;
il2cpp::Class*     g_cls_shop_base = nullptr;
size_t             g_off_shop_id = 0;
size_t             g_off_shop_type = 0;
size_t             g_off_shop_icon = 0;
const il2cpp::MethodInfo* g_m_shop_name = nullptr;

bool  g_has_orig_atime = false;
float g_orig_atime = 0.0f;
bool  g_has_orig_snay = false;
float g_orig_snay = 0.0f;

int   g_last_applied_icon = -1;
int   g_last_applied_morph = -1;
int   g_last_applied_team = -1;
int   g_last_skinless = -1;
bool  g_force_refresh_all = false;
bool  g_force_refresh_self = false;
bool  g_auto_preload_tried = false;
uint32_t g_frame_div = 0;

std::vector<SkinEntry> g_catalog;
int g_selected_equip_type = -1;

// Write ResManager.IsDisableGameSkin supporting both static and singleton-instance layouts
bool write_disable_skin_raw(bool enabled) {
    if (!g_f_disable_skin) return false;
    uint8_t flag = enabled ? 1 : 0;
    if (g_disable_skin_is_static) {
        return il2cpp::set_static_field_value(g_f_disable_skin, &flag);
    }
    void* res = nullptr;
    if (g_f_res_inst) il2cpp::get_static_field_value(g_f_res_inst, &res);
    if (!il2cpp::is_valid_ptr(res) && g_m_res_inst) res = il2cpp::runtime_invoke(g_m_res_inst, nullptr, nullptr);
    if (il2cpp::is_valid_ptr(res) && g_off_disable_skin) {
        return il2cpp::write_field<uint8_t>(res, g_off_disable_skin, flag);
    }
    return false;
}

// Helper: replace element [0] of a List<int32> if valid & non-empty
void overwrite_int_list_head(void* player, size_t list_off, int32_t new_id) {
    if (!il2cpp::is_valid_ptr(player) || !list_off || new_id <= 0) return;
    void* list_obj = nullptr;
    if (!il2cpp::read_field(player, list_off, list_obj) || !il2cpp::is_valid_ptr(list_obj)) return;
    void* items_arr = nullptr;
    int32_t cnt = 0;
    if (!il2cpp::read_field(list_obj, 0x10, items_arr) || !il2cpp::is_valid_ptr(items_arr)) return;
    if (!il2cpp::read_field(list_obj, 0x18, cnt) || cnt <= 0 || cnt > 64) return;
    il2cpp::write_field<int32_t>(items_arr, 0x20, new_id);
}

void iterate_balls(void* core_inst, uint64_t self_pid64, bool want_skinless, bool do_skin, bool do_name_scale, float name_scale, bool refresh_all_icons) {
    if (!il2cpp::is_valid_ptr(core_inst) || !g_off_ball_list) return;
    void* list_obj = nullptr;
    if (!il2cpp::read_field(core_inst, g_off_ball_list, list_obj) || !il2cpp::is_valid_ptr(list_obj)) return;

    void* items_arr = nullptr;
    int32_t count = 0;
    if (!il2cpp::read_field(list_obj, 0x10, items_arr) || !il2cpp::is_valid_ptr(items_arr)) return;
    if (!il2cpp::read_field(list_obj, 0x18, count) || count <= 0 || count > 512) return;

    const auto& cfg = bob_cfg::get();
    bool skin_changed = g_force_refresh_self || refresh_all_icons ||
                        (cfg.custom_icon_id != g_last_applied_icon ||
                         cfg.custom_morph_id != g_last_applied_morph ||
                         cfg.custom_team_id != g_last_applied_team);

    for (int32_t i = 0; i < count; ++i) {
        void* ball = nullptr;
        if (!il2cpp::read_field(items_arr, 0x20 + (size_t)i * 8, ball) || !il2cpp::is_valid_ptr(ball)) continue;

        uint64_t pid = 0;
        bool is_self = (g_off_ctrl_pid && self_pid64 != 0 &&
                        il2cpp::read_field(ball, g_off_ctrl_pid, pid) && pid == self_pid64);

        // Per-ball DrawCircle.ATime merge speed if ATime is an instance field
        if (!g_atime_is_static && g_off_ctrl_dc && g_off_atime && cfg.merge_anim > 0.005f && cfg.merge_anim < 0.145f) {
            void* dc = nullptr;
            if (il2cpp::read_field(ball, g_off_ctrl_dc, dc) && il2cpp::is_valid_ptr(dc)) {
                il2cpp::write_field<float>(dc, g_off_atime, cfg.merge_anim);
            }
        }

        // 0. Instant mid-match skinless refresh on other players (or all balls when self override is off)
        if (refresh_all_icons && g_m_set_icon && !(is_self && do_skin)) {
            il2cpp::runtime_invoke(g_m_set_icon, ball, nullptr);
        }

        // 1. Real-time local PlayerBase skin override for own balls
        //    Coexists with skinless: enemy balls stay solid/clean while YOUR ball keeps your chosen skin!
        if (do_skin && is_self && g_off_ctrl_player) {
            void* player = nullptr;
            if (il2cpp::read_field(ball, g_off_ctrl_player, player) && il2cpp::is_valid_ptr(player)) {
                if (cfg.custom_icon_id > 0 && g_off_icon_id) {
                    il2cpp::write_field<int32_t>(player, g_off_icon_id, cfg.custom_icon_id);
                    if (g_selected_equip_type == 2)      overwrite_int_list_head(player, g_off_baozi_list, cfg.custom_icon_id);
                    else if (g_selected_equip_type == 3) overwrite_int_list_head(player, g_off_yinhen_list, cfg.custom_icon_id);
                    else if (g_selected_equip_type == 5) overwrite_int_list_head(player, g_off_key_list, cfg.custom_icon_id);
                    else if (g_selected_equip_type == 7 || g_selected_equip_type == 8 || g_selected_equip_type == 9) {
                        overwrite_int_list_head(player, g_off_peishi_list, cfg.custom_icon_id);
                    } else if (g_selected_equip_type == 1 || g_selected_equip_type == 4 || g_selected_equip_type == 6) {
                        overwrite_int_list_head(player, g_off_wuqi_list, cfg.custom_icon_id);
                    }
                }
                if (cfg.custom_morph_id > 0 && g_off_morph_id) {
                    il2cpp::write_field<int32_t>(player, g_off_morph_id, cfg.custom_morph_id);
                }
                if (cfg.custom_team_id > 0 && g_off_team_id) {
                    il2cpp::write_field<int32_t>(player, g_off_team_id, cfg.custom_team_id);
                }
                if (skin_changed && g_m_set_icon) {
                    if (want_skinless) write_disable_skin_raw(false);
                    il2cpp::runtime_invoke(g_m_set_icon, ball, nullptr);
                    if (want_skinless) write_disable_skin_raw(true);
                }
            }
        }

        // 2. Big-FOV ball name scale synchronization
        if (do_name_scale && g_off_tname && g_off_name_text && g_off_self_tf && g_m_set_local_scale) {
            void* tname = nullptr;
            void* ntext = nullptr;
            void* tf = nullptr;
            if (il2cpp::read_field(ball, g_off_tname, tname) && il2cpp::is_valid_ptr(tname) &&
                il2cpp::read_field(tname, g_off_name_text, ntext) && il2cpp::is_valid_ptr(ntext) &&
                il2cpp::read_field(ntext, g_off_self_tf, tf) && il2cpp::is_valid_ptr(tf)) {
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
        g_force_refresh_self = false;
    }
}
} // namespace

void init_symbols() {
    const auto& sym = cloud_upd::symbols();
    if (!g_cls_res) {
        g_cls_res = il2cpp::find_class("", sym.res_mgr_class.c_str());
        if (g_cls_res) {
            g_f_res_inst     = il2cpp::find_singleton_field(g_cls_res);
            g_m_res_inst     = il2cpp::find_singleton_getter(g_cls_res);
            g_f_disable_skin = il2cpp::find_field(g_cls_res, sym.disable_skin_field.c_str());
            if (g_f_disable_skin) {
                g_disable_skin_is_static = il2cpp::field_is_static(g_f_disable_skin);
                g_off_disable_skin       = il2cpp::get_field_offset(g_f_disable_skin);
            }
        }
    }
    if (!g_cls_draw) {
        g_cls_draw = il2cpp::find_class("", "DrawCircle");
        if (g_cls_draw) {
            g_f_atime = il2cpp::find_field(g_cls_draw, "ATime");
            if (g_f_atime) {
                g_atime_is_static = il2cpp::field_is_static(g_f_atime);
                g_off_atime       = il2cpp::get_field_offset(g_f_atime);
            }
        }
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
            g_off_ctrl_dc     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_ctrl, "SelfDC"));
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
            g_off_icon_id     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "IconID"));
            g_off_morph_id    = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "MorphKeySkinID"));
            g_off_team_id     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "BallTeamKeySkinID"));
            g_off_baozi_list  = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "BallBaoZiList"));
            g_off_key_list    = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "BallKeySkinList"));
            g_off_peishi_list = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "BallPeiShiIDList"));
            g_off_yinhen_list = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "BallYinHenIDList"));
            g_off_wuqi_list   = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "BallMoingWuQiList"));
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
    if (!g_cls_shop_cfg) {
        g_cls_shop_cfg = il2cpp::find_class("Config.ConfigObj", "ShopConfig");
        if (g_cls_shop_cfg) {
            g_f_equip_dict = il2cpp::find_field(g_cls_shop_cfg, "EquipmentDictionary");
        }
    }
    if (!g_cls_shop_base) {
        g_cls_shop_base = il2cpp::find_class("Config.ConfigObj", "ShopBaseConfig");
        if (g_cls_shop_base) {
            g_off_shop_id   = il2cpp::get_field_offset(il2cpp::find_field(g_cls_shop_base, "Id"));
            g_off_shop_type = il2cpp::get_field_offset(il2cpp::find_field(g_cls_shop_base, "EquipType"));
            g_off_shop_icon = il2cpp::get_field_offset(il2cpp::find_field(g_cls_shop_base, "Icon"));
            g_m_shop_name   = il2cpp::find_method(g_cls_shop_base, "get_Name", 0);
        }
    }
}

bool is_ready() { return g_f_disable_skin != nullptr; }

void apply_skinless(bool enabled) {
    init_symbols();
    if (!g_f_disable_skin) return;
    int flag_int = enabled ? 1 : 0;
    if (flag_int == g_last_skinless) return;
    if (write_disable_skin_raw(enabled)) {
        g_last_skinless = flag_int;
        g_force_refresh_all = true;
    }
}

void restore_default() {
    g_last_skinless = -1;
    apply_skinless(false);
    g_last_applied_icon = g_last_applied_morph = g_last_applied_team = -1;
    g_selected_equip_type = -1;
    g_force_refresh_all = true;
    if (g_f_atime && g_atime_is_static && g_has_orig_atime) {
        float v = g_orig_atime;
        il2cpp::set_static_field_value(g_f_atime, &v);
    }
    if (g_f_radius_ani && g_has_orig_snay) {
        float v = g_orig_snay;
        il2cpp::set_static_field_value(g_f_radius_ani, &v);
    }
}

bool refresh_catalog() {
    init_symbols();
    if (!g_f_equip_dict || !g_cls_shop_base || !g_off_shop_id) return false;

    void* dict = nullptr;
    if (!il2cpp::get_static_field_value(g_f_equip_dict, &dict) || !il2cpp::is_valid_ptr(dict)) {
        return false;
    }

    il2cpp::Class* dict_cls = il2cpp::object_get_class(dict);
    if (!dict_cls) return false;

    il2cpp::FieldInfo* f_entries = il2cpp::find_field(dict_cls, "_entries");
    if (!f_entries) f_entries = il2cpp::find_field(dict_cls, "entries");
    il2cpp::FieldInfo* f_count = il2cpp::find_field(dict_cls, "_count");
    if (!f_count) f_count = il2cpp::find_field(dict_cls, "count");
    if (!f_entries || !f_count) return false;

    void* entries_arr = nullptr;
    int32_t count = 0;
    if (!il2cpp::read_field(dict, il2cpp::get_field_offset(f_entries), entries_arr) || !il2cpp::is_valid_ptr(entries_arr)) {
        return false;
    }
    if (!il2cpp::read_field(dict, il2cpp::get_field_offset(f_count), count) || count <= 0) {
        return false;
    }

    uint32_t arr_len = 0;
    if (!il2cpp::read_field(entries_arr, 0x18, arr_len) || arr_len == 0) return false;
    uint32_t limit = (uint32_t)count < arr_len ? (uint32_t)count : arr_len;
    if (limit > 15000) limit = 15000;

    // Auto-detect Entry struct stride & value pointer offset using runtime class verification
    struct Layout { size_t stride; size_t val_off; };
    static const Layout kLayouts[] = {
        {24, 16}, // Dictionary<int32, ref>: hash(4), next(4), key(4), pad(4), val(8)
        {32, 24}, // Dictionary<int64/ref, ref>: hash(4), next(4), pad/key(16), val(8)
        {24, 8},
        {16, 8},
    };
    size_t best_stride = 0, best_val_off = 0;
    uint32_t probe_n = limit < 40 ? limit : 40;
    for (const auto& lay : kLayouts) {
        int hits = 0;
        for (uint32_t i = 0; i < probe_n; ++i) {
            void* val = nullptr;
            if (il2cpp::read_field(entries_arr, 0x20 + (size_t)i * lay.stride + lay.val_off, val) &&
                il2cpp::is_valid_ptr(val)) {
                il2cpp::Class* vc = il2cpp::object_get_class(val);
                if (vc && (vc == g_cls_shop_base || il2cpp::class_get_parent(vc) == g_cls_shop_base)) {
                    hits++;
                    if (hits >= 3) break;
                }
            }
        }
        if (hits >= 3) {
            best_stride = lay.stride;
            best_val_off = lay.val_off;
            break;
        }
    }
    if (best_stride == 0) return false;

    std::vector<SkinEntry> loaded;
    std::unordered_set<int> seen_ids;
    loaded.reserve(limit < 2048 ? limit : 2048);

    for (uint32_t i = 0; i < limit; ++i) {
        int32_t hash_code = -1;
        if (!il2cpp::read_field(entries_arr, 0x20 + (size_t)i * best_stride, hash_code) || hash_code < 0) {
            continue;
        }
        void* val = nullptr;
        if (!il2cpp::read_field(entries_arr, 0x20 + (size_t)i * best_stride + best_val_off, val) || !il2cpp::is_valid_ptr(val)) {
            continue;
        }
        il2cpp::Class* vc = il2cpp::object_get_class(val);
        if (!vc || (vc != g_cls_shop_base && il2cpp::class_get_parent(vc) != g_cls_shop_base)) {
            continue;
        }
        int32_t sid = 0;
        int32_t etype = 0;
        if (!il2cpp::read_field(val, g_off_shop_id, sid) || sid <= 0) continue;
        if (seen_ids.count(sid)) continue;
        if (g_off_shop_type) il2cpp::read_field(val, g_off_shop_type, etype);

        // 严格过滤非皮肤道具（config.unity3d 实证：0=宝箱、1=材料道具、>=15=钥匙/礼包/头像框/气泡/彩豆人）
        if (etype < 2 || etype > 14) continue;

        // 二次按 Icon 前缀过滤任何混入的道具/宝箱/头像框
        if (g_off_shop_icon) {
            void* icon_obj = nullptr;
            if (il2cpp::read_field(val, g_off_shop_icon, icon_obj) && il2cpp::is_valid_ptr(icon_obj)) {
                std::string icon_str = il2cpp::read_string(icon_obj);
                if (icon_str.rfind("daoju_", 0) == 0 ||
                    icon_str.rfind("chests_", 0) == 0 ||
                    icon_str.rfind("VIPkuang_", 0) == 0 ||
                    icon_str.rfind("dazhuanpan_", 0) == 0 ||
                    icon_str.rfind("touxiang_", 0) == 0 ||
                    icon_str.rfind("Map_", 0) == 0) {
                    continue;
                }
            }
        }

        std::string sname;
        if (g_m_shop_name) {
            void* str_obj = il2cpp::runtime_invoke(g_m_shop_name, val, nullptr);
            if (str_obj) sname = il2cpp::read_string(str_obj);
        }
        if (sname.empty()) continue;

        seen_ids.insert(sid);
        loaded.push_back({sid, etype, std::move(sname)});
    }

    if (loaded.empty()) return false;
    std::sort(loaded.begin(), loaded.end(), [](const SkinEntry& a, const SkinEntry& b) {
        if (a.equip_type != b.equip_type) return a.equip_type < b.equip_type;
        return a.id < b.id;
    });
    g_catalog = std::move(loaded);
    return true;
}

const std::vector<SkinEntry>& get_catalog() { return g_catalog; }

std::vector<int> get_categories() {
    std::set<int> cats;
    for (const auto& e : g_catalog) cats.insert(e.equip_type);
    return std::vector<int>(cats.begin(), cats.end());
}

std::string category_name(int equip_type) {
    switch (equip_type) {
        case 2:  return "光环";
        case 3:  return "孢子";
        case 4:  return "圣衣";
        case 5:  return "炫光";
        case 6:  return "残影";
        case 7:  return "头饰";
        case 8:  return "腰饰";
        case 9:  return "穿戴";
        case 10: return "吞噬";
        case 11: return "关键词";
        case 12: return "多形态";
        case 13: return "团战皮肤";
        case 14: return "特效皮肤";
        default: return "皮肤" + std::to_string(equip_type);
    }
}

void select_skin(int id, int equip_type) {
    auto& cfg = bob_cfg::get();
    // 保留用户的去皮设置（去皮敌方 + 美化自身完美共存！）
    cfg.skin_override = true;
    g_selected_equip_type = equip_type;
    cfg.custom_icon_id = id;
    if (equip_type == 12) {
        cfg.custom_morph_id = id;
    } else if (equip_type == 11) {
        cfg.custom_team_id = id;
    }
    g_force_refresh_self = true;
    bob_cfg::save();
}

static std::vector<int> parse_fav_ids() {
    std::vector<int> out;
    const std::string& s = bob_cfg::get().fav_skins;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t comma = s.find(',', pos);
        std::string tok = (comma == std::string::npos) ? s.substr(pos) : s.substr(pos, comma - pos);
        int id = atoi(tok.c_str());
        if (id > 0) out.push_back(id);
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    return out;
}

bool is_favorite(int id) {
    if (id <= 0) return false;
    for (int f : parse_fav_ids()) {
        if (f == id) return true;
    }
    return false;
}

void toggle_favorite(int id) {
    if (id <= 0) return;
    auto ids = parse_fav_ids();
    auto it = std::find(ids.begin(), ids.end(), id);
    if (it != ids.end()) {
        ids.erase(it);
    } else {
        ids.insert(ids.begin(), id);
        if (ids.size() > 32) ids.resize(32);
    }
    std::string joined;
    for (size_t i = 0; i < ids.size(); ++i) {
        if (i > 0) joined.push_back(',');
        joined += std::to_string(ids[i]);
    }
    bob_cfg::get().fav_skins = joined;
    bob_cfg::save();
}

bool pick_random_skin(int cat_filter, SkinEntry* out_picked) {
    if (g_catalog.empty()) refresh_catalog();
    std::vector<const SkinEntry*> pool;
    for (const auto& e : g_catalog) {
        if (cat_filter == -2) {
            if (!is_favorite(e.id)) continue;
        } else if (cat_filter >= 0 && e.equip_type != cat_filter) {
            continue;
        }
        pool.push_back(&e);
    }
    if (pool.empty()) return false;
    static uint32_t rng = 0x2468ace1u;
    rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
    const SkinEntry* picked = pool[rng % pool.size()];
    select_skin(picked->id, picked->equip_type);
    if (out_picked) *out_picked = *picked;
    return true;
}

void tick_apply(bool in_match, void* core_inst, uint64_t self_pid64) {
    // 进入游戏就绪后静默预载皮肤库一次，点开皮肤列表零等待
    if (!g_auto_preload_tried && g_f_equip_dict && ((g_frame_div & 0x3f) == 0)) {
        if (refresh_catalog()) {
            g_auto_preload_tried = true;
        }
    }
    const auto& cfg = bob_cfg::get();

    // 1. 去皮（支持静态/实例双布局 + 敌方去皮与自身美化共存）
    bool want_skinless = cfg.skinless && (!cfg.skinless_in_match || in_match);
    apply_skinless(want_skinless);

    // 2. 合球动画时长（静态字段直接写；实例字段在 iterate_balls 里逐球写）
    if (g_f_atime && g_atime_is_static) {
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

    // 3. 球表刷新：去皮切换/选新皮肤立刻触发，其余每 6 帧扫描一次
    bool need_now = g_force_refresh_all || g_force_refresh_self;
    if (in_match && (need_now || ((++g_frame_div % 6) == 0))) {
        bool do_skin = cfg.skin_override &&
                       (cfg.custom_icon_id > 0 || cfg.custom_morph_id > 0 || cfg.custom_team_id > 0);
        bool do_name = (cfg.name_size > 1.02f || cfg.name_size < 0.98f);
        bool do_inst_atime = (!g_atime_is_static && g_off_ctrl_dc && g_off_atime && cfg.merge_anim < 0.145f);
        if (g_force_refresh_all || do_skin || do_name || do_inst_atime) {
            bool refresh_all = g_force_refresh_all;
            g_force_refresh_all = false;
            iterate_balls(core_inst, self_pid64, want_skinless, do_skin, do_name, cfg.name_size, refresh_all);
        }
    }
}

} // namespace skin_mod
