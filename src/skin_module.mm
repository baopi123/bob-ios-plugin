#include "skin_module.h"
#include "builtin_fx_catalog.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <set>
#include <unordered_map>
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
size_t                    g_off_cur_score = 0;   // DrawCircle.curScore (float)

il2cpp::Class*            g_cls_core = nullptr;
size_t                    g_off_ball_list = 0; // GameCoreCenter.BallUpdateList

il2cpp::Class*            g_cls_ctrl = nullptr;
size_t                    g_off_ctrl_pid = 0;    // ControlBase.PlayerID (uint64)
size_t                    g_off_ctrl_player = 0; // ControlBase.Player (PlayerBase*)
size_t                    g_off_ctrl_dc = 0;     // ControlBase.SelfDC (DrawCircle*)
size_t                    g_off_ctrl_pos = 0;    // ControlBase.CurPos (Vector3)

il2cpp::Class*            g_cls_ctrl_player = nullptr;
size_t                    g_off_tname = 0;       // ControlPlayerBase.TName
const il2cpp::MethodInfo* g_m_set_icon = nullptr; // ControlPlayerBase.SetIcon()

il2cpp::Class*            g_cls_player = nullptr;
size_t                    g_off_player_name = 0; // PlayerBase.Name (string)
size_t                    g_off_player_ori  = 0; // PlayerBase.OriName (string)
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

// ShopConfig & RareSkinConfig catalog reflection
il2cpp::Class*            g_cls_shop_cfg = nullptr;
il2cpp::FieldInfo*        g_f_equip_dict = nullptr;
const il2cpp::MethodInfo* g_m_get_sounds = nullptr; // ShopConfig.get_sounds() -> int32
il2cpp::Class*            g_cls_shop_base = nullptr;
size_t                    g_off_shop_id = 0;
size_t                    g_off_shop_type = 0;
size_t                    g_off_shop_icon = 0;
const il2cpp::MethodInfo* g_m_shop_name = nullptr;

// RareSkinConfig (Arrow FX) & ControlPlayer arrow refresh
il2cpp::Class*            g_cls_rare_skin = nullptr;
il2cpp::FieldInfo*        g_f_rare_dict = nullptr;
size_t                    g_off_rare_id = 0;
size_t                    g_off_rare_arrow = 0;     // RareSkinConfig.ballArrowFx
il2cpp::Class*            g_cls_ctrl_pl = nullptr;  // ControlPlayer
size_t                    g_off_cur_arrow = 0;      // ControlPlayer.curBallArrowFx
const il2cpp::MethodInfo* g_m_reshow_arrow = nullptr; // ControlPlayer.ReShowArrow(bool)

// Audio pack switch (GameCoreCenter.GetAudioGroup)
const il2cpp::MethodInfo* g_m_get_audio_group = nullptr;

int   g_last_applied_icon = -1;
int   g_last_applied_morph = -1;
int   g_last_applied_team = -1;
int   g_last_applied_audio = -1;
std::string g_last_applied_arrow;
std::unordered_set<void*> g_arrow_applied_balls;
std::unordered_set<void*> g_skinless_applied_balls;
int   g_last_skinless = -1;
bool  g_force_refresh_all = false;
bool  g_force_refresh_self = false;
bool  g_auto_preload_tried = false;
uint32_t g_frame_div = 0;
uint32_t g_preload_div = 0;

std::vector<SkinEntry> g_catalog;
int g_selected_equip_type = -1;

// Live rank state (name_rank on balls) & fast self dynamic metrics (for breathing FOV)
std::unordered_map<uint64_t, std::string> g_orig_names;
std::unordered_map<uint64_t, int> g_applied_ranks;
bool g_was_rank_on = false;
float g_self_score_live = 0.0f;
float g_self_max_ball_live = 0.0f;
float g_self_spread_live = 0.0f;
int   g_self_balls_live = 0;

// 极速零分配自身采样（每 4 帧执行，<5us，驱动高刷分身动态呼吸视野零延迟跟手）
void sample_self_metrics_fast(void* core_inst, uint64_t self_pid64) {
    if (self_pid64 == 0 || !il2cpp::is_valid_ptr(core_inst) || !g_off_ball_list || !g_off_ctrl_pid) return;
    void* list_obj = nullptr;
    if (!il2cpp::read_field(core_inst, g_off_ball_list, list_obj) || !il2cpp::is_valid_ptr(list_obj)) return;
    void* items_arr = nullptr;
    int32_t count = 0;
    if (!il2cpp::read_field(list_obj, 0x10, items_arr) || !il2cpp::is_valid_ptr(items_arr)) return;
    if (!il2cpp::read_field(list_obj, 0x18, count) || count <= 0 || count > 512) return;

    float score_sum = 0.0f, max_ball = 0.0f;
    float min_x = 1e9f, max_x = -1e9f, min_y = 1e9f, max_y = -1e9f;
    int balls = 0, pos_cnt = 0;

    for (int32_t i = 0; i < count; ++i) {
        void* ball = nullptr;
        if (!il2cpp::read_field(items_arr, 0x20 + (size_t)i * 8, ball) || !il2cpp::is_valid_ptr(ball)) continue;
        uint64_t pid = 0;
        if (!il2cpp::read_field(ball, g_off_ctrl_pid, pid) || pid != self_pid64) continue;
        balls++;
        if (g_off_ctrl_dc && g_off_cur_score) {
            void* dc = nullptr;
            float sc = 0.0f;
            if (il2cpp::read_field(ball, g_off_ctrl_dc, dc) && il2cpp::is_valid_ptr(dc) &&
                il2cpp::read_field(dc, g_off_cur_score, sc) && sc > 0.0f && sc < 1e9f) {
                score_sum += sc;
                if (sc > max_ball) max_ball = sc;
            }
        }
        if (g_off_ctrl_pos) {
            il2cpp::Vector3 pos{};
            if (il2cpp::read_field(ball, g_off_ctrl_pos, pos) && fabsf(pos.x) < 1e6f && fabsf(pos.y) < 1e6f) {
                if (pos.x < min_x) min_x = pos.x;
                if (pos.x > max_x) max_x = pos.x;
                if (pos.y < min_y) min_y = pos.y;
                if (pos.y > max_y) max_y = pos.y;
                pos_cnt++;
            }
        }
    }
    if (balls > 0) {
        g_self_score_live = score_sum;
        g_self_max_ball_live = max_ball;
        g_self_balls_live = balls;
        g_self_spread_live = (pos_cnt >= 2) ? sqrtf((max_x - min_x) * (max_x - min_x) + (max_y - min_y) * (max_y - min_y)) : 0.0f;
    }
}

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

    struct PlayerAgg {
        uint64_t    pid = 0;
        void*       player = nullptr;
        float       score = 0.0f;
        int         balls = 0;
        std::string orig_name;
    };
    bool want_rank = cfg.name_rank;
    bool restore_rank = (!want_rank && g_was_rank_on);
    std::unordered_map<uint64_t, PlayerAgg> agg_map;
    if (want_rank || restore_rank) agg_map.reserve(32);

    float self_score_sum = 0.0f;
    float self_max_ball = 0.0f;
    float self_min_x = 1e9f, self_max_x = -1e9f, self_min_y = 1e9f, self_max_y = -1e9f;
    int   self_pos_cnt = 0;
    int   self_ball_cnt = 0;

    for (int32_t i = 0; i < count; ++i) {
        void* ball = nullptr;
        if (!il2cpp::read_field(items_arr, 0x20 + (size_t)i * 8, ball) || !il2cpp::is_valid_ptr(ball)) continue;

        uint64_t pid = 0;
        bool has_pid = (g_off_ctrl_pid && il2cpp::read_field(ball, g_off_ctrl_pid, pid) && pid != 0);
        bool is_self = (has_pid && self_pid64 != 0 && pid == self_pid64);

        // Per-ball DrawCircle score
        void* dc = nullptr;
        if (g_off_ctrl_dc) {
            il2cpp::read_field(ball, g_off_ctrl_dc, dc);
            if (!il2cpp::is_valid_ptr(dc)) dc = nullptr;
        }
        float ball_score = 0.0f;
        if (dc && g_off_cur_score) {
            float sc = 0.0f;
            if (il2cpp::read_field(dc, g_off_cur_score, sc) && sc > 0.0f && sc < 1e9f) {
                ball_score = sc;
            }
        }

        if (is_self) {
            self_ball_cnt++;
            if (ball_score > 0.0f) {
                self_score_sum += ball_score;
                if (ball_score > self_max_ball) self_max_ball = ball_score;
            }
            if (g_off_ctrl_pos) {
                il2cpp::Vector3 bpos{};
                if (il2cpp::read_field(ball, g_off_ctrl_pos, bpos) && fabsf(bpos.x) < 1e6f && fabsf(bpos.y) < 1e6f) {
                    if (bpos.x < self_min_x) self_min_x = bpos.x;
                    if (bpos.x > self_max_x) self_max_x = bpos.x;
                    if (bpos.y < self_min_y) self_min_y = bpos.y;
                    if (bpos.y > self_max_y) self_max_y = bpos.y;
                    self_pos_cnt++;
                }
            }
        }

        // Aggregate player total score & original name for in-game ball name ranking
        if ((want_rank || restore_rank) && has_pid && g_off_ctrl_player) {
            void* player = nullptr;
            if (il2cpp::read_field(ball, g_off_ctrl_player, player) && il2cpp::is_valid_ptr(player)) {
                auto& pa = agg_map[pid];
                pa.pid = pid;
                pa.player = player;
                pa.balls++;
                if (ball_score > 0.0f) pa.score += ball_score;
                if (pa.orig_name.empty()) {
                    auto it = g_orig_names.find(pid);
                    if (it != g_orig_names.end()) {
                        pa.orig_name = it->second;
                    } else {
                        std::string nm;
                        if (g_off_player_ori) {
                            void* so = nullptr;
                            if (il2cpp::read_field(player, g_off_player_ori, so) && il2cpp::is_valid_ptr(so)) {
                                nm = il2cpp::read_string(so);
                            }
                        }
                        if (nm.empty() && g_off_player_name) {
                            void* so = nullptr;
                            if (il2cpp::read_field(player, g_off_player_name, so) && il2cpp::is_valid_ptr(so)) {
                                nm = il2cpp::read_string(so);
                            }
                        }
                        // Strip any leftover [#N] prefix if present
                        if (nm.size() > 4 && nm[0] == '[' && nm[1] == '#') {
                            size_t rb = nm.find("] ");
                            if (rb != std::string::npos && rb < 8) nm = nm.substr(rb + 2);
                        }
                        if (!nm.empty()) {
                            g_orig_names[pid] = nm;
                            pa.orig_name = nm;
                        }
                    }
                }
            }
        }

        bool is_player_ball = g_cls_ctrl_player ? il2cpp::is_instance_of(ball, g_cls_ctrl_player) : true;

        // 0. Continuous thorough skinless on enemy/other balls (also strips newly spawned/entered balls!)
        if (is_player_ball && !(is_self && do_skin)) {
            bool need_strip = refresh_all_icons;
            if (want_skinless && !need_strip) {
                if (g_skinless_applied_balls.size() > 256) g_skinless_applied_balls.clear();
                if (g_skinless_applied_balls.find(ball) == g_skinless_applied_balls.end()) {
                    need_strip = true;
                }
            }
            if (need_strip && g_m_set_icon) {
                if (want_skinless) write_disable_skin_raw(true);
                il2cpp::runtime_invoke(g_m_set_icon, ball, nullptr);
                if (want_skinless) {
                    // Also clear enemy arrow FX so enemy balls are 100% pure clean solid color
                    if (g_off_cur_arrow && g_cls_ctrl_pl && il2cpp::is_instance_of(ball, g_cls_ctrl_pl)) {
                        void* cur_fx = nullptr;
                        if (il2cpp::read_field(ball, g_off_cur_arrow, cur_fx) && il2cpp::is_valid_ptr(cur_fx)) {
                            if (void* empty_s = il2cpp::new_string("")) {
                                il2cpp::write_field<void*>(ball, g_off_cur_arrow, empty_s);
                            }
                        }
                    }
                    g_skinless_applied_balls.insert(ball);
                }
            }
        }

        // 1. Real-time local PlayerBase skin override for own balls
        //    Coexists with skinless: enemy balls stay solid/clean while YOUR ball keeps your chosen skin!
        if (do_skin && is_self && is_player_ball && g_off_ctrl_player) {
            void* player = nullptr;
            if (il2cpp::read_field(ball, g_off_ctrl_player, player) && il2cpp::is_valid_ptr(player)) {
                if (cfg.custom_icon_id > 0 && g_off_icon_id) {
                    int et = (g_selected_equip_type >= 0) ? g_selected_equip_type : cfg.custom_equip_type;
                    // 按 iOS 19.6.4 shopconfig.unity3d 实证 EquipType 精准写入对应 PlayerBase 槽位
                    switch (et) {
                        case 3:  // 孢子
                            overwrite_int_list_head(player, g_off_baozi_list, cfg.custom_icon_id);
                            break;
                        case 4:  // 残影
                        case 63: // 印痕
                            overwrite_int_list_head(player, g_off_yinhen_list, cfg.custom_icon_id);
                            break;
                        case 61: // 头饰
                        case 62: // 腰饰
                            overwrite_int_list_head(player, g_off_peishi_list, cfg.custom_icon_id);
                            break;
                        case 69: // 魔灵武器
                            overwrite_int_list_head(player, g_off_wuqi_list, cfg.custom_icon_id);
                            break;
                        case 11: // 关键词
                        case 80: // 极品关键词
                            il2cpp::write_field<int32_t>(player, g_off_icon_id, cfg.custom_icon_id);
                            overwrite_int_list_head(player, g_off_key_list, cfg.custom_icon_id);
                            break;
                        case 66: // 魔灵
                            il2cpp::write_field<int32_t>(player, g_off_icon_id, cfg.custom_icon_id);
                            if (g_off_morph_id) il2cpp::write_field<int32_t>(player, g_off_morph_id, cfg.custom_icon_id);
                            break;
                        case 208: // 团战关键词
                            il2cpp::write_field<int32_t>(player, g_off_icon_id, cfg.custom_icon_id);
                            if (g_off_team_id) il2cpp::write_field<int32_t>(player, g_off_team_id, cfg.custom_icon_id);
                            break;
                        default: // 2=光环, 6=圣衣, 13=经典球皮 及手动 ID
                            il2cpp::write_field<int32_t>(player, g_off_icon_id, cfg.custom_icon_id);
                            break;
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
            // 1.5 Real-time Arrow FX override (ControlPlayer.curBallArrowFx + type-verified ReShowArrow)
            if (!cfg.custom_arrow_fx.empty() && g_off_cur_arrow && g_cls_ctrl_pl &&
                il2cpp::is_instance_of(ball, g_cls_ctrl_pl)) {
                if (cfg.custom_arrow_fx != g_last_applied_arrow || g_arrow_applied_balls.size() > 64) {
                    g_arrow_applied_balls.clear();
                    g_last_applied_arrow = cfg.custom_arrow_fx;
                }
                if (g_arrow_applied_balls.find(ball) == g_arrow_applied_balls.end()) {
                    if (void* fx_str = il2cpp::new_string(cfg.custom_arrow_fx.c_str())) {
                        il2cpp::write_field<void*>(ball, g_off_cur_arrow, fx_str);
                        if (g_m_reshow_arrow) {
                            int ptype = il2cpp::method_param_type(g_m_reshow_arrow, 0);
                            if (ptype == 0x02) { // System.Boolean
                                uint8_t show_flag = 1;
                                void* args[1] = { &show_flag };
                                il2cpp::runtime_invoke(g_m_reshow_arrow, ball, args);
                            } else if (ptype == 0x0e) { // System.String
                                void* args[1] = { fx_str };
                                il2cpp::runtime_invoke(g_m_reshow_arrow, ball, args);
                            } else if (ptype == 0x08) { // System.Int32
                                int32_t v = 1;
                                void* args[1] = { &v };
                                il2cpp::runtime_invoke(g_m_reshow_arrow, ball, args);
                            }
                        }
                        g_arrow_applied_balls.insert(ball);
                    }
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

    if (self_ball_cnt > 0) {
        g_self_score_live = self_score_sum;
        g_self_max_ball_live = self_max_ball;
        g_self_balls_live = self_ball_cnt;
        if (self_pos_cnt >= 2) {
            float dx = self_max_x - self_min_x;
            float dy = self_max_y - self_min_y;
            g_self_spread_live = sqrtf(dx * dx + dy * dy);
        } else {
            g_self_spread_live = 0.0f;
        }
    }

    if (do_skin && skin_changed) {
        g_last_applied_icon  = cfg.custom_icon_id;
        g_last_applied_morph = cfg.custom_morph_id;
        g_last_applied_team  = cfg.custom_team_id;
        g_force_refresh_self = false;
    }

    // 3. Real-time in-game ball name ranking ([ #1 ] prefix on PlayerBase.Name, zero extra HUD)
    if (want_rank && !agg_map.empty()) {
        std::vector<PlayerAgg*> ranked;
        ranked.reserve(agg_map.size());
        for (auto& kv : agg_map) ranked.push_back(&kv.second);
        std::sort(ranked.begin(), ranked.end(), [](const PlayerAgg* a, const PlayerAgg* b) {
            if (a->score != b->score) return a->score > b->score;
            return a->balls > b->balls;
        });

        for (size_t idx = 0; idx < ranked.size(); ++idx) {
            PlayerAgg* pa = ranked[idx];
            int rank_num = (int)idx + 1;
            if (g_off_player_name && il2cpp::is_valid_ptr(pa->player) && !pa->orig_name.empty()) {
                auto it = g_applied_ranks.find(pa->pid);
                if (it == g_applied_ranks.end() || it->second != rank_num) {
                    std::string tagged = "[#" + std::to_string(rank_num) + "] " + pa->orig_name;
                    if (void* ns = il2cpp::new_string(tagged.c_str())) {
                        il2cpp::write_field<void*>(pa->player, g_off_player_name, ns);
                        g_applied_ranks[pa->pid] = rank_num;
                    }
                }
            }
        }
        g_was_rank_on = true;
    } else if (restore_rank) {
        for (auto& kv : agg_map) {
            const auto& pa = kv.second;
            if (g_off_player_name && il2cpp::is_valid_ptr(pa.player) && !pa.orig_name.empty()) {
                if (void* ns = il2cpp::new_string(pa.orig_name.c_str())) {
                    il2cpp::write_field<void*>(pa.player, g_off_player_name, ns);
                }
            }
        }
        g_applied_ranks.clear();
        g_was_rank_on = false;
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
            g_off_cur_score = il2cpp::get_field_offset(il2cpp::find_field(g_cls_draw, "curScore"));
        }
    }
    if (!g_cls_core) {
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_off_ball_list     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "BallUpdateList"));
            g_m_get_audio_group = il2cpp::find_method(g_cls_core, "GetAudioGroup", 1);
        }
    }
    if (!g_cls_ctrl) {
        g_cls_ctrl = il2cpp::find_class("", "ControlBase");
        if (g_cls_ctrl) {
            g_off_ctrl_pid    = il2cpp::get_field_offset(il2cpp::find_field(g_cls_ctrl, "PlayerID"));
            g_off_ctrl_player = il2cpp::get_field_offset(il2cpp::find_field(g_cls_ctrl, "Player"));
            g_off_ctrl_dc     = il2cpp::get_field_offset(il2cpp::find_field(g_cls_ctrl, "SelfDC"));
            g_off_ctrl_pos    = il2cpp::get_field_offset(il2cpp::find_field(g_cls_ctrl, "CurPos"));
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
            g_off_player_name = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "Name"));
            g_off_player_ori  = il2cpp::get_field_offset(il2cpp::find_field(g_cls_player, "OriName"));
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
            g_m_get_sounds = il2cpp::find_method(g_cls_shop_cfg, "get_sounds", 0);
        }
    }
    if (!g_cls_rare_skin) {
        g_cls_rare_skin = il2cpp::find_class("Config.ConfigObj", "RareSkinConfig");
        if (g_cls_rare_skin) {
            g_f_rare_dict    = il2cpp::find_field(g_cls_rare_skin, "Dictionary");
            g_off_rare_id    = il2cpp::get_field_offset(il2cpp::find_field(g_cls_rare_skin, "id"));
            g_off_rare_arrow = il2cpp::get_field_offset(il2cpp::find_field(g_cls_rare_skin, "ballArrowFx"));
        }
    }
    if (!g_cls_ctrl_pl) {
        g_cls_ctrl_pl = il2cpp::find_class("", "ControlPlayer");
        if (g_cls_ctrl_pl) {
            g_off_cur_arrow  = il2cpp::get_field_offset(il2cpp::find_field(g_cls_ctrl_pl, "curBallArrowFx"));
            g_m_reshow_arrow = il2cpp::find_method(g_cls_ctrl_pl, "ReShowArrow", 1);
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
        g_skinless_applied_balls.clear();
        g_force_refresh_all = true;
    }
}

void restore_default() {
    g_last_skinless = -1;
    apply_skinless(false);
    g_last_applied_icon = g_last_applied_morph = g_last_applied_team = g_last_applied_audio = -1;
    g_last_applied_arrow.clear();
    g_arrow_applied_balls.clear();
    g_selected_equip_type = -1;
    bob_cfg::get().custom_equip_type = -1;
    g_force_refresh_all = true;
}

static void append_builtin_fx(std::vector<SkinEntry>& loaded) {
    std::unordered_set<int> seen_snd;
    std::unordered_set<std::string> seen_arw;
    for (const auto& e : loaded) {
        if (e.equip_type == 123 && e.aux_int > 0) seen_snd.insert(e.aux_int);
        if (e.equip_type == 901 && !e.aux_str.empty()) seen_arw.insert(e.aux_str);
    }
    for (const auto& a : kBuiltinAudios) {
        if (!seen_snd.count(a.sound_id)) {
            seen_snd.insert(a.sound_id);
            loaded.push_back({a.id, 123, a.name, a.sound_id, ""});
        }
    }
    for (const auto& ar : kBuiltinArrows) {
        if (!seen_arw.count(ar.fx)) {
            seen_arw.insert(ar.fx);
            loaded.push_back({ar.id, 901, ar.name, 0, ar.fx});
        }
    }
}

bool refresh_catalog() {
    init_symbols();
    if (!g_f_equip_dict || !g_cls_shop_base || !g_off_shop_id) {
        if (g_catalog.empty()) {
            std::vector<SkinEntry> fallback;
            append_builtin_fx(fallback);
            g_catalog = std::move(fallback);
        }
        return false;
    }

    void* dict = nullptr;
    if (!il2cpp::get_static_field_value(g_f_equip_dict, &dict) || !il2cpp::is_valid_ptr(dict)) {
        if (g_catalog.empty()) {
            std::vector<SkinEntry> fallback;
            append_builtin_fx(fallback);
            g_catalog = std::move(fallback);
        }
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

        // 严格按 iOS 19.6.4 shopconfig.unity3d 实证的 13 个真实球体穿戴皮肤 EquipType 白名单过滤
        // 彻底剔除 0=假道具, 1=彩豆/棒棒糖, 5=表情, 7=碎片, 8=魔盒, 10=入场券, 12=宝箱, 14=礼物等全部非皮肤道具
        auto is_wearable_skin_type = [](int32_t t) -> bool {
            switch (t) {
                case 2:   // 光环 (B*)
                case 3:   // 孢子 (bz_sf*)
                case 4:   // 残影 (TW_*)
                case 6:   // 圣衣 (guluguluLV*)
                case 11:  // 关键词 (PiFu_*_LV3)
                case 13:  // 经典球皮 (PiFu_*i)
                case 61:  // 头饰 (SYTS_*)
                case 62:  // 腰饰 (SYH_*)
                case 63:  // 印痕 (SYYH_*)
                case 66:  // 魔灵 (MoLing_*)
                case 69:  // 魔灵武器 (MoLing_WuQi_*)
                case 80:  // 极品关键词 (keyskin_*)
                case 123: // 局内音效包 (yxb_*, 需 get_sounds > 0)
                case 208: // 团战关键词 (PiFu_*_LV3)
                    return true;
                default:
                    return false;
            }
        };
        if (!is_wearable_skin_type(etype)) continue;

        int aux_int = 0;
        if (etype == 123) {
            if (!g_m_get_sounds) continue;
            void* boxed = il2cpp::runtime_invoke(g_m_get_sounds, val, nullptr);
            if (!il2cpp::is_valid_ptr(boxed)) continue;
            int32_t snd_id = 0;
            if (!il2cpp::read_field(boxed, 0x10, snd_id) || snd_id <= 0) continue;
            aux_int = snd_id;
        }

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
        loaded.push_back({sid, etype, std::move(sname), aux_int, ""});
    }

    // Also load RareSkinConfig.Dictionary arrow FX entries into virtual category 901 ("炫彩箭头")
    if (g_f_rare_dict && g_cls_rare_skin && g_off_rare_arrow) {
        void* rdict = nullptr;
        if (il2cpp::get_static_field_value(g_f_rare_dict, &rdict) && il2cpp::is_valid_ptr(rdict)) {
            il2cpp::Class* rdc = il2cpp::object_get_class(rdict);
            il2cpp::FieldInfo* rf_ent = rdc ? il2cpp::find_field(rdc, "_entries") : nullptr;
            if (!rf_ent && rdc) rf_ent = il2cpp::find_field(rdc, "entries");
            il2cpp::FieldInfo* rf_cnt = rdc ? il2cpp::find_field(rdc, "_count") : nullptr;
            if (!rf_cnt && rdc) rf_cnt = il2cpp::find_field(rdc, "count");
            void* r_arr = nullptr;
            int32_t r_cnt = 0;
            uint32_t r_len = 0;
            if (rf_ent && rf_cnt &&
                il2cpp::read_field(rdict, il2cpp::get_field_offset(rf_ent), r_arr) && il2cpp::is_valid_ptr(r_arr) &&
                il2cpp::read_field(rdict, il2cpp::get_field_offset(rf_cnt), r_cnt) && r_cnt > 0 &&
                il2cpp::read_field(r_arr, 0x18, r_len) && r_len > 0) {
                uint32_t r_lim = (uint32_t)r_cnt < r_len ? (uint32_t)r_cnt : r_len;
                if (r_lim > 4000) r_lim = 4000;
                size_t rs = 0, rv = 0;
                for (const auto& lay : kLayouts) {
                    int h = 0;
                    for (uint32_t i = 0; i < (r_lim < 30 ? r_lim : 30); ++i) {
                        void* v = nullptr;
                        if (il2cpp::read_field(r_arr, 0x20 + (size_t)i * lay.stride + lay.val_off, v) &&
                            il2cpp::is_readable_mem(v, 16) && il2cpp::object_get_class(v) == g_cls_rare_skin) {
                            if (++h >= 2) break;
                        }
                    }
                    if (h >= 2) { rs = lay.stride; rv = lay.val_off; break; }
                }
                if (rs > 0) {
                    std::unordered_map<int, std::string> id_to_name;
                    for (const auto& e : loaded) id_to_name[e.id] = e.name;
                    std::unordered_set<std::string> seen_fx;
                    for (uint32_t i = 0; i < r_lim; ++i) {
                        int32_t hc = -1;
                        if (!il2cpp::read_field(r_arr, 0x20 + (size_t)i * rs, hc) || hc < 0) continue;
                        void* v = nullptr;
                        if (!il2cpp::read_field(r_arr, 0x20 + (size_t)i * rs + rv, v) || !il2cpp::is_valid_ptr(v)) continue;
                        if (il2cpp::object_get_class(v) != g_cls_rare_skin) continue;
                        void* fx_obj = nullptr;
                        if (!il2cpp::read_field(v, g_off_rare_arrow, fx_obj) || !il2cpp::is_valid_ptr(fx_obj)) continue;
                        std::string fx = il2cpp::read_string(fx_obj);
                        if (fx.empty() || seen_fx.count(fx)) continue;
                        seen_fx.insert(fx);
                        int32_t rid = 0;
                        if (g_off_rare_id) il2cpp::read_field(v, g_off_rare_id, rid);
                        auto nit = id_to_name.find(rid);
                        std::string title = (nit != id_to_name.end()) ? ("箭头·" + nit->second) : ("箭头·" + fx);
                        loaded.push_back({rid > 0 ? rid : (int)(900000 + seen_fx.size()), 901, std::move(title), 0, std::move(fx)});
                    }
                }
            }
        }
    }

    append_builtin_fx(loaded);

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
        case 2:   return "光环";
        case 3:   return "孢子";
        case 4:   return "残影";
        case 6:   return "圣衣";
        case 11:  return "关键词";
        case 13:  return "经典球皮";
        case 61:  return "头饰";
        case 62:  return "腰饰";
        case 63:  return "印痕";
        case 66:  return "魔灵";
        case 69:  return "魔灵武器";
        case 80:  return "极品关键词";
        case 123: return "音效包";
        case 208: return "团战皮肤";
        case 901: return "炫彩箭头";
        default:  return "皮肤" + std::to_string(equip_type);
    }
}

void select_skin(int id, int equip_type) {
    auto& cfg = bob_cfg::get();
    // 保留用户的去皮设置（去皮敌方 + 美化自身完美共存！）
    cfg.skin_override = true;
    if (equip_type == 123) {
        // 音效包：提取 aux_int (ShopConfig.get_sounds) -> GameCoreCenter.GetAudioGroup(sound_id)
        for (const auto& e : g_catalog) {
            if (e.id == id && e.equip_type == 123 && e.aux_int > 0) {
                cfg.custom_audio_id = e.aux_int;
                g_last_applied_audio = -1;
                break;
            }
        }
        bob_cfg::save();
        return;
    }
    if (equip_type == 901) {
        // 炫彩箭头：提取 aux_str (RareSkinConfig.ballArrowFx) -> ControlPlayer.curBallArrowFx + ReShowArrow
        for (const auto& e : g_catalog) {
            if (e.id == id && e.equip_type == 901 && !e.aux_str.empty()) {
                cfg.custom_arrow_fx = e.aux_str;
                g_last_applied_arrow.clear();
                g_arrow_applied_balls.clear();
                break;
            }
        }
        g_force_refresh_self = true;
        bob_cfg::save();
        return;
    }
    g_selected_equip_type = equip_type;
    cfg.custom_equip_type = equip_type;
    cfg.custom_icon_id = id;
    if (equip_type == 66) {
        cfg.custom_morph_id = id;
    } else if (equip_type == 208) {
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

void get_self_metrics(float& out_score, int& out_balls) {
    out_score = g_self_score_live;
    out_balls = g_self_balls_live;
}

SelfMetrics get_self_tactical() {
    return { g_self_score_live, g_self_max_ball_live, g_self_spread_live, g_self_balls_live };
}

void tick_apply(bool in_match, void* core_inst, uint64_t self_pid64) {
    if (!in_match) {
        g_self_score_live = 0.0f;
        g_self_max_ball_live = 0.0f;
        g_self_spread_live = 0.0f;
        g_self_balls_live = 0;
        g_skinless_applied_balls.clear();
    }
    if (!in_match && !g_orig_names.empty()) {
        g_orig_names.clear();
        g_applied_ranks.clear();
        g_arrow_applied_balls.clear();
        g_last_applied_audio = -1;
        g_was_rank_on = false;
    }
    // 实时应用局内音效包（GameCoreCenter.GetAudioGroup(sound_id)）
    if (in_match && il2cpp::is_valid_ptr(core_inst) && g_m_get_audio_group) {
        int want_audio = bob_cfg::get().skin_override ? bob_cfg::get().custom_audio_id : 0;
        if (want_audio > 0 && want_audio != g_last_applied_audio) {
            int32_t sid = want_audio;
            void* args[1] = { &sid };
            il2cpp::runtime_invoke(g_m_get_audio_group, core_inst, args);
            g_last_applied_audio = want_audio;
        }
    }
    // 进入大厅就绪后最多静默预载 3 次（仅在大厅且每 300 帧重试，绝不在对局中阻塞主线程）
    static int s_preload_tries = 0;
    if (!in_match && !g_auto_preload_tried && s_preload_tries < 3 && g_f_equip_dict && ((++g_preload_div % 300) == 1)) {
        s_preload_tries++;
        if (refresh_catalog() && g_catalog.size() > 300) {
            g_auto_preload_tried = true;
        }
    }
    const auto& cfg = bob_cfg::get();

    // 1. 去皮（支持静态/实例双布局 + 敌方去皮与自身美化共存）
    bool want_skinless = cfg.skinless && (!cfg.skinless_in_match || in_match);
    apply_skinless(want_skinless);

    // 2. 分层降频刷新：
    //    - 极速自身指标每 4 帧采样（~30Hz，<5us，驱动动态呼吸视野瞬间跟手）
    //    - 球表去皮/皮肤/名字放大/球名排名每 12 帧刷新（去皮切换或换肤立刻响应）
    bool need_now = g_force_refresh_all || g_force_refresh_self;
    if (in_match) {
        uint32_t tick = ++g_frame_div;
        bool full_tick = need_now || ((tick % 12) == 0);
        if (full_tick) {
            bool do_skin = cfg.skin_override &&
                           (cfg.custom_icon_id > 0 || cfg.custom_morph_id > 0 || cfg.custom_team_id > 0 || !cfg.custom_arrow_fx.empty());
            bool do_name = (cfg.name_size > 1.02f || cfg.name_size < 0.98f);
            bool do_rank = (cfg.name_rank || g_was_rank_on);
            bool do_fov_metrics = (cfg.view_enabled || cfg.desktop_view);
            if (g_force_refresh_all || want_skinless || do_skin || do_name || do_rank || do_fov_metrics) {
                bool refresh_all = g_force_refresh_all;
                g_force_refresh_all = false;
                iterate_balls(core_inst, self_pid64, want_skinless, do_skin, do_name, cfg.name_size, refresh_all);
            }
        } else if ((tick % 4) == 0 && (cfg.view_enabled || cfg.desktop_view)) {
            sample_self_metrics_fast(core_inst, self_pid64);
        }
    }
}

} // namespace skin_mod
