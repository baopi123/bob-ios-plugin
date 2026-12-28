#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace skin_mod {

struct SkinEntry {
    int         id = 0;
    int         equip_type = 0;
    std::string name;
    int         aux_int = 0;   // Audio pack sound_id (ShopConfig.get_sounds)
    std::string aux_str;       // Arrow FX asset name (RareSkinConfig.ballArrowFx)
};

struct RankEntry {
    uint64_t    pid = 0;
    int         rank = 0;
    int         balls = 0;
    float       score = 0.0f;
    bool        is_self = false;
    std::string name;
};

void init_symbols();
bool is_ready();
void apply_skinless(bool enabled);
void restore_default();

// Catalog loaded live from Config.ConfigObj.ShopConfig.EquipmentDictionary
bool refresh_catalog();
const std::vector<SkinEntry>& get_catalog();
std::vector<int> get_categories();
std::string category_name(int equip_type);
void select_skin(int id, int equip_type);
bool is_favorite(int id);
void toggle_favorite(int id);
bool pick_random_skin(int cat_filter, SkinEntry* out_picked = nullptr);

// Live in-match leaderboard snapshot aggregated from BallUpdateList / DrawCircle.curScore
std::vector<RankEntry> get_live_ranks();
// Live self player metrics (total score & ball count) for natural dynamic FOV breathing
void get_self_metrics(float& out_score, int& out_balls);

// Tick called on main thread: handles instant skinless refresh, merge_anim,
// real-time local PlayerBase skin override, name ranking, and big-FOV ball name scaling.
void tick_apply(bool in_match, void* core_inst, uint64_t self_pid64);

} // namespace skin_mod
