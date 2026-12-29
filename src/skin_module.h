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

struct SelfMetrics {
    float score = 0.0f;
    float max_ball = 0.0f;
    float spread = 0.0f;         // 分身集群最大跨度（驱动真实分身动态呼吸视野）
    int   balls = 0;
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

// Live self player metrics (total score, max ball, split spread & count)
void get_self_metrics(float& out_score, int& out_balls);
SelfMetrics get_self_tactical();

// Tick called on main thread: handles instant skinless refresh,
// real-time local PlayerBase skin override, name ranking, and big-FOV ball name scaling.
void tick_apply(bool in_match, void* core_inst, uint64_t self_pid64);

} // namespace skin_mod
