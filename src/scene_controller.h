#pragma once
#include <cstdint>

namespace scene_ctrl {

struct RuntimeStatus {
    bool     il2cpp_ready   = false;
    bool     camera_ready   = false;
    bool     core_ready     = false;
    bool     spit_cmd_ready = false;
    bool     skin_ready     = false;
    bool     in_match       = false;
    uint32_t self_pid       = 0;
    float    orig_view_div  = 0.0f;
    float    cur_view_div   = 0.0f;
    float    joy_x          = 0.0f;
    float    joy_y          = 0.0f;
    uint32_t spit_sent      = 0;
    int      spit_cd_cnt    = 0;
    const char* spit_mode   = "NONE";
};

RuntimeStatus get_status();
void tick_main_thread(uint64_t now_ms);
void set_spit_holding(bool holding);
void fire_spit_burst(int count);
void trigger_macro(int macro_type_int);
bool is_macro_active();
void cancel_active_macro();
void on_app_background();
void lux_burst_at(float x, float y, int count);
void lux_feed_set_enabled(bool en);
bool lux_feed_enabled();
void lux_feed_set_mate(uint32_t pid);
void lux_skin_set_enabled(bool en);
void lux_antidetect_run_once();
void lux_rank_set_enabled(bool en);
bool lux_rank_enabled();
void lux_dual_set_enabled(bool en);
bool lux_dual_enabled();

} // namespace scene_ctrl
