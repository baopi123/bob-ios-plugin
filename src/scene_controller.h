#pragma once
#include <cstdint>

namespace scene_ctrl {

struct RuntimeStatus {
    bool     il2cpp_ready   = false;
    bool     camera_ready   = false;
    bool     core_ready     = false;
    bool     spit_cmd_ready = false;
    bool     skin_ready     = false;
    uint32_t self_pid       = 0;
    float    orig_view_div  = 0.0f;
    float    cur_view_div   = 0.0f;
    uint32_t spit_sent      = 0;
};

RuntimeStatus get_status();

// Main-thread frame tick driven by CADisplayLink (100% thread-safe with Unity!)
void tick_main_thread(uint64_t now_ms);

void set_spit_holding(bool holding);
void trigger_split(int count);
void cancel_active_macro();

} // namespace scene_ctrl
