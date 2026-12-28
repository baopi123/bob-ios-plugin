#pragma once
#include <atomic>

namespace scene_ctrl {

struct RuntimeStatus {
    bool il2cpp_ready   = false;
    bool camera_ready   = false;
    bool core_ready     = false;
    bool res_ready      = false;
    bool in_game        = false;
};

RuntimeStatus get_status();
void start_background_loop();

// Interactive triggers from floating action buttons
void set_spit_holding(bool holding);
void trigger_split(int count, int interval_ms);
void cancel_active_macro();

} // namespace scene_ctrl
