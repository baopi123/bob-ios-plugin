#pragma once
#include <cstdint>

namespace bob_cfg {

struct Settings {
    // 视野
    bool  view_enabled      = false;
    bool  desktop_view      = false;
    float view_scale        = 1.60f;
    float desktop_scale     = 2.35f;
    float name_size         = 1.00f;

    // 吐球
    bool  spit_enabled      = false;
    int   spit_rate         = 20;     // 次/秒
    int   spit_ms           = 50;     // 间隔 ms
    bool  after_spit        = false;  // 分身/合球宏后自动吐球

    // 分身与连招宏
    int   split4_ms         = 45;
    int   split16_ms        = 35;
    bool  joy_break         = true;   // 玩家推摇杆打断宏

    // 摇杆与手感
    bool  joy_boost         = false;
    float joy_sensitivity   = 1.60f;
    float joy_deadzone      = 2.5f;
    float merge_anim        = 0.15f;  // 合球动画时长
    float time_scale        = 1.00f;

    // 系统与外观
    bool  skinless          = false;  // 内存去皮
    bool  anti_record       = false;  // iOS 系统级防录屏隐藏 UI
    bool  show_fab_spit     = true;
    bool  show_fab_fov      = true;
    bool  show_fab_split16  = false;
};

Settings& get();
void load();
void save();
void reset_defaults();

} // namespace bob_cfg
