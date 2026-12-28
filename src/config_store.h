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
    int   spit_rate         = 20;
    int   spit_ms           = 40;
    bool  after_spit        = false;

    // 分身与连招宏
    int   split4_ms         = 40;
    int   split16_ms        = 30;
    bool  joy_break         = true;

    // 摇杆与手感（超越天枢特色模块）
    bool  joy_boost         = false;
    bool  joy_instant_full  = true;   // 超过死区立即满速转向
    bool  joy_hud           = false;  // 屏幕实时摇杆向量指示盘
    float joy_sensitivity   = 1.70f;
    float joy_deadzone      = 2.0f;
    float merge_anim        = 0.15f;
    float time_scale        = 1.00f;

    // 皮肤与语音
    bool  skinless          = false;
    bool  unban_voice       = false;  // 解除语音禁言 (BanVoice=0)
    int   custom_skin_id    = 0;

    // 防更新 / 防录屏 / 快捷球
    bool  block_update      = true;   // 去强制更新（伪装最新版本号 + 拦截跳转商店）
    bool  anti_record       = false;
    bool  show_fab_spit     = true;
    bool  show_fab_fov      = true;
    bool  show_fab_split16  = false;
    bool  show_fab_stay     = false;  // 原地合球快捷球
};

Settings& get();
void load();
void save();
void reset_defaults();

} // namespace bob_cfg
