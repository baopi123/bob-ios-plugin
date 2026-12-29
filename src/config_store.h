#pragma once
#include <cstdint>
#include <string>

namespace bob_cfg {

struct Settings {
    // 1. 视野（对齐服务端 AOI 有效同步区，标杆 1.65x~1.80x，最大 2.05x 满屏零空边不丢球）
    bool  view_enabled      = false;
    bool  desktop_view      = false;
    bool  view_smooth       = true;   // 镜头平滑无痕跟手
    float view_scale        = 1.65f;
    float desktop_scale     = 1.95f;
    float name_size         = 1.00f;  // 大视野同步放大球体名字 (1.0~2.5x)
    bool  name_rank         = false;  // 实时排名显示（球名 #1 前缀 + 局内战况排名小卡）

    // 2. 吐球（对齐原生 60ms 节流与随机微抖动，兼顾流畅连吐与服务端频控安全）
    bool  spit_enabled      = false;
    int   spit_rate         = 18;
    int   spit_ms           = 55;
    int   spit_jitter_ms    = 5;      // 随机微抖动避免等周期发包
    bool  spit_tap_burst    = true;   // 吐球球短按点吐 3 发 / 长按连吐
    bool  after_spit        = false;

    // 3. 分身与花式连招宏
    int   split4_ms         = 45;
    int   split16_ms        = 40;
    int   active_combo      = 3;      // 快捷宏按钮绑定连招: 3=原地 4=拖尾 5=旋转 6=后仰 7=蛇手 8=三角
    bool  joy_break         = true;

    // 4. 摇杆（默认关闭保 100% 原生顺滑；开启后仅增强急转弯响应与轻推灵敏度，绝不吞原生移动）
    bool  joy_boost         = false;
    int   joy_curve_mode    = 1;      // 0=线性放大, 1=指数跟手(Expo), 2=瞬间满速
    bool  joy_hud           = false;
    float joy_sensitivity   = 1.35f;
    float joy_force_angle   = 12.0f;  // 急转弯强发包夹角阈值(度, 5~30°)

    // 5. 去皮与美化
    bool  skinless          = false;
    bool  skinless_in_match = false;  // 开启去皮立即生效（可选仅对局去皮）
    bool  skin_override     = false;  // 开启本地皮肤 ID 实时替换
    int   custom_icon_id    = 0;      // PlayerBase.IconID
    int   custom_equip_type = -1;     // 持久化已选皮肤 EquipType 槽位
    int   custom_morph_id   = 0;      // PlayerBase.MorphKeySkinID
    int   custom_team_id    = 0;      // PlayerBase.BallTeamKeySkinID
    int   custom_audio_id   = 0;      // GameCoreCenter.GetAudioGroup(sound_id)
    std::string custom_arrow_fx = ""; // ControlPlayer.curBallArrowFx

    // 6. 检测 / 防更新 / 语音 / 帧率 / 系统
    bool  block_update      = true;
    bool  anti_record       = false;  // 实时热切换防录屏（无需重启）
    bool  fab_match_only    = false;  // 仅对局显示快捷球
    bool  unban_voice       = false;
    float time_scale        = 1.00f;
    int   target_fps        = 0;      // 0=原生, 60/90/120/240 解锁帧率（走游戏原生FPS显示）

    // 7. 快捷球显示、大小、透明度与位置持久化（<0 表示默认位置）
    bool  show_fab_spit     = true;
    bool  show_fab_split16  = false;
    bool  show_fab_combo    = false;
    bool  fab_lock_pos      = false;
    bool  haptic_feedback   = true;   // 按键轻触震动反馈
    int   last_tab          = 0;      // 记住上次打开的菜单页
    float fab_scale         = 1.00f;
    float fab_alpha         = 0.78f;  // 悬浮按钮透明度 (0.25~1.0)
    float fab_main_rx       = -1.0f;
    float fab_main_ry       = -1.0f;
    float fab_spit_rx       = -1.0f;
    float fab_spit_ry       = -1.0f;
    float fab_split16_rx    = -1.0f;
    float fab_split16_ry    = -1.0f;
    float fab_combo_rx      = -1.0f;
    float fab_combo_ry      = -1.0f;
    std::string fav_skins   = "";     // 收藏皮肤 ID 列表 (逗号分隔)
};

Settings& get();
void load();
void save();
void reset_defaults();

} // namespace bob_cfg
