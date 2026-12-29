#pragma once
#include <cstdint>

namespace split_macro {

enum class MacroType : int {
    None          = 0,
    Split4        = 1, // 4分身
    Split16       = 2, // 16分身
    StayMerge     = 3, // 原地合球（零向量聚心）
    TrailMerge    = 4, // 拖尾合球（保持前向高速连分）
    SpinMerge     = 5, // 旋转合球（90° 步进旋转）
    LeanMerge     = 6, // 后仰合球（反向拉杆 + 归心回拉）
    SnakeMerge    = 7, // 蛇手合球（±35° 左右交替摆动）
    TriangleMerge = 8, // 三角合球（120° 步进）
    CenterSpit    = 9, // 中吐合球（归零方向 + 聚心 6 连吐）
    QuadMerge     = 10,// 四分合球（2 连分 + 聚心 3 连吐）
};

void init_symbols();
bool is_ready();
bool is_active();
const char* macro_name(MacroType type);
void trigger(MacroType type);
void cancel();
void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid);

} // namespace split_macro
