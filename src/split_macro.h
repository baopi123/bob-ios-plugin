#pragma once
#include <cstdint>

namespace split_macro {

enum class MacroType : int {
    None = 0,
    Split4 = 1,
    Split16 = 2,
    StayMerge = 3,   // 原地合球（归零/反向写杆聚心连分）
    TrailMerge = 4,  // 拖尾合球（保持前向高速连分）
    SpinMerge = 5,   // 旋转合球（90度步进旋转写杆连分）
};

void init_symbols();
bool is_ready();
void trigger(MacroType type);
void cancel();
void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid);

} // namespace split_macro
