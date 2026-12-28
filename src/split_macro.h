#pragma once
#include <cstdint>

namespace split_macro {

enum class MacroType : int {
    None = 0,
    Split4 = 1,
    Split16 = 2,
    StayMerge = 3,
    TrailMerge = 4,
    LeverSplit = 5,
};

void init_symbols();
bool is_ready();
void trigger(MacroType type);
void cancel();
void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid);

} // namespace split_macro
