#pragma once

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
void trigger(MacroType type);
void cancel();
void tick_step();

} // namespace split_macro
