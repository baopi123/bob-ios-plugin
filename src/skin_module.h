#pragma once
#include <cstdint>

namespace skin_mod {

void init_symbols();
bool is_ready();
void apply_skinless(bool enabled);
void restore_default();
void tick_apply();

} // namespace skin_mod
