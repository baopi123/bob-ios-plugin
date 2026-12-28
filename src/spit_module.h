#pragma once
#include <cstdint>

namespace spit_mod {

void init_symbols();
void set_holding(bool holding);
bool is_holding();
void fire_once();
void tick_step(); // called from high-frequency worker

} // namespace spit_mod
