#pragma once
#include <cstdint>

namespace spit_mod {

void init_symbols();
bool is_ready();
void set_holding(bool holding);
bool is_holding();
void fire_burst(int count); // 固定 N 发点吐
uint32_t sent_count();
bool fire_once(uint32_t self_pid);
void tick_frame(uint64_t now_ms, uint32_t self_pid);

} // namespace spit_mod
