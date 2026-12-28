#pragma once
#include <cstdint>

namespace skin_mod {

void init_symbols();
bool is_ready();
void apply_skinless(bool enabled);
void restore_default();

// Tick called on main thread: handles in-match-only skinless, merge_anim,
// real-time local PlayerBase skin override, and big-FOV ball name scaling.
void tick_apply(bool in_match, void* core_inst, uint64_t self_pid64);

} // namespace skin_mod
