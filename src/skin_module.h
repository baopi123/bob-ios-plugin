#pragma once
#include <cstdint>

namespace skin_mod {

void init_symbols();
void apply_skinless(bool enabled);
void set_custom_skin_ids(int32_t icon_id, int32_t morph_id, int32_t team_key_id);
void restore_default();
void tick_apply();

} // namespace skin_mod
