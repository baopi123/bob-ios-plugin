// LUX 1.02 port — skin-off (去皮) module, reconstructed from StarCore 0x148adc / 0x14cb90
// LUX 去皮 uses il2cpp names: SkinShowFilter / toSkinDisable / WidgtInit / SkinWidgtInit / SetIcon
// (field/method names resolved by string table 0x1fcb64 -> 0x14a364 field / 0x149020 method).
#pragma once

#include <cstdint>

namespace lux_skin_off {

bool init();

// enable=true -> write SkinShowFilter=0 / call toSkinDisable etc (best-effort, logged)
bool apply(bool enable);

// read back current SkinShowFilter-like value (0 = not found)
int read_filter();

} // namespace lux_skin_off
