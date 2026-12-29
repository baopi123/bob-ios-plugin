// LUX 1.02 port — anti-cheat bypass / guard globals (BE* export surface)
// Facts from StarCore:
//   gate       = *(u32*)(base+0x38f1990) & *(u32*)(base+0x38f1994)   (fn_37fb10)
//   report     = *(u32*)(base+0x38f1990) != 0                        (BEReportGuardArmed)
//   telemetry  = *(u32*)(base+0x38f18f0)                             (BETelemetryIsArmed)
//   server key = *(u32*)(base+0x38f18f8)                             (BERotateServerKey)
//   BEBypassAntiCheat (0x37fe7c): if (gate) fn_37f34c()  // dlsym fingerprint XOR
#pragma once

#include <cstdint>

namespace lux_antidetect {

// base of StarCore.dylib in this process (0 if not found)
uintptr_t base();

bool gate_enabled();
bool report_guard_armed();
bool telemetry_armed();

// XOR of the 7 dlsym'd game symbols ^ 0x15 (fn_37f34c)
uintptr_t fingerprint();

// BEBypassAntiCheat: if gate -> call the fingerprint routine
void bypass();

} // namespace lux_antidetect
