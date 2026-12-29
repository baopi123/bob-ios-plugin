// LUX 1.02 port — HID touch synthesis (counterpart of StarCore's ctx
//   burstTapHeldAtX:y:count:finger:holdMicros:gapMicros:... wrapper)
// Uses private IOKit IOHIDEvent API + UIApplication._enqueueHIDEvent: via dlsym,
// so it compiles without private SDK headers.
#pragma once

#include <stdbool.h>

namespace lux_hid {

bool available();

// Coordinates are UIKit screen points.
bool down(int finger, float x, float y);
bool move(int finger, float x, float y);
bool up(int finger, float x, float y);

int  sent_events();

} // namespace lux_hid
