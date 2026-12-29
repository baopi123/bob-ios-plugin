// LUX 1.02 port — lux_feed data source binding (il2cpp GameCoreCenter.BallUpdateList)
#pragma once

#include <vector>
#include "lux_feed.h"

namespace lux_feed_bind {

bool init();
bool ready();

// Fill `out` from the live GameCoreCenter.BallUpdateList.
// Returns number of ball entries read (0 on failure).
size_t collect(std::vector<lux_feed::Ball>& out);

// Log every field name of the live ball class (one-shot diagnostic).
void dump_ball_fields();

} // namespace lux_feed_bind
