// LUX 1.02 port — view scale / time scale / frame lock guards
// Mirrors StarCore.dylib class _0x625B8202 (guardViewScale / guardTimeScale /
// guardFrameLock / applyGraphicsProfile subset).
#pragma once

#include <cstdint>

namespace lux_vg {

void init();
bool ready();

// ---- view scale (wantViewScale: mode1=0.462, mode2=1.0, mode3=clamp(custom,0.01,5)) ----
void  set_view_scale_mode(int mode, float custom);
int   view_scale_mode();
float want_view_scale();
float current_view_scale();
int   guard_view_scale();            // returns 1 if a write happened

// ---- unity time scale (UnityEngine.Time.set_timeScale) ----
void  set_time_scale(float mul, bool force);
float current_time_scale();
int   guard_time_scale();

// ---- frame lock (Application.set_targetFrameRate + QualitySettings.set_vSyncCount=0) ----
void  set_frame_lock(bool enabled, int fps);
int   guard_frame_lock();

// ---- scheduler (call ~ every frame from plugin tick) ----
void  tick(uint64_t now_ms);

} // namespace lux_vg
