// LUX 1.02 port — view scale / graphics / time scale / frame lock / joystick / joyBrag guards
// Mirrors StarCore.dylib class _0x625B8202:
//   onTick schedules 6 guards:
//     joystick 1.5s | viewScale C1 (1.0s) | timeScale 0.25s | graphics 2.0s | frameLock 2.0s | joyBrag
//   ViewScale R/W offsets in StarCore: 0x15789c (writeF32), 0x1639dc (readF32), 0x157960 (addr resolve cache).
//   bindGraphics (0x170514): 12 Unity methods (QualitySettings x9 + Screen x3).
//   applyGraphicsProfile (0x16e744): mode 1 / 2 / 3.
//   wantRenderPixels (0x16ee3c): nativeBounds * renderScale (mode3 cap 0.75), area cap 7,680,000, floor >= 480x320.
//   bindLocalData: LocalDataManager.{set/get_TouchDragThreshold, set/get_JostickOffset} (clamp 0..1314).
#pragma once

#include <cstdint>

namespace lux_vg {

// --- StarCore _0x625B8202 reference constants ---
inline constexpr uintptr_t kOffStarCoreWriteF32       = 0x15789c; // viewScale writeF32
inline constexpr uintptr_t kOffStarCoreReadF32        = 0x1639dc; // viewScale readF32
inline constexpr uintptr_t kOffStarCoreAddrCache      = 0x157960; // viewScale addr resolve cache
inline constexpr double    kRenderMaxPixelArea        = 7680000.0;// 0x415d4c0000000000 (0x16ee3c)
inline constexpr double    kRenderMode3MaxScale       = 0.75;     // 0x16ee3c mode 3 cap
inline constexpr double    kRenderMinWidth            = 480.0;    // 0x407e000000000000
inline constexpr double    kRenderMinHeight           = 320.0;    // 0x4074000000000000
inline constexpr int       kJoystickOffsetMax         = 1314;     // 0x522 clamp (progress_r34)

inline constexpr uint64_t  kJoystickGuardIntervalMs   = 1500;     // 1.5s
inline constexpr uint64_t  kViewGuardIntervalMs       = 1000;     // C1 (1.0s)
inline constexpr uint64_t  kTimeGuardIntervalMs       = 250;      // 0.25s
inline constexpr uint64_t  kGraphicsGuardIntervalMs   = 2000;     // 2.0s
inline constexpr uint64_t  kFrameGuardIntervalMs      = 2000;     // 2.0s

struct GraphicsProfile {
    int   master_texture_limit       = 0;
    int   anisotropic_filtering      = 2;
    int   anti_aliasing              = 2;
    float lod_bias                   = 1.5f;
    int   pixel_light_count          = 2;
    bool  has_shadow_distance        = false;
    float shadow_distance            = 0.0f;
    bool  realtime_reflection_probes = true;
    bool  soft_particles             = true;
};

void init();
bool ready();

// ---- 1) view scale (wantViewScale: mode1=0.462, mode2=1.0, mode3=clamp(custom,0.01,5)) ----
void  set_view_scale_mode(int mode, float custom);
int   view_scale_mode();
float want_view_scale();
float current_view_scale();
int   guard_view_scale();            // returns 1 if a write happened

// ---- 2) unity time scale (UnityEngine.Time.set_timeScale / get_timeScale, 0.25s) ----
void  set_time_scale(float mul, bool force);
float current_time_scale();
int   guard_time_scale();

// ---- 3) frame lock (Application.set_targetFrameRate + QualitySettings.set_vSyncCount=0, 2.0s) ----
void  set_frame_lock(bool enabled, int fps);
int   guard_frame_lock();

// ---- 4) graphics profile & render resolution (bindGraphics 12 Unity methods, 2.0s) ----
void  set_graphics_mode(int mode, double render_scale, double native_w = 0.0, double native_h = 0.0);
bool  graphics_profile_for_mode(int mode, GraphicsProfile& out); // 0x16e744 mode 1/2/3
void  want_render_pixels(double native_w, double native_h, double render_scale, int gfx_mode,
                         int& out_w, int& out_h);                // 0x16ee3c
int   apply_graphics_profile(int mode);                          // 0x16e744
int   apply_resolution_if_needed(int target_w, int target_h);    // 0x17109c
int   guard_graphics();

// ---- 5) joystick / LocalDataManager (TouchDragThreshold / JostickOffset clamp 0..1314, 1.5s) ----
void  set_joystick_params(bool enabled, int drag_threshold, int joystick_offset);
int   clamp_joystick_offset(int v);                              // clamp [0, 1314] (0x522)
int   guard_joystick();

// ---- 6) joyBrag commander hook (0x16f150; UI/commander side, callback optional) ----
void  set_joy_brag_callback(void (*cb)());
int   guard_joy_brag();

// ---- scheduler (call ~ every frame from plugin tick; runs all 6 guards) ----
void  tick(uint64_t now_ms);

} // namespace lux_vg
