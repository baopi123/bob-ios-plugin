// LUX 1.02 port — skin-off (去皮) module, static-aligned with StarCore r149
// Source functions:
//   0x14a364 (field lookup) / 0x149020 (method lookup): climb il2cpp_class_get_parent up to 5 hops (6 levels)
//   0x146968 (setInMatch 0x38bc670 + timestamp 0x38bc668 + clear 3 containers 0x38bc630/638/650)
//   0x14a4ac (secondsSinceMatchEnd: >0 ? now - ts : 1e9; caller thresholds 3.0s @ 0x12cb7c/0x16fe20, 5.0s @ 0x13c218/0x1411f0)
//   0x14ae28 (SkinShowFilter 0x38bcb10 read/write + 0x14cb90 loop) / 0x14e0e4 (0x14ed38 loop)
//   0x148adc (per-object 4-slot guard + order: toSkinDisable -> optional SetRender(1) -> WidgtInit -> SkinWidgtInit -> SetIcon)
#pragma once

#include <cstdint>
#include <unordered_map>
#include <unordered_set>

namespace lux_skin_off {

// --- StarCore constants (r149) ---
inline constexpr int    kMaxParentHops       = 5;    // 0x14a448 / 0x149110 cmp w22/w23, #5; b.lo (self + 5 parents = 6 levels)
inline constexpr double kCooldownShortSec    = 3.0;  // 0x12cb7c / 0x16fe20 fmov d1, #3.0
inline constexpr double kCooldownLongSec     = 5.0;  // 0x13c218 / 0x1411f0 fmov d1, #5.0
inline constexpr double kNoMatchEndSentinel  = 1e9;  // 0x14a4d8..0x14a4e0 0x41cdcd6500000000

// Decoded string table indices (0x1fcb64 -> strings_dec.txt)
inline constexpr int kStrSkinShowFilter      = 94;   // 0xb10
inline constexpr int kStrNetPlayer           = 95;   // 0xb18
inline constexpr int kStrPlayer              = 96;   // 0xb20
inline constexpr int kStrHandleObjectlist    = 97;   // 0xb00 (method argc=1) / 0xb28 (field)
inline constexpr int kStrToSkinDisable       = 109;  // 0x6d -> 0xb60 (argc=0)
inline constexpr int kStrWidgtInit           = 110;  // 0x6e -> 0xb68 (argc=0)
inline constexpr int kStrSkinWidgtInit       = 111;  // 0x6f -> 0xb70 (argc=0)
inline constexpr int kStrSetIcon             = 112;  // 0x70 -> 0xb78 (argc=0, dynamically populated @ 0x148ce0)
inline constexpr int kStrSetRender           = 115;  // 0x73 -> extra method (argc=1, bool=1)

// Three-container + match-state model (0x38bc630 / 0x38bc638 / 0x38bc650 / 0x38bc668 / 0x38bc670)
struct State {
    bool   in_match       = false; // 0x38bc670
    double match_end_time = 0.0;   // 0x38bc668 (CACurrentMediaTime on inMatch -> false)

    // 0x38bc630: NSMutableDictionary — key(NSNumber) -> original SkinShowFilter before modification
    std::unordered_map<uint64_t, uint32_t> orig_filters;
    // 0x38bc638: NSMutableDictionary — key(NSNumber) -> last written SkinShowFilter
    std::unordered_map<uint64_t, uint32_t> applied_filters;
    // 0x38bc650: NSMutableSet — key(NSNumber) deduplication set (containsObject:/addObject:)
    std::unordered_set<uint64_t> processed_keys;
};

// Per-class cached method slots for 0x148adc (0x38bcb58 / 0xb60 / 0xb68 / 0xb70 / 0xb78)
struct PerObjectSlots {
    void* cached_class    = nullptr; // 0x38bcb58
    void* to_skin_disable = nullptr; // 0x38bcb60 ("toSkinDisable", argc=0)
    void* widgt_init      = nullptr; // 0x38bcb68 ("WidgtInit", argc=0)
    void* skin_widgt_init = nullptr; // 0x38bcb70 ("SkinWidgtInit", argc=0)
    void* set_icon        = nullptr; // 0x38bcb78 ("SetIcon", argc=0; dynamically resolved @ 0x148ce0)
};

// Runtime callback bridge (decouples ObjC/il2cpp safe memory 0xddd3a0/0xdeab40 & 0x159648 invoke from model)
// TODO(需动态): bind safe_read_u32 (0xddd3a0), safe_write_u32 (0xdeab40), and runtime_invoke (0x159648) at runtime.
struct RuntimeOps {
    void* (*object_get_class)(void* obj) = nullptr;                        // 0x16c960
    void* (*class_get_parent)(void* klass) = nullptr;                      // il2cpp_class_get_parent (0xe0a8c3)
    size_t (*find_field_direct)(void* klass, const char* name) = nullptr;  // 0x1585ec
    void* (*find_method_direct)(void* klass, const char* name, int argc) = nullptr; // 0x15d29c
    bool  (*safe_read_u32)(uintptr_t addr, uint32_t* out_val) = nullptr;   // 0xddd3a0
    bool  (*safe_write_u32)(uintptr_t addr, uint32_t val) = nullptr;       // 0xdeab40
    void  (*invoke_method)(void* method, void* inst, void** params) = nullptr; // 0x159648
};

// 0x14a364: lookup field offset climbing parent chain up to kMaxParentHops (5 hops, 6 levels)
size_t lookup_field_offset(void* klass, const char* name, const RuntimeOps& ops);

// 0x149020: lookup MethodInfo* climbing parent chain up to kMaxParentHops (5 hops, 6 levels)
void* lookup_method_info(void* klass, const char* name, int argc, const RuntimeOps& ops);

// 0x146968: update inMatch; when transitioning to false, record now_sec and clear all 3 containers
void set_in_match(State& st, bool in_match, double now_sec);

// 0x148db0: read inMatch
bool is_in_match(const State& st);

// 0x14a4ac: elapsed seconds since match ended (returns 1e9 if match_end_time <= 0.0)
double seconds_since_match_end(const State& st, double now_sec);

// 0x12cb7c / 0x13c218 / 0x1411f0 / 0x16fe20: check cooldown threshold (3.0s or 5.0s)
bool cooldown_passed(const State& st, double now_sec, double min_sec);

// 0x14c490..0x14c538 & 0x14c8f0..0x14c9c0: resolve original filter & update 0x38bc630/0x38bc638
uint32_t update_filter_cache(State& st, uint64_t key, uint32_t current_mem_val,
                             uint32_t target_val, bool enable);

// 0x14c74c..0x14c7cc: 0x38bc650 dedup set check & mark
bool is_key_processed(const State& st, uint64_t key);
void mark_key_processed(State& st, uint64_t key);

// 0x148adc: per-object 4-slot refresh (all 4 slots must be non-null; exact order:
//   1) toSkinDisable(sub_obj) -> 1.5) if extra_set_render: SetRender(parent_obj, {&bool(1)})
//   2) WidgtInit(sub_obj) -> 3) SkinWidgtInit(sub_obj) -> 4) SetIcon(sub_obj))
bool apply_per_object(PerObjectSlots& slots, void* parent_obj, void* sub_obj,
                      void* extra_set_render, const RuntimeOps& ops);

// --- Existing public API (kept compatible with scene_controller.mm) ---
bool init();
bool apply(bool enable);
int  read_filter();

} // namespace lux_skin_off
