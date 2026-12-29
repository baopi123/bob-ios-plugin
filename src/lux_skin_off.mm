#include "lux_skin_off.h"
#include "il2cpp_bridge.h"
#include "plugin_log.h"

#include <cstring>

namespace lux_skin_off {
namespace {

struct Slot {
    il2cpp::Class*     cls       = nullptr;
    il2cpp::FieldInfo* field     = nullptr;
    size_t             off       = 0;
    bool               is_static = false;
    bool               ok        = false;
};

Slot  g_filter; // SkinShowFilter (0x38bcb10)
State g_state;  // 0x38bc630/638/650/668/670

const char* kClassCandidates[] = {
    "GameCoreCenter", "ControlBase", "PlayerBase", "ResManager",
    "NewSkinEffectManager", "SkinManager", "SkinShowFilter",
};

const char* kFilterFields[] = {"SkinShowFilter", "skinShowFilter"};

// 0x14a364: climb il2cpp parent chain up to kMaxParentHops (5 hops, 6 levels total)
il2cpp::FieldInfo* find_field_with_parents(il2cpp::Class* cls, const char* name) {
    il2cpp::Class* cur = cls;
    for (int hop = 0; cur != nullptr; ++hop) {
        il2cpp::FieldInfo* f = il2cpp::find_field(cur, name);
        if (f) return f;
        if (hop >= kMaxParentHops) break; // 0x14a448 cmp w22, #5; b.lo
        cur = il2cpp::class_get_parent(cur);
    }
    return nullptr;
}

// 0x149020: climb il2cpp parent chain up to kMaxParentHops (5 hops, 6 levels total)
const il2cpp::MethodInfo* find_method_with_parents(il2cpp::Class* cls, const char* name, int argc) {
    il2cpp::Class* cur = cls;
    for (int hop = 0; cur != nullptr; ++hop) {
        const il2cpp::MethodInfo* m = il2cpp::find_method(cur, name, argc);
        if (m) return m;
        if (hop >= kMaxParentHops) break; // 0x149110 cmp w23, #5; b.lo
        cur = il2cpp::class_get_parent(cur);
    }
    return nullptr;
}

bool try_bind_slot(Slot& s, const char* const* names, int n) {
    for (const char* cn : kClassCandidates) {
        il2cpp::Class* cls = il2cpp::find_class("", cn);
        if (!cls) continue;
        for (int i = 0; i < n; i++) {
            il2cpp::FieldInfo* f = find_field_with_parents(cls, names[i]);
            if (f) {
                s.cls = cls;
                s.field = f;
                s.off = il2cpp::get_field_offset(f);
                s.is_static = il2cpp::field_is_static(f);
                s.ok = true;
                bob_log::logf("[lux_skin_off] bound %s.%s off=0x%llx static=%d",
                              cn, names[i], (unsigned long long)s.off, (int)s.is_static);
                return true;
            }
        }
    }
    return false;
}

} // namespace

// --- r149 aligned pure-model APIs ---

// 0x14a364: field lookup climbing parent chain up to 5 hops (6 levels)
size_t lookup_field_offset(void* klass, const char* name, const RuntimeOps& ops) {
    if (!klass || !name || !ops.find_field_direct) return 0;
    void* cur = klass;
    for (int hop = 0; cur != nullptr; ++hop) {
        size_t off = ops.find_field_direct(cur, name); // 0x14a3e8 bl #0x1585ec
        if (off != 0) return off;
        if (hop >= kMaxParentHops || !ops.class_get_parent) break; // 0x14a448 cmp w22, #5
        cur = ops.class_get_parent(cur);
    }
    return 0;
}

// 0x149020: method lookup climbing parent chain up to 5 hops (6 levels)
void* lookup_method_info(void* klass, const char* name, int argc, const RuntimeOps& ops) {
    if (!klass || !name || !ops.find_method_direct) return nullptr;
    void* cur = klass;
    for (int hop = 0; cur != nullptr; ++hop) {
        void* m = ops.find_method_direct(cur, name, argc); // 0x1490a8 bl #0x15d29c
        if (m != nullptr) return m;
        if (hop >= kMaxParentHops || !ops.class_get_parent) break; // 0x149110 cmp w23, #5
        cur = ops.class_get_parent(cur);
    }
    return nullptr;
}

// 0x146968..0x1469b0: setInMatch
void set_in_match(State& st, bool in_match, double now_sec) {
    st.in_match = in_match; // 0x14696c strb w0, [x8, #0x670]
    if (in_match) return;   // 0x146970 tbz w0, #0, #0x146978; 0x146974 ret
    st.match_end_time = now_sec; // 0x146988 str d0, [x8, #0x668]
    st.orig_filters.clear();     // 0x146990..0x146994 removeAllObjects (0x38bc630)
    st.applied_filters.clear();  // 0x14699c..0x1469a0 removeAllObjects (0x38bc638)
    st.processed_keys.clear();   // 0x1469a8..0x1469b0 removeAllObjects (0x38bc650)
}

// 0x148db0..0x148db8
bool is_in_match(const State& st) {
    return st.in_match;
}

// 0x14a4ac..0x14a4ec
double seconds_since_match_end(const State& st, double now_sec) {
    if (st.match_end_time > 0.0) { // 0x14a4c0 fcmp d0, #0.0; b.le
        return now_sec - st.match_end_time; // 0x14a4d0 fsub
    }
    return kNoMatchEndSentinel; // 0x14a4d8 1e9
}

bool cooldown_passed(const State& st, double now_sec, double min_sec) {
    return seconds_since_match_end(st, now_sec) >= min_sec;
}

// 0x14c490..0x14c538 & 0x14c8f0..0x14c9c0: 0x38bc630 (orig) + 0x38bc638 (applied) cache transition
uint32_t update_filter_cache(State& st, uint64_t key, uint32_t current_mem_val,
                             uint32_t target_val, bool enable) {
    uint32_t orig_val = current_mem_val;
    auto it_app = st.applied_filters.find(key);
    if (it_app != st.applied_filters.end() && it_app->second == current_mem_val) {
        auto it_orig = st.orig_filters.find(key);
        if (it_orig != st.orig_filters.end()) {
            orig_val = it_orig->second; // 0x14c50c..0x14c528
        }
    }
    if (enable) {
        st.orig_filters[key]    = orig_val;   // 0x14c918..0x14c924
        st.applied_filters[key] = target_val; // 0x14c950..0x14c95c
    } else {
        st.orig_filters.erase(key);           // 0x14c9a4..0x14c9ac removeObjectForKey:
        st.applied_filters.erase(key);        // 0x14c9b4..0x14c9bc removeObjectForKey:
    }
    return orig_val;
}

// 0x14c74c..0x14c7cc: 0x38bc650 dedup set
bool is_key_processed(const State& st, uint64_t key) {
    return st.processed_keys.find(key) != st.processed_keys.end();
}

void mark_key_processed(State& st, uint64_t key) {
    st.processed_keys.insert(key);
}

// 0x148adc..0x148da8: per-object 4-slot refresh with optional SetRender(1)
bool apply_per_object(PerObjectSlots& slots, void* parent_obj, void* sub_obj,
                      void* extra_set_render, const RuntimeOps& ops) {
    if (!sub_obj || !ops.object_get_class || !ops.invoke_method) return false;
    void* cls = ops.object_get_class(sub_obj); // 0x148b4c bl #0x16c960
    if (!cls) return false;

    if (cls != slots.cached_class) { // 0x148b5c..0x148b74 cache key 0x38bcb58
        slots.cached_class    = cls;
        slots.to_skin_disable = lookup_method_info(cls, "toSkinDisable", 0, ops); // 0x148bfc -> 0xb60
        slots.widgt_init      = lookup_method_info(cls, "WidgtInit", 0, ops);     // 0x148c40 -> 0xb68
        slots.skin_widgt_init = lookup_method_info(cls, "SkinWidgtInit", 0, ops); // 0x148c84 -> 0xb70
        slots.set_icon        = lookup_method_info(cls, "SetIcon", 0, ops);       // 0x148cd8 -> 0xb78 (dynamic)
    }

    // 0x148cf0..0x148d0c: ALL FOUR slots must be non-null; otherwise skip entire sequence
    if (!slots.to_skin_disable || !slots.widgt_init || !slots.skin_widgt_init || !slots.set_icon) {
        return false;
    }

    // 1) toSkinDisable(sub_obj, NULL) @ 0x148d1c
    ops.invoke_method(slots.to_skin_disable, sub_obj, nullptr);

    // 1.5) optional SetRender(parent_obj, { &uint8_t(1) }) @ 0x148d20..0x148d40
    if (extra_set_render && parent_obj) {
        uint8_t flag = 1;
        void* args[1] = { &flag };
        ops.invoke_method(extra_set_render, parent_obj, args);
    }

    // 2) WidgtInit(sub_obj, NULL) @ 0x148d50
    ops.invoke_method(slots.widgt_init, sub_obj, nullptr);
    // 3) SkinWidgtInit(sub_obj, NULL) @ 0x148d60
    ops.invoke_method(slots.skin_widgt_init, sub_obj, nullptr);
    // 4) SetIcon(sub_obj, NULL) @ 0x148d70
    ops.invoke_method(slots.set_icon, sub_obj, nullptr);
    return true;
}

// --- Existing il2cpp_bridge best-effort entrypoints (compatible with scene_controller.mm) ---

bool init() {
    if (g_filter.ok) return true;
    if (!il2cpp::is_ready()) return false;
    if (!try_bind_slot(g_filter, kFilterFields, 2)) {
        bob_log::logf("[lux_skin_off] SkinShowFilter not found in candidates");
        return false;
    }
    return true;
}

int read_filter() {
    if (!g_filter.ok) return 0;
    int32_t v = 0;
    if (g_filter.is_static) {
        il2cpp::get_static_field_value(g_filter.field, &v);
        return v;
    }
    void* inst = il2cpp::get_singleton(g_filter.cls);
    if (!il2cpp::is_valid_ptr(inst)) return 0;
    il2cpp::read_field(inst, g_filter.off, v);
    return v;
}

bool apply(bool enable) {
    if (!init()) return false;

    // 1) write SkinShowFilter (0 = 去皮, 1 = 正常) with 0x38bc630/0x38bc638 cache tracking
    uint32_t cur = static_cast<uint32_t>(read_filter());
    uint32_t target = enable ? 0u : 1u;
    update_filter_cache(g_state, reinterpret_cast<uintptr_t>(g_filter.cls), cur, target, enable);

    int32_t v = static_cast<int32_t>(target);
    if (g_filter.is_static) {
        il2cpp::set_static_field_value(g_filter.field, &v);
    } else {
        void* inst = il2cpp::get_singleton(g_filter.cls);
        if (!il2cpp::is_valid_ptr(inst)) return false;
        il2cpp::write_field<int32_t>(inst, g_filter.off, v);
    }

    // 2) invoke 4-slot sequence in exact StarCore 0x148adc order via parent-chain lookup (5 hops)
    static const char* kOrderedMethods[4] = {
        "toSkinDisable", "WidgtInit", "SkinWidgtInit", "SetIcon"
    };
    for (const char* cn : kClassCandidates) {
        il2cpp::Class* cls = il2cpp::find_class("", cn);
        if (!cls) continue;
        const il2cpp::MethodInfo* m4[4] = { nullptr, nullptr, nullptr, nullptr };
        for (int i = 0; i < 4; ++i) {
            m4[i] = find_method_with_parents(cls, kOrderedMethods[i], 0);
        }
        // StarCore 0x148cf0..0x148d0c: require all 4 slots non-null when running full refresh
        if (m4[0] && m4[1] && m4[2] && m4[3]) {
            void* inst = il2cpp::get_singleton(cls);
            const il2cpp::MethodInfo* m_set_render = find_method_with_parents(cls, "SetRender", 1);
            for (int i = 0; i < 4; ++i) {
                il2cpp::Object* exc = nullptr;
                void* target_obj = il2cpp::method_is_static(m4[i]) ? nullptr : inst;
                if (target_obj || il2cpp::method_is_static(m4[i])) {
                    il2cpp::runtime_invoke(m4[i], target_obj, nullptr, &exc);
                }
                if (i == 0 && m_set_render && il2cpp::is_valid_ptr(inst)) {
                    uint8_t flag = 1;
                    void* args[1] = { &flag };
                    il2cpp::Object* exc2 = nullptr;
                    il2cpp::runtime_invoke(m_set_render, inst, args, &exc2);
                }
            }
            bob_log::logf("[lux_skin_off] 4-slot sequence invoked on %s", cn);
        }
    }
    bob_log::logf("[lux_skin_off] apply(%d) filter=%d", (int)enable, read_filter());
    return true;
}

} // namespace lux_skin_off
