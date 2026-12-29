#include "lux_skin_off.h"
#include "il2cpp_bridge.h"
#include "plugin_log.h"

#include <cstring>

namespace lux_skin_off {
namespace {

struct Slot {
    il2cpp::Class* cls = nullptr;
    il2cpp::FieldInfo* field = nullptr;
    size_t off = 0;
    bool is_static = false;
    bool ok = false;
};

Slot g_filter;   // SkinShowFilter

const char* kClassCandidates[] = {
    "GameCoreCenter", "ControlBase", "PlayerBase", "ResManager",
    "NewSkinEffectManager", "SkinManager", "SkinShowFilter",
};

const char* kFilterFields[] = {"SkinShowFilter", "skinShowFilter"};

bool try_bind_slot(Slot& s, const char* const* names, int n) {
    for (const char* cn : kClassCandidates) {
        il2cpp::Class* cls = il2cpp::find_class("", cn);
        if (!cls) continue;
        for (int i = 0; i < n; i++) {
            il2cpp::FieldInfo* f = il2cpp::find_field(cls, names[i]);
            if (f) {
                s.cls = cls;
                s.field = f;
                s.off = il2cpp::get_field_offset(f);
                s.is_static = il2cpp::field_is_static(f);
                s.ok = true;
                bob_log::logf("[lux_skin_off] bound %s.%s off=0x%zx static=%d",
                              cn, names[i], s.off, (int)s.is_static);
                return true;
            }
        }
    }
    return false;
}

} // namespace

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

    // 1) write SkinShowFilter (0 = 去皮, 1 = 正常)
    int32_t v = enable ? 0 : 1;
    if (g_filter.is_static) {
        il2cpp::set_static_field_value(g_filter.field, &v);
    } else {
        void* inst = il2cpp::get_singleton(g_filter.cls);
        if (!il2cpp::is_valid_ptr(inst)) return false;
        il2cpp::write_field<int32_t>(inst, g_filter.off, v);
    }

    // 2) try to call a toSkinDisable-style method if present (best effort)
    static const char* kMeth[] = {"toSkinDisable", "ToSkinDisable", "SkinWidgtInit", "SetIcon"};
    for (const char* cn : kClassCandidates) {
        il2cpp::Class* cls = il2cpp::find_class("", cn);
        if (!cls) continue;
        for (const char* mn : kMeth) {
            const il2cpp::MethodInfo* m = il2cpp::find_method(cls, mn, 0);
            if (!m) continue;
            il2cpp::Object* exc = nullptr;
            if (il2cpp::method_is_static(m)) {
                il2cpp::runtime_invoke(m, nullptr, nullptr, &exc);
            } else {
                void* inst = il2cpp::get_singleton(cls);
                if (il2cpp::is_valid_ptr(inst)) il2cpp::runtime_invoke(m, inst, nullptr, &exc);
            }
            bob_log::logf("[lux_skin_off] called %s.%s -> exc=%p", cn, mn, (void*)exc);
        }
    }
    bob_log::logf("[lux_skin_off] apply(%d) filter=%d", (int)enable, read_filter());
    return true;
}

} // namespace lux_skin_off
