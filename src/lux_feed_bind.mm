#include "lux_feed_bind.h"
#include "il2cpp_bridge.h"
#include "cloud_updater.h"
#include "plugin_log.h"

#include <cstring>
#include <initializer_list>
#include <vector>

namespace lux_feed_bind {
namespace {

il2cpp::Class* g_cls_core = nullptr;
size_t         g_off_ball_list = 0;
il2cpp::Class* g_cls_ball = nullptr;

struct BallFields {
    size_t off_pid = 0;
    size_t off_pos = 0;      // Vector3
    size_t off_r = 0;
    size_t off_bid = 0;
    size_t off_spawn = 0;
    size_t off_mass = 0;
    size_t off_nvx = 0;
    size_t off_nvy = 0;
    size_t off_cells = 0;
};
BallFields g_bf;
bool g_fields_ready = false;

size_t pick(il2cpp::Class* cls, std::initializer_list<const char*> names) {
    for (const char* n : names) {
        il2cpp::FieldInfo* f = il2cpp::find_field(cls, n);
        if (f) return il2cpp::get_field_offset(f);
    }
    return 0;
}

bool resolve_fields(il2cpp::Class* cls) {
    if (!cls) return false;
    g_bf.off_pid   = pick(cls, {"PlayerID", "playerId", "Pid", "pid"});
    g_bf.off_pos   = pick(cls, {"CurPos", "curPos", "Pos", "pos"});
    g_bf.off_r     = pick(cls, {"Radius", "curRadius", "CurRadius", "R", "Size"});
    g_bf.off_bid   = pick(cls, {"BallID", "BallId", "ballId", "ID"});
    g_bf.off_spawn = pick(cls, {"SpawnTime", "spawnTime", "BornTime"});
    g_bf.off_mass  = pick(cls, {"Mass", "mass", "Weight", "Score"});
    g_bf.off_nvx   = pick(cls, {"nvx", "NVX", "nVX"});
    g_bf.off_nvy   = pick(cls, {"nvy", "NVY", "nVY"});
    g_bf.off_cells = pick(cls, {"Cells", "cells", "CellCount"});
    g_fields_ready = g_bf.off_pid != 0 && g_bf.off_pos != 0;
    return g_fields_ready;
}

} // namespace

bool init() {
    if (!il2cpp::is_ready()) return false;
    if (!g_cls_core) {
        const auto& sym = cloud_upd::symbols();
        g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
        if (g_cls_core) {
            g_off_ball_list = il2cpp::get_field_offset(il2cpp::find_field(g_cls_core, "BallUpdateList"));
        }
    }
    return g_cls_core != nullptr && g_off_ball_list != 0;
}

bool ready() { return g_cls_core && g_off_ball_list; }

void dump_ball_fields() {
    if (!g_cls_ball) return;
    void* it = nullptr;
    il2cpp::FieldInfo* f;
    while ((f = il2cpp::next_field(g_cls_ball, &it)) != nullptr) {
        bob_log::logf("[lux_feed_bind] ball field: %s @0x%zx", il2cpp::field_get_name(f),
                      il2cpp::get_field_offset(f));
    }
}

size_t collect(std::vector<lux_feed::Ball>& out) {
    out.clear();
    if (!ready()) return 0;
    void* core_inst = il2cpp::get_singleton(g_cls_core);
    if (!il2cpp::is_valid_ptr(core_inst)) return 0;

    void* list_obj = nullptr;
    if (!il2cpp::read_field(core_inst, g_off_ball_list, list_obj) || !il2cpp::is_valid_ptr(list_obj))
        return 0;

    void* items = nullptr;
    int32_t count = 0;
    if (!il2cpp::read_field(list_obj, 0x10, items) || !il2cpp::is_valid_ptr(items)) return 0;
    if (!il2cpp::read_field(list_obj, 0x18, count) || count <= 0 || count > 512) return 0;

    for (int32_t i = 0; i < count; i++) {
        void* obj = nullptr;
        if (!il2cpp::read_field(items, 0x20 + (size_t)i * 8, obj) || !il2cpp::is_valid_ptr(obj)) continue;

        if (!g_cls_ball) {
            g_cls_ball = il2cpp::object_get_class(obj);
            if (g_cls_ball) {
                resolve_fields(g_cls_ball);
                dump_ball_fields();
            }
        }
        if (!g_fields_ready) return 0;

        lux_feed::Ball b{};
        uint64_t pid64 = 0;
        if (g_bf.off_pid) il2cpp::read_field(obj, g_bf.off_pid, pid64);
        b.pid = (uint32_t)pid64;

        il2cpp::Vector3 pos{};
        if (il2cpp::read_field(obj, g_bf.off_pos, pos)) { b.x = pos.x; b.y = pos.y; }
        if (g_bf.off_r) il2cpp::read_field(obj, g_bf.off_r, b.r);
        if (g_bf.off_bid) il2cpp::read_field(obj, g_bf.off_bid, b.bid);
        if (g_bf.off_spawn) il2cpp::read_field(obj, g_bf.off_spawn, b.spawnTime);
        if (g_bf.off_mass) il2cpp::read_field(obj, g_bf.off_mass, b.mass);
        if (g_bf.off_nvx) il2cpp::read_field(obj, g_bf.off_nvx, b.nvx);
        if (g_bf.off_nvy) il2cpp::read_field(obj, g_bf.off_nvy, b.nvy);
        if (g_bf.off_cells) il2cpp::read_field(obj, g_bf.off_cells, b.cells);
        out.push_back(b);
    }
    return out.size();
}

} // namespace lux_feed_bind
