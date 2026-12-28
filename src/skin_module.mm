#include "skin_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"

namespace skin_mod {

namespace {
il2cpp::Class*     g_cls_res = nullptr;
il2cpp::FieldInfo* g_f_disable_skin = nullptr;

il2cpp::Class*     g_cls_draw = nullptr;
il2cpp::FieldInfo* g_f_atime = nullptr;

il2cpp::Class*     g_cls_snay = nullptr;
il2cpp::FieldInfo* g_f_radius_ani = nullptr;

bool  g_has_orig_atime = false;
float g_orig_atime = 0.0f;
bool  g_has_orig_snay = false;
float g_orig_snay = 0.0f;
} // namespace

void init_symbols() {
    const auto& sym = cloud_upd::symbols();
    if (!g_cls_res) {
        g_cls_res = il2cpp::find_class("", sym.res_mgr_class.c_str());
        if (g_cls_res) {
            g_f_disable_skin = il2cpp::find_field(g_cls_res, sym.disable_skin_field.c_str());
        }
    }
    if (!g_cls_draw) {
        g_cls_draw = il2cpp::find_class("", "DrawCircle");
        if (g_cls_draw) {
            g_f_atime = il2cpp::find_field(g_cls_draw, "ATime");
        }
    }
    if (!g_cls_snay) {
        g_cls_snay = il2cpp::find_class("Config.ConfigObj", "SnayBallConfig");
        if (g_cls_snay) {
            g_f_radius_ani = il2cpp::find_field(g_cls_snay, "radiusanitimeFen");
        }
    }
}

bool is_ready() { return g_f_disable_skin != nullptr; }

void apply_skinless(bool enabled) {
    init_symbols();
    if (!g_f_disable_skin) return;
    uint8_t flag = enabled ? 1 : 0;
    il2cpp::set_static_field_value(g_f_disable_skin, &flag);
}

void restore_default() {
    apply_skinless(false);
    if (g_f_atime && g_has_orig_atime) {
        float v = g_orig_atime;
        il2cpp::set_static_field_value(g_f_atime, &v);
    }
    if (g_f_radius_ani && g_has_orig_snay) {
        float v = g_orig_snay;
        il2cpp::set_static_field_value(g_f_radius_ani, &v);
    }
}

void tick_apply() {
    const auto& cfg = bob_cfg::get();
    apply_skinless(cfg.skinless);

    // Optional merge animation speed tweak (only modify when user changed from default 0.15)
    if (g_f_atime) {
        if (!g_has_orig_atime) {
            if (il2cpp::get_static_field_value(g_f_atime, &g_orig_atime) && g_orig_atime > 0.0f) {
                g_has_orig_atime = true;
            }
        }
        if (cfg.merge_anim > 0.005f && cfg.merge_anim < 0.145f) {
            float v = cfg.merge_anim;
            il2cpp::set_static_field_value(g_f_atime, &v);
        } else if (g_has_orig_atime && cfg.merge_anim >= 0.145f) {
            float v = g_orig_atime;
            il2cpp::set_static_field_value(g_f_atime, &v);
        }
    }
    if (g_f_radius_ani) {
        if (!g_has_orig_snay) {
            if (il2cpp::get_static_field_value(g_f_radius_ani, &g_orig_snay) && g_orig_snay > 0.0f) {
                g_has_orig_snay = true;
            }
        }
        if (cfg.merge_anim > 0.005f && cfg.merge_anim < 0.145f) {
            float v = cfg.merge_anim;
            il2cpp::set_static_field_value(g_f_radius_ani, &v);
        } else if (g_has_orig_snay && cfg.merge_anim >= 0.145f) {
            float v = g_orig_snay;
            il2cpp::set_static_field_value(g_f_radius_ani, &v);
        }
    }
}

} // namespace skin_mod
