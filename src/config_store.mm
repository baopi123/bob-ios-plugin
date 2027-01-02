#import <Foundation/Foundation.h>
#include "config_store.h"
#include <cstdio>
#include <cstring>
#include <unistd.h>

namespace bob_cfg {

static Settings g_settings;

Settings& get() { return g_settings; }

static NSString* legacy_config_path() {
    NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString* doc = dirs.firstObject;
    return doc.length > 0 ? [doc stringByAppendingPathComponent:@"bob_plugin_v23.cfg"] : nil;
}

static NSString* config_path() {
    NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
    NSString* cacheDir = dirs.firstObject ?: NSTemporaryDirectory();
    return [cacheDir stringByAppendingPathComponent:@"bob_plugin_v23.cfg"];
}

static bool save_impl();

void reset_defaults() {
    g_settings = Settings{};
    save();
}

void load() {
    bool migrated_from_legacy = false;
    FILE* fp = fopen(config_path().UTF8String, "r");
    if (!fp) {
        NSString* legacy = legacy_config_path();
        if (legacy.length > 0) {
            fp = fopen(legacy.UTF8String, "r");
            if (fp) migrated_from_legacy = true;
        }
    }
    if (!fp) return;
    int cfg_schema = 0;
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "fav_skins=", 10) == 0) {
            std::string val(line + 10);
            while (!val.empty() && (val.back() == '\n' || val.back() == '\r')) val.pop_back();
            g_settings.fav_skins = val;
            continue;
        }
        if (strncmp(line, "custom_arrow_fx=", 16) == 0) {
            std::string val(line + 16);
            while (!val.empty() && (val.back() == '\n' || val.back() == '\r')) val.pop_back();
            g_settings.custom_arrow_fx = val;
            continue;
        }
        char k[64] = {0};
        float fv = 0.0f;
        if (sscanf(line, "%63[^=]=%f", k, &fv) == 2) {
            int iv = (int)fv;
            if (!strcmp(k, "cfg_schema"))            cfg_schema = iv;
            else if (!strcmp(k, "view_enabled"))     g_settings.view_enabled = (iv != 0);
            else if (!strcmp(k, "desktop_view"))     g_settings.desktop_view = (iv != 0);
            else if (!strcmp(k, "view_smooth"))      g_settings.view_smooth = (iv != 0);
            else if (!strcmp(k, "view_scale"))       g_settings.view_scale = fv;
            else if (!strcmp(k, "desktop_scale"))    g_settings.desktop_scale = fv;
            else if (!strcmp(k, "name_size"))        g_settings.name_size = fv;
            else if (!strcmp(k, "name_rank"))        g_settings.name_rank = (iv != 0);
            else if (!strcmp(k, "spit_enabled"))     g_settings.spit_enabled = (iv != 0);
            else if (!strcmp(k, "spit_rate"))        g_settings.spit_rate = iv;
            else if (!strcmp(k, "spit_ms"))          g_settings.spit_ms = iv;
            else if (!strcmp(k, "spit_jitter_ms"))   g_settings.spit_jitter_ms = iv;
            else if (!strcmp(k, "spit_tap_burst"))   g_settings.spit_tap_burst = (iv != 0);
            else if (!strcmp(k, "after_spit"))       g_settings.after_spit = (iv != 0);
            else if (!strcmp(k, "split4_ms"))        g_settings.split4_ms = iv;
            else if (!strcmp(k, "split16_ms"))       g_settings.split16_ms = iv;
            else if (!strcmp(k, "active_combo"))     g_settings.active_combo = iv;
            else if (!strcmp(k, "joy_break"))        g_settings.joy_break = (iv != 0);
            else if (!strcmp(k, "joy_boost"))        g_settings.joy_boost = (iv != 0);
            else if (!strcmp(k, "joy_curve_mode"))   g_settings.joy_curve_mode = iv;
            else if (!strcmp(k, "joy_hud"))          g_settings.joy_hud = (iv != 0);
            else if (!strcmp(k, "joy_sensitivity"))  g_settings.joy_sensitivity = fv;
            else if (!strcmp(k, "joy_force_angle"))  g_settings.joy_force_angle = fv;
            else if (!strcmp(k, "skinless"))         g_settings.skinless = (iv != 0);
            else if (!strcmp(k, "skinless_in_match"))g_settings.skinless_in_match = (iv != 0);
            else if (!strcmp(k, "skin_override"))    g_settings.skin_override = (iv != 0);
            else if (!strcmp(k, "custom_icon_id"))   g_settings.custom_icon_id = iv;
            else if (!strcmp(k, "custom_equip_type"))g_settings.custom_equip_type = iv;
            else if (!strcmp(k, "custom_morph_id"))  g_settings.custom_morph_id = iv;
            else if (!strcmp(k, "custom_team_id"))   g_settings.custom_team_id = iv;
            else if (!strcmp(k, "custom_audio_id"))  g_settings.custom_audio_id = iv;
            else if (!strcmp(k, "block_update"))     g_settings.block_update = (iv != 0);
            else if (!strcmp(k, "anti_record"))      g_settings.anti_record = (iv != 0);
            else if (!strcmp(k, "fab_match_only"))   g_settings.fab_match_only = (iv != 0);
            else if (!strcmp(k, "unban_voice"))      g_settings.unban_voice = (iv != 0);
            else if (!strcmp(k, "time_scale"))       g_settings.time_scale = fv;
            else if (!strcmp(k, "target_fps"))       g_settings.target_fps = iv;
            else if (!strcmp(k, "show_fab_spit"))    g_settings.show_fab_spit = (iv != 0);
            else if (!strcmp(k, "show_fab_split16")) g_settings.show_fab_split16 = (iv != 0);
            else if (!strcmp(k, "show_fab_combo"))   g_settings.show_fab_combo = (iv != 0);
            else if (!strcmp(k, "fab_lock_pos"))     g_settings.fab_lock_pos = (iv != 0);
            else if (!strcmp(k, "haptic_feedback"))  g_settings.haptic_feedback = (iv != 0);
            else if (!strcmp(k, "last_tab"))         g_settings.last_tab = iv;
            else if (!strcmp(k, "fab_scale"))        g_settings.fab_scale = fv;
            else if (!strcmp(k, "fab_alpha"))        g_settings.fab_alpha = fv;
            else if (!strcmp(k, "fab_main_rx"))      g_settings.fab_main_rx = fv;
            else if (!strcmp(k, "fab_main_ry"))      g_settings.fab_main_ry = fv;
            else if (!strcmp(k, "fab_spit_rx"))      g_settings.fab_spit_rx = fv;
            else if (!strcmp(k, "fab_spit_ry"))      g_settings.fab_spit_ry = fv;
            else if (!strcmp(k, "fab_split16_rx"))   g_settings.fab_split16_rx = fv;
            else if (!strcmp(k, "fab_split16_ry"))   g_settings.fab_split16_ry = fv;
            else if (!strcmp(k, "fab_combo_rx"))     g_settings.fab_combo_rx = fv;
            else if (!strcmp(k, "fab_combo_ry"))     g_settings.fab_combo_ry = fv;
        }
    }
    fclose(fp);

    // 自动迁移旧版配置（schema 41: 默认关闭常驻修改项，恢复干净基线，仍可在面板手动开启）
    bool saved_ok = false;
    if (cfg_schema < 41) {
        g_settings.view_enabled = false;
        g_settings.desktop_view = false;
        g_settings.skinless = false;
        g_settings.skinless_in_match = false;
        g_settings.block_update = false;
        if (g_settings.view_scale > 2.00f || g_settings.view_scale < 1.00f) g_settings.view_scale = 1.65f;
        if (g_settings.desktop_scale > 2.00f || g_settings.desktop_scale < 1.20f) g_settings.desktop_scale = 1.80f;
        if (g_settings.spit_ms < 12 || g_settings.spit_ms > 150) g_settings.spit_ms = 25;
        if (g_settings.spit_jitter_ms < 0) g_settings.spit_jitter_ms = 3;
        if (g_settings.split16_ms < 25) g_settings.split16_ms = 40;
        if (g_settings.joy_force_angle < 5.0f) g_settings.joy_force_angle = 12.0f;
        saved_ok = save_impl();
    } else {
        if (g_settings.view_scale > 2.00f) g_settings.view_scale = 2.00f;
        if (g_settings.desktop_scale > 2.00f) g_settings.desktop_scale = 2.00f;
        if (g_settings.spit_ms < 12) g_settings.spit_ms = 12;
        if (g_settings.split16_ms < 25) g_settings.split16_ms = 25;
        if (migrated_from_legacy) {
            saved_ok = save_impl();
        }
    }
    if (migrated_from_legacy && saved_ok) {
        NSString* legacy = legacy_config_path();
        if (legacy.length > 0 && legacy.fileSystemRepresentation) {
            (void)unlink(legacy.fileSystemRepresentation);
        }
    }
}

static bool save_impl() {
    FILE* fp = fopen(config_path().UTF8String, "w");
    if (!fp) return false;
    fprintf(fp, "cfg_schema=41\n");
    fprintf(fp, "view_enabled=%d\n",      g_settings.view_enabled ? 1 : 0);
    fprintf(fp, "desktop_view=%d\n",      g_settings.desktop_view ? 1 : 0);
    fprintf(fp, "view_smooth=%d\n",       g_settings.view_smooth ? 1 : 0);
    fprintf(fp, "view_scale=%.2f\n",      g_settings.view_scale);
    fprintf(fp, "desktop_scale=%.2f\n",   g_settings.desktop_scale);
    fprintf(fp, "name_size=%.2f\n",       g_settings.name_size);
    fprintf(fp, "name_rank=%d\n",         g_settings.name_rank ? 1 : 0);
    fprintf(fp, "spit_enabled=%d\n",      g_settings.spit_enabled ? 1 : 0);
    fprintf(fp, "spit_rate=%d\n",         g_settings.spit_rate);
    fprintf(fp, "spit_ms=%d\n",           g_settings.spit_ms);
    fprintf(fp, "spit_jitter_ms=%d\n",    g_settings.spit_jitter_ms);
    fprintf(fp, "spit_tap_burst=%d\n",    g_settings.spit_tap_burst ? 1 : 0);
    fprintf(fp, "after_spit=%d\n",        g_settings.after_spit ? 1 : 0);
    fprintf(fp, "split4_ms=%d\n",         g_settings.split4_ms);
    fprintf(fp, "split16_ms=%d\n",        g_settings.split16_ms);
    fprintf(fp, "active_combo=%d\n",      g_settings.active_combo);
    fprintf(fp, "joy_break=%d\n",         g_settings.joy_break ? 1 : 0);
    fprintf(fp, "joy_boost=%d\n",         g_settings.joy_boost ? 1 : 0);
    fprintf(fp, "joy_curve_mode=%d\n",    g_settings.joy_curve_mode);
    fprintf(fp, "joy_hud=%d\n",           g_settings.joy_hud ? 1 : 0);
    fprintf(fp, "joy_sensitivity=%.2f\n", g_settings.joy_sensitivity);
    fprintf(fp, "joy_force_angle=%.2f\n", g_settings.joy_force_angle);
    fprintf(fp, "skinless=%d\n",          g_settings.skinless ? 1 : 0);
    fprintf(fp, "skinless_in_match=%d\n", g_settings.skinless_in_match ? 1 : 0);
    fprintf(fp, "skin_override=%d\n",     g_settings.skin_override ? 1 : 0);
    fprintf(fp, "custom_icon_id=%d\n",    g_settings.custom_icon_id);
    fprintf(fp, "custom_equip_type=%d\n", g_settings.custom_equip_type);
    fprintf(fp, "custom_morph_id=%d\n",   g_settings.custom_morph_id);
    fprintf(fp, "custom_team_id=%d\n",    g_settings.custom_team_id);
    fprintf(fp, "custom_audio_id=%d\n",   g_settings.custom_audio_id);
    fprintf(fp, "custom_arrow_fx=%s\n",   g_settings.custom_arrow_fx.c_str());
    fprintf(fp, "block_update=%d\n",      g_settings.block_update ? 1 : 0);
    fprintf(fp, "anti_record=%d\n",       g_settings.anti_record ? 1 : 0);
    fprintf(fp, "fab_match_only=%d\n",    g_settings.fab_match_only ? 1 : 0);
    fprintf(fp, "unban_voice=%d\n",       g_settings.unban_voice ? 1 : 0);
    fprintf(fp, "time_scale=%.2f\n",      g_settings.time_scale);
    fprintf(fp, "target_fps=%d\n",        g_settings.target_fps);
    fprintf(fp, "show_fab_spit=%d\n",     g_settings.show_fab_spit ? 1 : 0);
    fprintf(fp, "show_fab_split16=%d\n",  g_settings.show_fab_split16 ? 1 : 0);
    fprintf(fp, "show_fab_combo=%d\n",    g_settings.show_fab_combo ? 1 : 0);
    fprintf(fp, "fab_lock_pos=%d\n",      g_settings.fab_lock_pos ? 1 : 0);
    fprintf(fp, "haptic_feedback=%d\n",   g_settings.haptic_feedback ? 1 : 0);
    fprintf(fp, "last_tab=%d\n",          g_settings.last_tab);
    fprintf(fp, "fab_scale=%.2f\n",       g_settings.fab_scale);
    fprintf(fp, "fab_alpha=%.2f\n",       g_settings.fab_alpha);
    fprintf(fp, "fab_main_rx=%.4f\n",     g_settings.fab_main_rx);
    fprintf(fp, "fab_main_ry=%.4f\n",     g_settings.fab_main_ry);
    fprintf(fp, "fab_spit_rx=%.4f\n",     g_settings.fab_spit_rx);
    fprintf(fp, "fab_spit_ry=%.4f\n",     g_settings.fab_spit_ry);
    fprintf(fp, "fab_split16_rx=%.4f\n",  g_settings.fab_split16_rx);
    fprintf(fp, "fab_split16_ry=%.4f\n",  g_settings.fab_split16_ry);
    fprintf(fp, "fab_combo_rx=%.4f\n",    g_settings.fab_combo_rx);
    fprintf(fp, "fab_combo_ry=%.4f\n",    g_settings.fab_combo_ry);
    fprintf(fp, "fav_skins=%s\n",         g_settings.fav_skins.c_str());
    bool ok = (ferror(fp) == 0);
    if (fclose(fp) != 0) ok = false;
    return ok;
}

void save() {
    (void)save_impl();
}

} // namespace bob_cfg
