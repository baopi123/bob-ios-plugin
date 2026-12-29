#include "spit_module.h"
#include "config_store.h"
#include "cloud_updater.h"
#include "il2cpp_bridge.h"
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <cstring>

namespace spit_mod {

namespace {
struct VerifiedMethod {
    const il2cpp::MethodInfo* mi = nullptr;
    bool is_static = false;
    int  param0_type = -1;
    int  ret_type = -1;
    const char* tag = nullptr;
};

struct CdField {
    size_t offset = 0;
    int    type_enum = -1; // 0x0d = double (8B), 0x0c = float (4B)
};

il2cpp::Class* g_cls_core = nullptr;
VerifiedMethod g_m_free_press;
VerifiedMethod g_m_spit_0;

constexpr int kMaxCdFields = 8;
CdField g_cd_fields[kMaxCdFields];
int     g_cd_count = 0;
size_t  g_off_auto_bool = 0; // AutoSpiting / PlayerSpiting bool fallback

std::atomic<bool>     g_holding{false};
std::atomic<int>      g_burst_rem{0};
std::atomic<uint32_t> g_sent_count{0};
uint64_t              g_last_fire_ms = 0;
uint32_t              g_rng_state = 0x13579bdfu;
bool                  g_was_pressed = false;
int                   g_free_exc_streak = 0;
bool                  g_free_disabled = false;
int                   g_spit0_exc_streak = 0;
bool                  g_spit0_disabled = false;
const char*           g_mode_name = "NONE";

bool is_safe_primitive_ret(int rt) {
    return (rt == 0x01 || rt == 0x02 || rt == 0x08 || rt == 0x09 || rt == 0x0a || rt == 0x0b);
}

bool valid_core(void* core_inst) {
    if (!g_cls_core || !il2cpp::is_valid_ptr(core_inst)) return false;
    return il2cpp::is_instance_of(core_inst, g_cls_core);
}

bool str_icontains(const char* hay, const char* needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

void add_cd_field(size_t off, int ft) {
    if (g_cd_count >= kMaxCdFields || off < 0x20 || off >= 0x2000) return;
    if (ft != 0x0c && ft != 0x0d) return;
    for (int i = 0; i < g_cd_count; ++i) {
        if (g_cd_fields[i].offset == off) return;
    }
    g_cd_fields[g_cd_count++] = { off, ft };
}

void clear_spit_cd(void* core_inst) {
    if (!valid_core(core_inst) || g_cd_count <= 0) return;
    for (int i = 0; i < g_cd_count; ++i) {
        if (g_cd_fields[i].type_enum == 0x0d) {        // System.Double (8B)
            il2cpp::write_field<double>(core_inst, g_cd_fields[i].offset, 0.0);
        } else if (g_cd_fields[i].type_enum == 0x0c) { // System.Single (4B)
            il2cpp::write_field<float>(core_inst, g_cd_fields[i].offset, 0.0f);
        }
    }
}

void set_auto_bool(void* core_inst, bool on) {
    if (!valid_core(core_inst) || g_off_auto_bool < 0x20 || g_off_auto_bool >= 0x2000) return;
    il2cpp::write_field<uint8_t>(core_inst, g_off_auto_bool, on ? 1 : 0);
}

bool call_free_type_press(void* core_inst, bool pressed) {
    if (g_free_disabled || !g_m_free_press.mi || !valid_core(core_inst)) return false;
    void* target = g_m_free_press.is_static ? nullptr : core_inst;
    il2cpp::Object* exc = nullptr;
    if (g_m_free_press.param0_type == 0x02) { // System.Boolean
        uint8_t b = pressed ? 1 : 0;
        void* args[1] = { &b };
        il2cpp::runtime_invoke(g_m_free_press.mi, target, args, &exc);
    } else if (g_m_free_press.param0_type == 0x08) { // System.Int32
        int32_t v = pressed ? 1 : 0;
        void* args[1] = { &v };
        il2cpp::runtime_invoke(g_m_free_press.mi, target, args, &exc);
    } else {
        return false;
    }
    if (exc != nullptr) {
        if (++g_free_exc_streak >= 3) g_free_disabled = true;
        return false;
    }
    g_free_exc_streak = 0;
    return true;
}

bool call_spit_0(void* core_inst) {
    if (g_spit0_disabled || !g_m_spit_0.mi || !valid_core(core_inst)) return false;
    void* target = g_m_spit_0.is_static ? nullptr : core_inst;
    il2cpp::Object* exc = nullptr;
    il2cpp::runtime_invoke(g_m_spit_0.mi, target, nullptr, &exc);
    if (exc != nullptr) {
        if (++g_spit0_exc_streak >= 3) g_spit0_disabled = true;
        return false;
    }
    g_spit0_exc_streak = 0;
    return true;
}

int next_jitter(int max_jitter) {
    if (max_jitter <= 0) return 0;
    uint32_t x = g_rng_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    g_rng_state = x;
    int span = max_jitter * 2 + 1;
    return (int)(x % (uint32_t)span) - max_jitter;
}
} // namespace

void init_symbols() {
    if (g_cls_core) return;
    const auto& sym = cloud_upd::symbols();
    g_cls_core = il2cpp::find_class("", sym.core_center_class.c_str());
    if (!g_cls_core) return;

    // 1. Primary: FreeTypePress(bool/int) — 游戏原生吐球按钮唯一官方入口
    if (const il2cpp::MethodInfo* mi = il2cpp::find_method(g_cls_core, "FreeTypePress", 1)) {
        int pt = il2cpp::method_param_type(mi, 0);
        int rt = il2cpp::method_return_type(mi);
        if ((pt == 0x02 || pt == 0x08) && is_safe_primitive_ret(rt)) {
            g_m_free_press.mi = mi;
            g_m_free_press.is_static = il2cpp::method_is_static(mi);
            g_m_free_press.param0_type = pt;
            g_m_free_press.ret_type = rt;
            g_m_free_press.tag = "FreePress";
        }
    }

    // 2. Secondary: 0-arg C# spit pipeline (strictly verified primitive return; exclude legacy no-op SendSpit)
    struct Cand { const char* name; const char* tag; };
    static const Cand kSpit0[] = {
        { "AutoSpiting", "AutoSpit" },
        { "SendSpiting", "Spiting"  },
        { "OnFeed",      "OnFeed"   },
    };
    for (const auto& c : kSpit0) {
        const il2cpp::MethodInfo* mi = il2cpp::find_method(g_cls_core, c.name, 0);
        if (!mi) continue;
        int rt = il2cpp::method_return_type(mi);
        if (is_safe_primitive_ret(rt)) {
            g_m_spit_0.mi = mi;
            g_m_spit_0.is_static = il2cpp::method_is_static(mi);
            g_m_spit_0.ret_type = rt;
            g_m_spit_0.tag = c.tag;
            break;
        }
    }

    // 3. Dynamically discover ALL verified non-static float/double spit cooldown fields on GameCoreCenter
    if (il2cpp::FieldInfo* f_cd = il2cpp::find_field(g_cls_core, "lastSendSpiting")) {
        if (!il2cpp::field_is_static(f_cd)) {
            add_cd_field(il2cpp::get_field_offset(f_cd), il2cpp::field_type_enum(f_cd));
        }
    }
    void* iter = nullptr;
    while (il2cpp::FieldInfo* f = il2cpp::next_field(g_cls_core, &iter)) {
        if (il2cpp::field_is_static(f)) continue;
        const char* fn = il2cpp::field_get_name(f);
        if (!fn) continue;
        int ft = il2cpp::field_type_enum(f);
        if ((ft == 0x0c || ft == 0x0d) &&
            (str_icontains(fn, "spit") || str_icontains(fn, "feed")) &&
            (str_icontains(fn, "last") || str_icontains(fn, "time") || str_icontains(fn, "cd") || str_icontains(fn, "delta")) &&
            !str_icontains(fn, "max") && !str_icontains(fn, "total") && !str_icontains(fn, "count")) {
            add_cd_field(il2cpp::get_field_offset(f), ft);
        } else if (ft == 0x02 && g_off_auto_bool == 0 &&
                   (strcmp(fn, "AutoSpiting") == 0 || strcmp(fn, "PlayerSpiting") == 0)) {
            size_t off = il2cpp::get_field_offset(f);
            if (off >= 0x20 && off < 0x2000) g_off_auto_bool = off;
        }
    }

    if (g_m_free_press.mi)      g_mode_name = g_m_free_press.tag;
    else if (g_m_spit_0.mi)     g_mode_name = g_m_spit_0.tag;
    else if (g_off_auto_bool)   g_mode_name = "FlagSpit";
}

bool is_ready() {
    return g_m_free_press.mi != nullptr || g_m_spit_0.mi != nullptr || g_off_auto_bool != 0;
}

const char* mode_tag() { return g_mode_name; }
int cd_field_count()   { return g_cd_count; }
void set_holding(bool holding) { g_holding.store(holding); }
bool is_holding() { return g_holding.load(); }
void fire_burst(int count) { if (count > 0) g_burst_rem.store(count); }
uint32_t sent_count() { return g_sent_count.load(); }

bool fire_once(void* core_inst, uint32_t self_pid) {
    if (self_pid == 0 || !il2cpp::is_valid_ptr(core_inst)) return false;
    init_symbols();
    if (!valid_core(core_inst)) return false;

    // 1. 清空全部已验证的吐球冷却计时器（确保高刷/高速连吐不被原生 CD 拦截）
    clear_spit_cd(core_inst);

    bool fired = false;
    // 2. 优先走官方按钮入口脉冲（先松再按，既触发按下瞬发，又保持按住态驱动 Update 续发）
    if (!g_free_disabled && g_m_free_press.mi) {
        if (g_was_pressed) {
            call_free_type_press(core_inst, false);
        }
        fired = call_free_type_press(core_inst, true);
        if (fired) {
            g_was_pressed = true;
            g_mode_name = g_m_free_press.tag;
        }
    }
    // 3. 若 FreeTypePress 不可用或抛出异常，无缝自愈降级到 0 参 C# 吐球方法或状态标志
    if (!fired && !g_spit0_disabled && g_m_spit_0.mi) {
        fired = call_spit_0(core_inst);
        if (fired) g_mode_name = g_m_spit_0.tag;
    }
    if (!fired && g_off_auto_bool) {
        set_auto_bool(core_inst, true);
        g_was_pressed = true;
        g_mode_name = "FlagSpit";
        fired = true;
    }

    if (fired) g_sent_count.fetch_add(1);
    return fired;
}

void tick_frame(uint64_t now_ms, void* core_inst, uint32_t self_pid) {
    const auto& cfg = bob_cfg::get();
    bool burst = (g_burst_rem.load() > 0);
    bool want = (g_holding.load() || cfg.spit_enabled || burst);

    if (self_pid != 0 && il2cpp::is_valid_ptr(core_inst)) {
        init_symbols();
        if (valid_core(core_inst)) {
            if (!want && g_was_pressed) {
                call_free_type_press(core_inst, false);
                if (g_off_auto_bool) set_auto_bool(core_inst, false);
                g_was_pressed = false;
            }
        }
    } else if (g_was_pressed) {
        g_was_pressed = false;
    }

    if (!want || self_pid == 0) return;

    int base_ms = (cfg.spit_ms > 0) ? cfg.spit_ms : (1000 / (cfg.spit_rate > 0 ? cfg.spit_rate : 15));
    int delay_ms = base_ms + next_jitter(cfg.spit_jitter_ms);
    if (delay_ms < 12) delay_ms = 12;

    if (!g_was_pressed || (now_ms - g_last_fire_ms >= (uint64_t)delay_ms)) {
        g_last_fire_ms = now_ms;
        fire_once(core_inst, self_pid);
        if (burst) {
            int rem = g_burst_rem.load();
            if (rem > 0) g_burst_rem.store(rem - 1);
        }
    }
}

} // namespace spit_mod
