#include "il2cpp_bridge.h"
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <atomic>
#include <cstring>

namespace il2cpp {

namespace {
using fn_domain_get_t              = Domain* (*)();
using fn_domain_get_assemblies_t   = const Assembly** (*)(const Domain*, size_t*);
using fn_assembly_get_image_t      = const Image* (*)(const Assembly*);
using fn_class_from_name_t         = Class* (*)(const Image*, const char*, const char*);
using fn_class_get_parent_t        = Class* (*)(Class*);
using fn_object_get_class_t        = Class* (*)(void*);
using fn_class_get_field_t         = FieldInfo* (*)(Class*, const char*);
using fn_class_get_fields_t        = FieldInfo* (*)(Class*, void**);
using fn_field_get_flags_t         = int (*)(FieldInfo*);
using fn_field_get_name_t          = const char* (*)(FieldInfo*);
using fn_field_get_offset_t        = size_t (*)(FieldInfo*);
using fn_field_static_get_t        = void (*)(FieldInfo*, void*);
using fn_field_static_set_t        = void (*)(FieldInfo*, void*);
using fn_class_get_method_t        = const MethodInfo* (*)(Class*, const char*, int);
using fn_runtime_invoke_t          = Object* (*)(const MethodInfo*, void*, void**, Object**);
using fn_thread_attach_t           = Thread* (*)(Domain*);
using fn_image_get_class_count_t   = size_t (*)(const Image*);
using fn_image_get_class_t         = Class* (*)(const Image*, size_t);
using fn_class_get_name_t          = const char* (*)(Class*);
using fn_string_chars_t            = const uint16_t* (*)(void*);
using fn_string_length_t           = int32_t (*)(void*);
using fn_string_new_t              = void* (*)(const char*);
using fn_class_is_subclass_of_t    = bool (*)(Class*, Class*, bool);
using fn_field_get_type_t          = const void* (*)(FieldInfo*);
using fn_method_get_param_t        = const void* (*)(const MethodInfo*, uint32_t);
using fn_method_get_return_type_t  = const void* (*)(const MethodInfo*);
using fn_method_get_flags_t        = uint32_t (*)(const MethodInfo*, uint32_t*);
using fn_type_get_type_t           = int (*)(const void*);
using fn_resolve_icall_t           = void* (*)(const char*);

void*                      g_uf_handle = nullptr;
uintptr_t                  g_uf_base = 0;
fn_domain_get_t            p_domain_get = nullptr;
fn_domain_get_assemblies_t p_domain_get_assemblies = nullptr;
fn_assembly_get_image_t    p_assembly_get_image = nullptr;
fn_class_from_name_t       p_class_from_name = nullptr;
fn_class_get_parent_t      p_class_get_parent = nullptr;
fn_object_get_class_t      p_object_get_class = nullptr;
fn_class_get_field_t       p_class_get_field = nullptr;
fn_class_get_fields_t      p_class_get_fields = nullptr;
fn_field_get_flags_t       p_field_get_flags = nullptr;
fn_field_get_name_t        p_field_get_name = nullptr;
fn_field_get_offset_t      p_field_get_offset = nullptr;
fn_field_static_get_t      p_field_static_get = nullptr;
fn_field_static_set_t      p_field_static_set = nullptr;
fn_class_get_method_t      p_class_get_method = nullptr;
fn_runtime_invoke_t        p_runtime_invoke = nullptr;
fn_thread_attach_t         p_thread_attach = nullptr;
fn_image_get_class_count_t p_image_get_class_count = nullptr;
fn_image_get_class_t       p_image_get_class = nullptr;
fn_class_get_name_t        p_class_get_name = nullptr;
fn_string_chars_t          p_string_chars = nullptr;
fn_string_length_t         p_string_length = nullptr;
fn_string_new_t            p_string_new = nullptr;
fn_class_is_subclass_of_t  p_class_is_subclass_of = nullptr;
fn_field_get_type_t        p_field_get_type = nullptr;
fn_method_get_param_t      p_method_get_param = nullptr;
fn_method_get_return_type_t p_method_get_return_type = nullptr;
fn_method_get_flags_t      p_method_get_flags = nullptr;
fn_type_get_type_t         p_type_get_type = nullptr;
fn_resolve_icall_t         p_resolve_icall = nullptr;
std::atomic<void*>         g_captured_scene_mgr{nullptr};
bool g_ready = false;

void locate_unity_framework() {
    if (g_uf_handle && g_uf_base) return;
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; ++i) {
        const char* img_name = _dyld_get_image_name(i);
        if (img_name && strstr(img_name, "UnityFramework") != nullptr) {
            if (!g_uf_base) {
                g_uf_base = reinterpret_cast<uintptr_t>(_dyld_get_image_header(i));
            }
            if (!g_uf_handle) {
                g_uf_handle = dlopen(img_name, RTLD_NOLOAD | RTLD_LAZY);
            }
            break;
        }
    }
    if (!g_uf_handle) {
        g_uf_handle = dlopen("@rpath/UnityFramework.framework/UnityFramework", RTLD_NOLOAD | RTLD_LAZY);
    }
    if (!g_uf_handle) {
        g_uf_handle = dlopen("@executable_path/Frameworks/UnityFramework.framework/UnityFramework", RTLD_NOLOAD | RTLD_LAZY);
    }
}

void* resolve_symbol_with_va(const char* sym_name, uintptr_t fallback_va) {
    locate_unity_framework();
    void* p = g_uf_handle ? dlsym(g_uf_handle, sym_name) : nullptr;
    if (!p) p = dlsym(RTLD_DEFAULT, sym_name);
    if (!p && g_uf_base && fallback_va) {
        p = reinterpret_cast<void*>(g_uf_base + fallback_va);
    }
    return p;
}
} // namespace

void* resolve_uf_symbol(const char* sym_name) {
    if (!sym_name) return nullptr;
    uintptr_t fallback_va = 0;
    if (strcmp(sym_name, "SendSceneCmd") == 0)              fallback_va = 0x27dd08;
    else if (strcmp(sym_name, "UdpSend") == 0)              fallback_va = 0x1c3d178;
    else if (strcmp(sym_name, "UdpSendOpt") == 0)           fallback_va = 0x1c3d408;
    else if (strcmp(sym_name, "FeedType") == 0)             fallback_va = 0x1c3dd94;
    else if (strcmp(sym_name, "SceneMgr_sendFeedCmd") == 0) fallback_va = 0x1c41208;
    return resolve_symbol_with_va(sym_name, fallback_va);
}

void* resolve_icall(const char* name) {
    if (!name || !p_resolve_icall) return nullptr;
    return p_resolve_icall(name);
}

bool init() {
    if (g_ready) return true;
    p_domain_get            = (fn_domain_get_t)resolve_symbol_with_va("il2cpp_domain_get", 0x1712364);
    p_domain_get_assemblies = (fn_domain_get_assemblies_t)resolve_symbol_with_va("il2cpp_domain_get_assemblies", 0x1712370);
    p_assembly_get_image    = (fn_assembly_get_image_t)resolve_symbol_with_va("il2cpp_assembly_get_image", 0x1711da4);
    p_class_from_name       = (fn_class_from_name_t)resolve_symbol_with_va("il2cpp_class_from_name", 0x1711ddc);
    p_class_get_parent      = (fn_class_get_parent_t)resolve_symbol_with_va("il2cpp_class_get_parent", 0x1711e10);
    p_object_get_class      = (fn_object_get_class_t)resolve_symbol_with_va("il2cpp_object_get_class", 0x1712814);
    p_class_get_field       = (fn_class_get_field_t)resolve_symbol_with_va("il2cpp_class_get_field_from_name", 0x1711dfc);
    p_class_get_fields      = (fn_class_get_fields_t)resolve_symbol_with_va("il2cpp_class_get_fields", 0x1711de8);
    p_field_get_flags       = (fn_field_get_flags_t)resolve_symbol_with_va("il2cpp_field_get_flags", 0x17125e8);
    p_field_get_name        = (fn_field_get_name_t)resolve_symbol_with_va("il2cpp_field_get_name", 0x17125e4);
    p_field_get_offset      = (fn_field_get_offset_t)resolve_symbol_with_va("il2cpp_field_get_offset", 0x17125f0);
    p_field_static_get      = (fn_field_static_get_t)resolve_symbol_with_va("il2cpp_field_static_get_value", 0x171260c);
    p_field_static_set      = (fn_field_static_set_t)resolve_symbol_with_va("il2cpp_field_static_set_value", 0x1712610);
    p_class_get_method      = (fn_class_get_method_t)resolve_symbol_with_va("il2cpp_class_get_method_from_name", 0x1711e04);
    p_runtime_invoke        = (fn_runtime_invoke_t)resolve_symbol_with_va("il2cpp_runtime_invoke", 0x1712870);
    p_thread_attach         = (fn_thread_attach_t)resolve_symbol_with_va("il2cpp_thread_attach", 0x17128a8);
    p_image_get_class_count = (fn_image_get_class_count_t)resolve_symbol_with_va("il2cpp_image_get_class_count", 0x1712b74);
    p_image_get_class       = (fn_image_get_class_t)resolve_symbol_with_va("il2cpp_image_get_class", 0x1712b8c);
    p_class_get_name        = (fn_class_get_name_t)resolve_symbol_with_va("il2cpp_class_get_name", 0x1711e08);
    p_string_chars          = (fn_string_chars_t)resolve_symbol_with_va("il2cpp_string_chars", 0x1712888);
    p_string_length         = (fn_string_length_t)resolve_symbol_with_va("il2cpp_string_length", 0x1712884);
    p_string_new            = (fn_string_new_t)resolve_symbol_with_va("il2cpp_string_new", 0x171288c);
    p_class_is_subclass_of  = (fn_class_is_subclass_of_t)resolve_symbol_with_va("il2cpp_class_is_subclass_of", 0x1711dcc);
    p_field_get_type        = (fn_field_get_type_t)resolve_symbol_with_va("il2cpp_field_get_type", 0x17125f4);
    p_method_get_param      = (fn_method_get_param_t)resolve_symbol_with_va("il2cpp_method_get_param", 0x1712798);
    p_method_get_return_type = (fn_method_get_return_type_t)resolve_symbol_with_va("il2cpp_method_get_return_type", 0x1712778);
    p_method_get_flags      = (fn_method_get_flags_t)resolve_symbol_with_va("il2cpp_method_get_flags", 0x17127a8);
    p_type_get_type         = (fn_type_get_type_t)resolve_symbol_with_va("il2cpp_type_get_type", 0x1712908);
    p_resolve_icall         = (fn_resolve_icall_t)resolve_symbol_with_va("il2cpp_resolve_icall", 0x1711d78);

    if (p_domain_get && p_domain_get_assemblies && p_assembly_get_image &&
        p_class_from_name && p_class_get_field && p_field_get_offset) {
        Domain* dom = p_domain_get();
        if (dom) {
            size_t count = 0;
            const Assembly** asms = p_domain_get_assemblies(dom, &count);
            if (asms && count > 5) {
                g_ready = true;
            }
        }
    }
    return g_ready;
}

bool is_ready() { return g_ready; }

Thread* thread_attach() {
    if (!g_ready || !p_thread_attach || !p_domain_get) return nullptr;
    Domain* dom = p_domain_get();
    return dom ? p_thread_attach(dom) : nullptr;
}

Class* object_get_class(void* obj) {
    if (!g_ready || !is_valid_ptr(obj) || !p_object_get_class) return nullptr;
    return p_object_get_class(obj);
}

Class* class_get_parent(Class* klass) {
    if (!g_ready || !is_valid_ptr(klass) || !p_class_get_parent) return nullptr;
    return p_class_get_parent(klass);
}

bool is_instance_of(void* obj, Class* base_cls) {
    if (!g_ready || !base_cls || !is_valid_ptr(obj) || !p_object_get_class) return false;
    Class* oc = p_object_get_class(obj);
    if (!is_valid_ptr(oc)) return false;
    if (oc == base_cls) return true;
    if (p_class_is_subclass_of) return p_class_is_subclass_of(oc, base_cls, false);
    Class* cur = oc;
    for (int d = 0; d < 8 && cur; ++d) {
        if (cur == base_cls) return true;
        cur = p_class_get_parent ? p_class_get_parent(cur) : nullptr;
    }
    return false;
}

int field_type_enum(FieldInfo* field) {
    if (!g_ready || !field || !p_field_get_type || !p_type_get_type) return -1;
    const void* t = p_field_get_type(field);
    if (!is_valid_ptr(t)) return -1;
    return p_type_get_type(t);
}

int method_param_type(const MethodInfo* method, uint32_t index) {
    if (!g_ready || !method || !p_method_get_param || !p_type_get_type) return -1;
    const void* t = p_method_get_param(method, index);
    if (!is_valid_ptr(t)) return -1;
    return p_type_get_type(t);
}

int method_return_type(const MethodInfo* method) {
    if (!g_ready || !method || !p_method_get_return_type || !p_type_get_type) return -1;
    const void* t = p_method_get_return_type(method);
    if (!is_valid_ptr(t)) return -1;
    return p_type_get_type(t);
}

bool method_is_static(const MethodInfo* method) {
    if (!g_ready || !method || !p_method_get_flags) return false;
    uint32_t iflags = 0;
    uint32_t flags = p_method_get_flags(method, &iflags);
    return (flags & 0x0010u) != 0; // METHOD_ATTRIBUTE_STATIC
}

void set_captured_scene_mgr(void* mgr) {
    g_captured_scene_mgr.store(mgr, std::memory_order_release);
}

void* get_captured_scene_mgr() {
    return g_captured_scene_mgr.load(std::memory_order_acquire);
}

std::string read_string(void* str_obj) {
    if (!g_ready || !is_valid_ptr(str_obj) || !p_string_chars || !p_string_length) return {};
    int32_t len = p_string_length(str_obj);
    if (len <= 0 || len > 512) return {};
    const uint16_t* chars = p_string_chars(str_obj);
    if (!is_valid_ptr(chars)) return {};
    std::string out;
    out.reserve((size_t)len * 3);
    for (int32_t i = 0; i < len; ++i) {
        uint32_t cp = chars[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < len) {
            uint32_t lo = chars[i + 1];
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                ++i;
            }
        }
        if (cp < 0x80) {
            out.push_back((char)cp);
        } else if (cp < 0x800) {
            out.push_back((char)(0xC0 | (cp >> 6)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back((char)(0xE0 | (cp >> 12)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        } else {
            out.push_back((char)(0xF0 | (cp >> 18)));
            out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back((char)(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

void* new_string(const char* utf8) {
    if (!g_ready || !utf8 || !p_string_new) return nullptr;
    return p_string_new(utf8);
}

Class* find_class(const char* name_space, const char* class_name) {
    if (!g_ready || !class_name) return nullptr;
    Domain* dom = p_domain_get();
    if (!dom) return nullptr;
    size_t count = 0;
    const Assembly** asms = p_domain_get_assemblies(dom, &count);
    if (!asms || count == 0) return nullptr;
    const char* ns = name_space ? name_space : "";

    for (size_t i = 0; i < count; ++i) {
        if (!asms[i]) continue;
        const Image* img = p_assembly_get_image(asms[i]);
        if (!img) continue;
        Class* cls = p_class_from_name(img, ns, class_name);
        if (cls) return cls;
    }

    if (p_image_get_class_count && p_image_get_class && p_class_get_name) {
        for (size_t i = 0; i < count; ++i) {
            if (!asms[i]) continue;
            const Image* img = p_assembly_get_image(asms[i]);
            if (!img) continue;
            size_t ccnt = p_image_get_class_count(img);
            for (size_t j = 0; j < ccnt; ++j) {
                Class* cls = p_image_get_class(img, j);
                if (!cls) continue;
                const char* cname = p_class_get_name(cls);
                if (cname && strcmp(cname, class_name) == 0) {
                    return cls;
                }
            }
        }
    }
    return nullptr;
}

FieldInfo* find_field(Class* klass, const char* field_name) {
    if (!g_ready || !klass || !field_name) return nullptr;
    return p_class_get_field(klass, field_name);
}

FieldInfo* find_singleton_field(Class* klass) {
    if (!g_ready || !klass) return nullptr;
    static const char* kNames[] = {
        "instance", "Instance", "_instance", "_Instance",
        "s_instance", "s_Instance", "m_instance", "m_Instance",
        "Inst", "inst", "_inst"
    };
    for (const char* n : kNames) {
        FieldInfo* f = p_class_get_field(klass, n);
        if (f) return f;
    }
    return nullptr;
}

const MethodInfo* find_singleton_getter(Class* klass) {
    if (!g_ready || !klass || !p_class_get_method) return nullptr;
    static const char* kGetters[] = { "get_Instance", "get_instance", "GetInstance", "get_Inst" };
    for (const char* m : kGetters) {
        const MethodInfo* mi = find_method(klass, m, 0);
        if (mi) return mi;
    }
    return nullptr;
}

bool field_is_static(FieldInfo* field) {
    if (!g_ready || !field || !p_field_get_flags) return true;
    return (p_field_get_flags(field) & 0x0010) != 0; // FIELD_ATTRIBUTE_STATIC
}

FieldInfo* next_field(Class* klass, void** iter) {
    if (!g_ready || !klass || !iter || !p_class_get_fields) return nullptr;
    return p_class_get_fields(klass, iter);
}

const char* field_get_name(FieldInfo* field) {
    if (!g_ready || !field || !p_field_get_name) return nullptr;
    return p_field_get_name(field);
}

size_t get_field_offset(FieldInfo* field) {
    if (!g_ready || !field) return 0;
    return p_field_get_offset(field);
}

bool is_readable_mem(const void* ptr, size_t len) {
    if (!is_valid_ptr(ptr) || len == 0 || len > 0x4000) return false;
    uint8_t probe[64];
    vm_address_t addr = reinterpret_cast<vm_address_t>(ptr);
    size_t rem = len;
    while (rem > 0) {
        vm_size_t chunk = rem > sizeof(probe) ? sizeof(probe) : rem;
        vm_size_t out_sz = 0;
        kern_return_t kr = vm_read_overwrite(mach_task_self(), addr, chunk,
                                             reinterpret_cast<vm_address_t>(probe), &out_sz);
        if (kr != KERN_SUCCESS || out_sz != chunk) return false;
        addr += chunk;
        rem -= chunk;
    }
    return true;
}

void* get_singleton(Class* klass) {
    if (!g_ready || !klass) return nullptr;
    void* inst = nullptr;
    if (FieldInfo* f = find_singleton_field(klass)) {
        if (field_is_static(f)) {
            get_static_field_value(f, &inst);
        }
    }
    if (!is_valid_ptr(inst)) {
        if (const MethodInfo* m = find_singleton_getter(klass)) {
            inst = runtime_invoke(m, nullptr, nullptr);
        }
    }
    return is_valid_ptr(inst) ? inst : nullptr;
}

static bool is_literal_field(FieldInfo* f) {
    if (!f || !p_field_get_flags) return false;
    return (p_field_get_flags(f) & 0x0040) != 0; // FIELD_ATTRIBUTE_LITERAL (const, no static storage)
}

static bool is_valid_class_ptr(Class* cls) {
    if (!is_readable_mem(cls, 64)) return false;
    if (p_class_get_name) {
        const char* nm = p_class_get_name(cls);
        if (!is_readable_mem(nm, 2)) return false;
        unsigned char c0 = static_cast<unsigned char>(nm[0]);
        if (c0 < 0x20 || c0 >= 0x7f) return false;
    }
    return true;
}

static bool is_pointer_sized_field(FieldInfo* f) {
    if (!f || is_literal_field(f) || !p_field_get_type || !p_type_get_type) return false;
    const void* ft = p_field_get_type(f);
    if (!is_readable_mem(ft, 16)) return false;
    int t = p_type_get_type(ft);
    // IL2CPP_TYPE_I(0x18)=IntPtr, U(0x19)=UIntPtr, PTR(0x0f), CLASS(0x12), OBJECT(0x1c), I8(0x0a), U8(0x0b)
    return (t == 0x18 || t == 0x19 || t == 0x0f || t == 0x12 || t == 0x1c || t == 0x0a || t == 0x0b);
}

static bool is_managed_ref_field(FieldInfo* f) {
    if (!f || is_literal_field(f) || !p_field_get_type || !p_type_get_type) return false;
    const void* ft = p_field_get_type(f);
    if (!is_readable_mem(ft, 16)) return false;
    int t = p_type_get_type(ft);
    // Only managed object reference types (CLASS=0x12, OBJECT=0x1c)
    return (t == 0x12 || t == 0x1c);
}

void* find_member_object_by_class(void* obj, Class* target_cls) {
    if (!g_ready || !is_readable_mem(obj, 16) || !is_valid_class_ptr(target_cls) || !p_class_get_fields || !p_object_get_class) return nullptr;
    Class* cur = p_object_get_class(obj);
    for (int depth = 0; depth < 6 && is_valid_class_ptr(cur); ++depth) {
        void* iter = nullptr;
        int field_guard = 0;
        while (field_guard++ < 256) {
            FieldInfo* f = p_class_get_fields(cur, &iter);
            if (!f) break;
            if (!is_managed_ref_field(f)) continue;
            void* val = nullptr;
            if (field_is_static(f)) {
                uint8_t sbuf[512] = {0};
                get_static_field_value(f, sbuf);
                memcpy(&val, sbuf, sizeof(val));
            } else {
                size_t off = get_field_offset(f);
                if (off > 0 && off < 0x2000 && is_readable_mem(reinterpret_cast<const uint8_t*>(obj) + off, 8)) {
                    read_field(obj, off, val);
                }
            }
            if (is_readable_mem(val, 16)) {
                void* klass_ptr = *reinterpret_cast<void**>(val);
                if (is_valid_class_ptr(reinterpret_cast<Class*>(klass_ptr))) {
                    Class* vc = p_object_get_class(val);
                    if (is_valid_class_ptr(vc) && (vc == target_cls || class_get_parent(vc) == target_cls)) {
                        return val;
                    }
                }
            }
        }
        cur = class_get_parent(cur);
    }
    return nullptr;
}

void* find_native_ptr_field(void* obj, bool (*predicate)(void*)) {
    if (!g_ready || !is_readable_mem(obj, 16) || !predicate || !p_class_get_fields || !p_object_get_class) return nullptr;
    void* raw_k = *reinterpret_cast<void**>(obj);
    if (!is_valid_class_ptr(reinterpret_cast<Class*>(raw_k))) return nullptr;
    Class* cur = p_object_get_class(obj);
    for (int depth = 0; depth < 6 && is_valid_class_ptr(cur); ++depth) {
        void* iter = nullptr;
        int field_guard = 0;
        while (field_guard++ < 256) {
            FieldInfo* f = p_class_get_fields(cur, &iter);
            if (!f) break;
            if (!is_pointer_sized_field(f)) continue;
            void* val = nullptr;
            if (field_is_static(f)) {
                uint8_t sbuf[512] = {0};
                get_static_field_value(f, sbuf);
                memcpy(&val, sbuf, sizeof(val));
            } else {
                size_t off = get_field_offset(f);
                if (off > 0 && off < 0x2000 && is_readable_mem(reinterpret_cast<const uint8_t*>(obj) + off, 8)) {
                    read_field(obj, off, val);
                }
            }
            if (is_valid_ptr(val) && predicate(val)) {
                return val;
            }
        }
        cur = class_get_parent(cur);
    }
    return nullptr;
}

void* find_static_native_ptr_field(Class* klass, bool (*predicate)(void*)) {
    if (!g_ready || !is_valid_class_ptr(klass) || !predicate || !p_class_get_fields) return nullptr;
    Class* cur = klass;
    for (int depth = 0; depth < 6 && is_valid_class_ptr(cur); ++depth) {
        void* iter = nullptr;
        int field_guard = 0;
        while (field_guard++ < 256) {
            FieldInfo* f = p_class_get_fields(cur, &iter);
            if (!f) break;
            if (!field_is_static(f) || !is_pointer_sized_field(f)) continue;
            uint8_t sbuf[512] = {0};
            get_static_field_value(f, sbuf);
            void* p0 = nullptr;
            memcpy(&p0, sbuf, sizeof(p0));
            if (is_valid_ptr(p0) && predicate(p0)) return p0;
        }
        cur = class_get_parent(cur);
    }
    return nullptr;
}

void* find_native_ptr_via_static_objects(Class* klass, bool (*predicate)(void*)) {
    if (!g_ready || !is_valid_class_ptr(klass) || !predicate || !p_class_get_fields || !p_object_get_class) return nullptr;
    Class* cur = klass;
    for (int depth = 0; depth < 4 && is_valid_class_ptr(cur); ++depth) {
        void* iter = nullptr;
        int field_guard = 0;
        while (field_guard++ < 256) {
            FieldInfo* f = p_class_get_fields(cur, &iter);
            if (!f) break;
            if (!field_is_static(f) || !is_pointer_sized_field(f)) continue;
            uint8_t sbuf[512] = {0};
            get_static_field_value(f, sbuf);
            void* obj = nullptr;
            memcpy(&obj, sbuf, sizeof(obj));
            if (!is_readable_mem(obj, 16)) continue;
            if (predicate(obj)) return obj;
            // Only recurse into genuine managed object fields with a validated Il2CppClass header
            if (!is_managed_ref_field(f)) continue;
            void* kptr = *reinterpret_cast<void**>(obj);
            if (!is_valid_class_ptr(reinterpret_cast<Class*>(kptr))) continue;
            if (void* hit = find_native_ptr_field(obj, predicate)) return hit;
        }
        cur = class_get_parent(cur);
    }
    return nullptr;
}

const MethodInfo* find_method(Class* klass, const char* method_name, int args_count) {
    if (!g_ready || !klass || !method_name || !p_class_get_method) return nullptr;
    Class* cur = klass;
    for (int depth = 0; depth < 8 && cur; ++depth) {
        const MethodInfo* mi = p_class_get_method(cur, method_name, args_count);
        if (mi) return mi;
        cur = p_class_get_parent ? p_class_get_parent(cur) : nullptr;
    }
    return nullptr;
}

bool get_static_field_value(FieldInfo* field, void* out_val) {
    if (!g_ready || !field || !out_val || !p_field_static_get) return false;
    p_field_static_get(field, out_val);
    return true;
}

bool set_static_field_value(FieldInfo* field, void* val) {
    if (!g_ready || !field || !val || !p_field_static_set) return false;
    p_field_static_set(field, val);
    return true;
}

Object* runtime_invoke(const MethodInfo* method, void* obj, void** params, Object** exc) {
    if (!g_ready || !method || !p_runtime_invoke) return nullptr;
    Object* local_exc = nullptr;
    Object* ret = p_runtime_invoke(method, obj, params, exc ? exc : &local_exc);
    return (local_exc != nullptr) ? nullptr : ret;
}

} // namespace il2cpp
