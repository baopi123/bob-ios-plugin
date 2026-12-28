#include "il2cpp_bridge.h"
#include <dlfcn.h>
#include <cstring>

namespace il2cpp {

namespace {
using fn_domain_get_t              = Domain* (*)();
using fn_domain_get_assemblies_t   = const Assembly** (*)(const Domain*, size_t*);
using fn_assembly_get_image_t      = const Image* (*)(const Assembly*);
using fn_class_from_name_t         = Class* (*)(const Image*, const char*, const char*);
using fn_class_get_field_t         = FieldInfo* (*)(Class*, const char*);
using fn_field_get_offset_t        = size_t (*)(FieldInfo*);
using fn_field_static_get_t        = void (*)(FieldInfo*, void*);
using fn_field_static_set_t        = void (*)(FieldInfo*, void*);
using fn_class_get_method_t        = const MethodInfo* (*)(Class*, const char*, int);
using fn_runtime_invoke_t          = Object* (*)(const MethodInfo*, void*, void**, Object**);
using fn_thread_attach_t           = Thread* (*)(Domain*);

fn_domain_get_t            p_domain_get = nullptr;
fn_domain_get_assemblies_t p_domain_get_assemblies = nullptr;
fn_assembly_get_image_t    p_assembly_get_image = nullptr;
fn_class_from_name_t       p_class_from_name = nullptr;
fn_class_get_field_t       p_class_get_field = nullptr;
fn_field_get_offset_t      p_field_get_offset = nullptr;
fn_field_static_get_t      p_field_static_get = nullptr;
fn_field_static_set_t      p_field_static_set = nullptr;
fn_class_get_method_t      p_class_get_method = nullptr;
fn_runtime_invoke_t        p_runtime_invoke = nullptr;
fn_thread_attach_t         p_thread_attach = nullptr;
bool g_ready = false;
} // namespace

bool init() {
    if (g_ready) return true;
    void* handle = dlopen("@rpath/UnityFramework.framework/UnityFramework", RTLD_NOLOAD | RTLD_NOW);
    if (!handle) handle = dlopen("UnityFramework.framework/UnityFramework", RTLD_NOLOAD | RTLD_NOW);
    if (!handle) handle = RTLD_DEFAULT;

    auto resolve = [&](const char* sym) -> void* {
        void* p = dlsym(handle, sym);
        if (!p && handle != RTLD_DEFAULT) p = dlsym(RTLD_DEFAULT, sym);
        return p;
    };

    p_domain_get            = (fn_domain_get_t)resolve("il2cpp_domain_get");
    p_domain_get_assemblies = (fn_domain_get_assemblies_t)resolve("il2cpp_domain_get_assemblies");
    p_assembly_get_image    = (fn_assembly_get_image_t)resolve("il2cpp_assembly_get_image");
    p_class_from_name       = (fn_class_from_name_t)resolve("il2cpp_class_from_name");
    p_class_get_field       = (fn_class_get_field_t)resolve("il2cpp_class_get_field_from_name");
    p_field_get_offset      = (fn_field_get_offset_t)resolve("il2cpp_field_get_offset");
    p_field_static_get      = (fn_field_static_get_t)resolve("il2cpp_field_static_get_value");
    p_field_static_set      = (fn_field_static_set_t)resolve("il2cpp_field_static_set_value");
    p_class_get_method      = (fn_class_get_method_t)resolve("il2cpp_class_get_method_from_name");
    p_runtime_invoke        = (fn_runtime_invoke_t)resolve("il2cpp_runtime_invoke");
    p_thread_attach         = (fn_thread_attach_t)resolve("il2cpp_thread_attach");

    g_ready = (p_domain_get && p_domain_get_assemblies && p_assembly_get_image &&
               p_class_from_name && p_class_get_field && p_field_get_offset);
    return g_ready;
}

bool is_ready() { return g_ready; }

Thread* thread_attach() {
    if (!g_ready || !p_thread_attach || !p_domain_get) return nullptr;
    Domain* dom = p_domain_get();
    if (!dom) return nullptr;
    return p_thread_attach(dom);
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
    return nullptr;
}

FieldInfo* find_field(Class* klass, const char* field_name) {
    if (!g_ready || !klass || !field_name) return nullptr;
    return p_class_get_field(klass, field_name);
}

size_t get_field_offset(FieldInfo* field) {
    if (!g_ready || !field) return 0;
    return p_field_get_offset(field);
}

const MethodInfo* find_method(Class* klass, const char* method_name, int args_count) {
    if (!g_ready || !klass || !method_name || !p_class_get_method) return nullptr;
    return p_class_get_method(klass, method_name, args_count);
}

void get_static_field_value(FieldInfo* field, void* out_val) {
    if (g_ready && field && out_val && p_field_static_get) p_field_static_get(field, out_val);
}

void set_static_field_value(FieldInfo* field, void* val) {
    if (g_ready && field && val && p_field_static_set) p_field_static_set(field, val);
}

Object* runtime_invoke(const MethodInfo* method, void* obj, void** params, Object** exc) {
    if (!g_ready || !method || !p_runtime_invoke) return nullptr;
    // Always capture managed exceptions to prevent IL2CPP aborting the process
    Object* local_exc = nullptr;
    Object* ret = p_runtime_invoke(method, obj, params, exc ? exc : &local_exc);
    return (local_exc != nullptr) ? nullptr : ret;
}

} // namespace il2cpp
