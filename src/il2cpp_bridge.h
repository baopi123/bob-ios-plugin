#pragma once
#include <cstdint>
#include <cstddef>
#include <string>

namespace il2cpp {

struct Domain;
struct Assembly;
struct Image;
struct Class;
struct FieldInfo;
struct MethodInfo;
struct Object;
struct Thread;

struct Vector2 { float x, y; };
struct Vector3 { float x, y, z; };
struct Vector4 { float x, y, z, w; };

bool init();
bool is_ready();
void* resolve_uf_symbol(const char* sym_name);
void* resolve_icall(const char* name);
Thread* thread_attach();

Class* find_class(const char* name_space, const char* class_name);
Class* object_get_class(void* obj);
Class* class_get_parent(Class* klass);
bool is_instance_of(void* obj, Class* base_cls);
int field_type_enum(FieldInfo* field);
int method_param_type(const MethodInfo* method, uint32_t index);
int method_return_type(const MethodInfo* method);
bool method_is_static(const MethodInfo* method);
void set_captured_scene_mgr(void* mgr);
void* get_captured_scene_mgr();
std::string read_string(void* str_obj);
void* new_string(const char* utf8);
FieldInfo* find_field(Class* klass, const char* field_name);
FieldInfo* find_singleton_field(Class* klass);
const MethodInfo* find_singleton_getter(Class* klass);
bool field_is_static(FieldInfo* field);
size_t get_field_offset(FieldInfo* field);
// Enumerate fields of klass (including parents) via il2cpp_class_get_fields
FieldInfo* next_field(Class* klass, void** iter);
const char* field_get_name(FieldInfo* field);
// Resolve singleton instance via static field or getter method
void* get_singleton(Class* klass);
// Safely check whether [ptr, ptr+len) is readable via Mach vm_read_overwrite
bool is_readable_mem(const void* ptr, size_t len);
// Scan instance/static reference fields of an object to locate a member whose runtime class matches target_cls
void* find_member_object_by_class(void* obj, Class* target_cls);
// Scan fields of an object to locate a native IntPtr satisfying a custom predicate
void* find_native_ptr_field(void* obj, bool (*predicate)(void*));
// Scan static fields of a class to locate a native IntPtr satisfying a custom predicate
void* find_static_native_ptr_field(Class* klass, bool (*predicate)(void*));
// Scan static managed object fields of a class (1-hop) to locate a native IntPtr satisfying predicate
void* find_native_ptr_via_static_objects(Class* klass, bool (*predicate)(void*));
const MethodInfo* find_method(Class* klass, const char* method_name, int args_count);

bool get_static_field_value(FieldInfo* field, void* out_val);
bool set_static_field_value(FieldInfo* field, void* val);

inline bool is_valid_ptr(const void* obj) {
    uintptr_t p = reinterpret_cast<uintptr_t>(obj);
    return p >= 0x10000000ULL && p <= 0x00007fffffffffffULL && (p & 0x3ULL) == 0;
}

template <typename T>
inline bool read_field(void* obj, size_t offset, T& out) {
    if (!is_valid_ptr(obj) || offset == 0) return false;
    uintptr_t addr = reinterpret_cast<uintptr_t>(obj) + offset;
    out = *reinterpret_cast<T*>(addr);
    return true;
}

template <typename T>
inline bool write_field(void* obj, size_t offset, const T& val) {
    if (!is_valid_ptr(obj) || offset == 0) return false;
    uintptr_t addr = reinterpret_cast<uintptr_t>(obj) + offset;
    *reinterpret_cast<T*>(addr) = val;
    return true;
}

Object* runtime_invoke(const MethodInfo* method, void* obj, void** params, Object** exc = nullptr);

} // namespace il2cpp
