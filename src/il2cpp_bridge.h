#pragma once
#include <cstdint>
#include <cstddef>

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
Thread* thread_attach();

Class* find_class(const char* name_space, const char* class_name);
FieldInfo* find_field(Class* klass, const char* field_name);
size_t get_field_offset(FieldInfo* field);
const MethodInfo* find_method(Class* klass, const char* method_name, int args_count);

bool get_static_field_value(FieldInfo* field, void* out_val);
bool set_static_field_value(FieldInfo* field, void* val);

template <typename T>
inline bool read_field(void* obj, size_t offset, T& out) {
    if (!obj || offset == 0) return false;
    uintptr_t addr = reinterpret_cast<uintptr_t>(obj) + offset;
    if (addr < 0x100000) return false;
    out = *reinterpret_cast<T*>(addr);
    return true;
}

template <typename T>
inline bool write_field(void* obj, size_t offset, const T& val) {
    if (!obj || offset == 0) return false;
    uintptr_t addr = reinterpret_cast<uintptr_t>(obj) + offset;
    if (addr < 0x100000) return false;
    *reinterpret_cast<T*>(addr) = val;
    return true;
}

Object* runtime_invoke(const MethodInfo* method, void* obj, void** params, Object** exc = nullptr);

} // namespace il2cpp
