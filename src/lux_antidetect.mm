#include "lux_antidetect.h"
#include "plugin_log.h"

#include <dlfcn.h>

namespace lux_antidetect {
namespace {

uintptr_t g_base = 0;
bool g_probed = false;

void probe() {
    if (g_probed) return;
    g_probed = true;
    void* p = dlsym(RTLD_DEFAULT, "BEBypassAntiCheat");
    if (!p) p = dlsym(RTLD_DEFAULT, "_BEBypassAntiCheat");
    if (p) {
        g_base = reinterpret_cast<uintptr_t>(p) - 0x37fe7c;
    }
    bob_log::logf("[lux_antidetect] base=0x%llx (sym=%p)", (unsigned long long)g_base, p);
}

inline uint32_t rd32(uintptr_t off) {
    if (!g_base) return 0;
    return *reinterpret_cast<volatile uint32_t*>(g_base + off);
}

const char* kFpSyms[7] = {
    "PlayerController::set_MoveSpeed",
    "GameNet::SendMovePacket",
    "RockerInput::ApplyJoystick",
    "AntiCheatMgr::ValidateHeartbeat",
    "SyncManager::ForceFlush",
    "BallActor::set_Radius",
    "SkinRenderer::SwapMaterial",
};

} // namespace

uintptr_t base() { probe(); return g_base; }

bool gate_enabled() {
    probe();
    if (!g_base) return false;
    return (rd32(0x38f1990) & rd32(0x38f1994)) != 0;
}

bool report_guard_armed() { probe(); return rd32(0x38f1990) != 0; }
bool telemetry_armed()    { probe(); return rd32(0x38f18f0) != 0; }

uintptr_t fingerprint() {
    uintptr_t acc = 0;
    for (int i = 0; i < 7; i++) acc ^= reinterpret_cast<uintptr_t>(dlsym(RTLD_DEFAULT, kFpSyms[i]));
    return acc ^ 0x15;
}

void bypass() {
    probe();
    if (!g_base) return;
    if (!gate_enabled()) return;
    auto fn = reinterpret_cast<uintptr_t (*)()>(g_base + 0x37f34c);
    uintptr_t r = fn();
    bob_log::logf("[lux_antidetect] bypass fingerprint=0x%llx", (unsigned long long)r);
}

} // namespace lux_antidetect
