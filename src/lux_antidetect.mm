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
        g_base = reinterpret_cast<uintptr_t>(p) - kOffBypassAntiCheat; // 0x37fe7c
    }
    bob_log::logf("[lux_antidetect] base=0x%llx (sym=%p)", (unsigned long long)g_base, p);
}

inline uint32_t rd32(uintptr_t off) {
    if (!g_base) return 0;
    return *reinterpret_cast<volatile uint32_t*>(g_base + off);
}

// 0x37f34c: 7 symbols dlsym'd and XOR'd together, then ^ 0x15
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

// 0x37fb10 gate1:
//   t = (((uint32_t)dcfee4(0) ^ (uint32_t)(uintptr_t)&g38f1998) | 1u); // TODO(未知导入/需动态): stub 0xdcfee4(0)
//   t = (t * t) & 7u;                                                  // odd^2 & 7 == 1 always holds
//   r = (t == 1u) ? (g38f1990 & g38f1994) : 0;
//   g38f1998 (kOffGate1RollingXor) is a rolling XOR state byte touched at 0x37f800/0x37fd3c/0x380458/0x380a48.
bool gate_enabled() {
    probe();
    if (!g_base) return false;
    return (rd32(kOffGate1FlagA) & rd32(kOffGate1FlagB)) != 0;
}

// 0x72974 gate2:
//   0x72978..0x72990: check = ((uint32_t)(base + 0x38f190c) * 0xca77u) & 0xe000u
//   0x72994..0x729ac: (check == 0x6000u) ? (rd32(0x38f1900) & rd32(0x38f1908)) : 0
//   NOTE: check == 0x6000u needs base mod 0x8000 in {0x1400,0x3000,0x4c00,0x6800};
//   a 16K-aligned base (base mod 0x8000 in {0,0x4000}) gives 0x0000/0xc000 -> the
//   predicate is permanently false on iOS, so 0x729b8 (BERunGuardProgram) always
//   returns 0.0f (0x72dd4) and never reaches 0x719e8 / the guard VM 0x7378c.
bool gate2_enabled() {
    probe();
    if (!g_base) return false;
    const uintptr_t score_addr = g_base + kOffScoreSlot; // 0x38f190c
    const uint32_t check = (static_cast<uint32_t>(score_addr) * 0xca77u) & 0xe000u;
    if (check != 0x6000u) return false;
    return (rd32(kOffModelLenOk) & rd32(kOffGate2Flag)) != 0;
}

// 0x38f1900: written by BELoadAimModel (0x71960) at 0x719a8..0x719c4 with (model_len > 0x1000)
bool model_len_ok() {
    probe();
    return rd32(kOffModelLenOk) != 0;
}

// 0x37ffdc BEReportGuardArmed -> *(u32*)(base + 0x38f1990) != 0
bool report_guard_armed() {
    probe();
    return rd32(kOffGate1FlagA) != 0;
}

// 0x4b8f8 BETelemetryIsArmed -> *(u32*)(base + 0x38f18f0) != 0
bool telemetry_armed() {
    probe();
    return rd32(kOffTelemetryFlag) != 0;
}

// 0x4b904 BERotateServerKey -> writes *(u32*)(base + 0x38f18f8)
uint32_t server_key() {
    probe();
    return rd32(kOffServerKey);
}

// 0x38f190c: float accumulator; across __TEXT only 4 value accesses (0x70bfc/0x70c04, 0x7136c/0x71374),
// no threshold consumer (inferred anti-DCE warmup sink).
volatile float* score_slot() {
    probe();
    if (!g_base) return nullptr;
    return reinterpret_cast<volatile float*>(g_base + kOffScoreSlot);
}

float score() {
    volatile float* p = score_slot();
    return p ? *p : 0.0f;
}

// 0x37f34c: 7 个 dlsym 指针 XOR 后再 ^0x15
uintptr_t fingerprint() {
    uintptr_t acc = 0;
    for (int i = 0; i < 7; i++) {
        acc ^= reinterpret_cast<uintptr_t>(dlsym(RTLD_DEFAULT, kFpSyms[i]));
    }
    return acc ^ 0x15;
}

// 0x719e8 direct guard VM entry:
//   0x719e8(w0, x1, w2) -> bl 0x4ec4("prog", &len) (< 0x1040 -> 0x71df4 fmov s0, wzr -> 0.0f)
//                       -> pc = prog + 0x1000 + ((uint32_t)w0 * 0x101u % (len - 0x1040))
//                       -> 0x7378c(pc, 0x40, x1, w2) -> returns float in s0 (0x9d8d8 mov v0, v5).
//   Bypasses 0x72974 gate2 (which is always false on 16KB-aligned bases). No network, no static-init call.
//   TODO(需动态): 0x70eb8 (global block 0xe654f0 invoke) signature unconfirmed.
float guard_vm_eval(uint32_t prog_id, const float* features, int32_t count) {
    probe();
    if (!g_base) return 0.0f;
    using GuardEvalFn = float (*)(uint32_t, const float*, int32_t);
    auto fn = reinterpret_cast<GuardEvalFn>(g_base + kOffGuardVmEval);
    return fn(prog_id, features, count);
}

// 0x729b8 BERunGuardProgram(w0, x1, w2):
//   0x729b8 -> gate2(0x72974; on 16KB-aligned iOS base always false -> 0x72dd4 fmov s0, wzr -> 0.0f, dead path)
//           -> 0x719e8(w0, x1, w2) -> 0x7378c(pc, 0x40, x1, w2) -> returns float in s0.
//   0x7378c writes only to stack float register file (x29-0xe0), loads s5 @ 0xa6cbc -> v0 @ 0x9d8d8.
//   Does no networking and is never invoked during static initialization.
float run_guard_program(uint32_t prog_id, const float* features, int32_t count) {
    probe();
    void* sym = dlsym(RTLD_DEFAULT, "BERunGuardProgram");
    if (!sym) sym = dlsym(RTLD_DEFAULT, "_BERunGuardProgram");
    if (!sym && g_base) {
        sym = reinterpret_cast<void*>(g_base + kOffRunGuardProgram);
    }
    if (!sym) return 0.0f;
    using GuardProgramFn = float (*)(uint32_t, const float*, int32_t);
    auto fn = reinterpret_cast<GuardProgramFn>(sym);
    return fn(prog_id, features, count);
}

// 0x37fe7c BEBypassAntiCheat: if gate_enabled() -> call base + 0x37f34c
void bypass() {
    probe();
    if (!g_base) return;
    if (!gate_enabled()) return;
    auto fn = reinterpret_cast<uintptr_t (*)()>(g_base + kOffFingerprintFn);
    uintptr_t r = fn();
    bob_log::logf("[lux_antidetect] bypass fingerprint=0x%llx", (unsigned long long)r);
}

} // namespace lux_antidetect
