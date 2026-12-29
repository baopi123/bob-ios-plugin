// LUX 1.02 port — StarCore.dylib anti-detect / guard program surface (static-aligned r148/r149)
// Address convention: StarCore.dylib file offset == vmaddr in 0x0..0x3898000 (__DATA zerofill 0x3898000..0x38f4000).
// Facts from StarCore:
//   gate1 (0x37fb10):
//     t = (((uint32_t)dcfee4(0) ^ (uint32_t)(uintptr_t)&g38f1998) | 1u); // TODO(未知导入/需动态): stub 0xdcfee4
//     t = (t * t) & 7u;                                                  // odd^2 % 8 == 1 arithmetic identity
//     r = (t == 1u) ? (g38f1990 & g38f1994) : 0;
//     g38f1998 is a rolling XOR state byte read/written at 0x37f800 / 0x37fd3c / 0x380458 / 0x380a48.
//   gate2 (0x72974):
//     (((uint32_t)(uintptr_t)&g38f190c * 0xca77u) & 0xe000u) == 0x6000u ? (g38f1900 & g38f1908) : 0
//     NOTE: that address predicate only yields 0x6000 for base mod 0x8000 in
//           {0x1400, 0x3000, 0x4c00, 0x6800}; a 16KB-aligned image base (iOS arm64:
//           base mod 0x8000 in {0, 0x4000}) gives 0x0000 / 0xc000 instead.
//           => on 16K-aligned bases the predicate is permanently false, so
//              BERunGuardProgram (0x729b8) always takes the 0x72dd4 path and
//              returns 0.0f without calling 0x719e8 (the guard VM 0x7378c).
//              The path that actually reaches 0x719e8 is 0x70eb8 (0xe654f0 BLOCK
//              invoke via dispatch_after), not 0x729b8.
//   0x38f1900: written by BELoadAimModel (0x71960) at 0x719a8..0x719c4 with (model_len > 0x1000)
//   0x38f190c: float score accumulator; across __TEXT only 4 value accesses (0x70bfc/0x70c04, 0x7136c/0x71374)
//              + address-only ref in gate2 (0x72978/0x7297c); no threshold consumer (inferred anti-DCE warmup sink)
//   0x38f1990: BEReportGuardArmed (0x37ffdc) -> *(u32*)(base + 0x38f1990) != 0
//   0x38f18f0: BETelemetryIsArmed (0x4b8f8)  -> *(u32*)(base + 0x38f18f0) != 0
//   0x38f18f8: BERotateServerKey  (0x4b904)  -> writes *(u32*)(base + 0x38f18f8)
//   BEBypassAntiCheat (0x37fe7c): if (gate1) fn_37f34c()  // 7 dlsym pointers XOR'd, then ^ 0x15
//   BERunGuardProgram (0x729b8): gate2(0x72974) -> 0x719e8(w0,x1,w2) -> bl 0x4ec4("prog",&len)
//     -> pc = prog + 0x1000 + ((uint32_t)w0 * 0x101u % (len - 0x1040))
//     -> 0x7378c(pc, 0x40, x1, w2) returns float in s0 (NOT integer w0=0x27181fd2);
//        0x7378c writes only to stack float register file (x29-0xe0), loads s5 at 0xa6cbc -> v0 at 0x9d8d8.
#pragma once

#include <cstddef>
#include <cstdint>

namespace lux_antidetect {

// --- Known StarCore offsets (fileoff == vmaddr) ---
inline constexpr uintptr_t kOffBypassAntiCheat   = 0x37fe7c; // BEBypassAntiCheat
inline constexpr uintptr_t kOffFingerprintFn     = 0x37f34c; // 7 dlsym ptrs XOR ^ 0x15
inline constexpr uintptr_t kOffGate1Fn           = 0x37fb10; // gate1
inline constexpr uintptr_t kOffGate2Fn           = 0x72974;  // gate2 (16KB-aligned base -> always false; dead path on device)
inline constexpr uintptr_t kOffGuardVmEval       = 0x719e8;  // guard VM direct entry: float(uint32_t, const float*, int32_t)
inline constexpr uintptr_t kOffRunGuardProgram   = 0x729b8;  // BERunGuardProgram (gated by 0x72974 -> always 0.0f on 16KB base)
inline constexpr uintptr_t kOffLoadAimModel      = 0x71960;  // BELoadAimModel (writes 0x38f1900 @ 0x719a8)
inline constexpr uintptr_t kOffModelInputDimFn   = 0x719d4;  // BEModelInputDim: mov w0, #0xc; ret
inline constexpr uintptr_t kOffTelemetryIsArmed  = 0x4b8f8;  // BETelemetryIsArmed -> reads 0x38f18f0
inline constexpr uintptr_t kOffRotateServerKey   = 0x4b904;  // BERotateServerKey  -> writes 0x38f18f8
inline constexpr uintptr_t kOffReportGuardArmed  = 0x37ffdc; // BEReportGuardArmed -> reads 0x38f1990
inline constexpr uintptr_t kOffInstallReportGrd  = 0x381068; // BEInstallReportGuard -> 0x3800f8
inline constexpr uintptr_t kOffReportGuardBody   = 0x3800f8; // report guard setup body

// --- Known StarCore globals (__DATA zerofill page 0x38f1000) ---
inline constexpr uintptr_t kOffTelemetryFlag     = 0x38f18f0; // BETelemetryIsArmed (0x4b8f8)
inline constexpr uintptr_t kOffServerKey         = 0x38f18f8; // BERotateServerKey  (0x4b904)
inline constexpr uintptr_t kOffModelLenOk        = 0x38f1900; // BELoadAimModel (0x719a8): model_len > 0x1000
inline constexpr uintptr_t kOffGate2Flag         = 0x38f1908; // gate2 second input (0x729a0)
inline constexpr uintptr_t kOffScoreSlot         = 0x38f190c; // float accumulator (0x70bfc/0x70c04, 0x7136c/0x71374)
inline constexpr uintptr_t kOffGate1FlagA        = 0x38f1990; // gate1 input A / BEReportGuardArmed
inline constexpr uintptr_t kOffGate1FlagB        = 0x38f1994; // gate1 input B
inline constexpr uintptr_t kOffGate1RollingXor   = 0x38f1998; // rolling XOR byte (0x37f800/0x37fd3c/0x380458/0x380a48)

// --- 12-dim model / guard feature vector (BEModelInputDim 0x719d4 -> 12) ---
// Three callers of MLP 0x71fd8:
//   1) 0x70be8 (0x70900): all-zero [0.0f x 12] (0x70bd4 movi v0.16b, #0)
//   2) 0x71340 (0x70eb8, global block 0xe654f0): fixed ramp [0.0, 0.1, ..., 1.1] (0x71110 0x3dcccccd = 0.1f; also passed to 0x719e8 @ 0x71350)
//   3) 0x716ec (_BEInferAimVector 0x713bc): external caller passthrough (0x716e8 ldp x0, x1, [sp, #8])
inline constexpr int kModelInputDim = 12;

// --- Report guard static constant tables (BEInstallReportGuard 0x381068 -> 0x3800f8; NO network calls) ---
inline constexpr const char* kReportEndpoints[8] = {
    "api.gsdk-auth.net",
    "verify.cloudguard-cdn.com",
    "lic.core-api.io",
    "t3-mirror.authcdn.net",
    "47.98.126.44",
    "8.135.12.207",
    "120.79.88.13",
    "13.229.44.180",
};

inline constexpr const char* kReportPaths[5] = {
    "/v2/license/activate",
    "/api/header/fetch",
    "/cfg/offsets.json",
    "/auth/handshake",
    "/v2/heartbeat",
};

inline constexpr const char* kFeatureOffsetsCsv = "1f2a0,1f5c4,1f4b0,1f7e8,1f9d0,a1c8";

// 37-byte clean header hex (BEApplyCleanHeader 0x37fba4 / BEDecryptCleanHeader 0x37fff0)
inline constexpr const char* kCleanHeaderHex =
    "fd632206a239fdc70c79a657e2002827ef442206740b925989b95f94fb58afa7c2a7999a76b";

// --- Five-block data descriptor table (0xe65370: core/model/keys/prog/tele) ---
// Disk layout: +0x00 magic[8], +0x08 ver(u16,u16), +0x0c count(7/5/3/3/1), +0x10 chunk_lim(0x10000),
//              +0x14 seed(0x9e3779b1), +0x18..+0x27 16B header field,
//              +0x28 table_byte_size = count * 0x28, +0x2c count x BlockChunkDesc (40B each).
// First 16B of iv_or_tag[32] are passed to _CCCrypt as AES-256-CBC IV (0x23070 -> 0x2307c)
// and mixed mod-16 at 0x117a4..0x117b8 (key is derived separately at x29-0xb8; trailing 16B unread in 0xe3b8).
// TODO(需动态): 0xb62c reads table_byte_size at +0x2c (0xbc40) and entries at +0x30 (0xb6dc),
//   a 4-byte offset mismatch vs disk (+0x28 / +0x2c); on disk *(u32*)(blob+0x2c) == 0 so 0xb62c always returns 0.
struct BlockChunkDesc {
    uint32_t off;           // i * 0x10000
    uint32_t len;           // 0x10000
    uint8_t  iv_or_tag[32]; // bytes [0..15]: AES-256-CBC IV (0xe3b8 @ 0x23070 / 0x117b8)
};
static_assert(sizeof(BlockChunkDesc) == 0x28, "BlockChunkDesc must be 40 bytes");

inline constexpr uintptr_t kBlockTableOff         = 0xe65370;
inline constexpr uint32_t  kBlockChunkStride      = 0x10000;
inline constexpr uint32_t  kBlockIvSize           = 16;
inline constexpr uint32_t  kBlockDiskTableSizeOff = 0x28;
inline constexpr uint32_t  kBlockDiskEntriesOff   = 0x2c;
inline constexpr uint32_t  kBlockCodeTableSizeOff = 0x2c; // 0xb62c @ 0xbc40
inline constexpr uint32_t  kBlockCodeEntriesOff   = 0x30; // 0xb62c @ 0xb6dc

// base of StarCore.dylib in this process (0 if not found)
uintptr_t base();

// 0x37fb10 gate1: effective check (g38f1990 & g38f1994) != 0 (odd^2 & 7 == 1 identity)
bool gate_enabled();

// 0x72974 gate2: (((uint32_t)(base+0x38f190c) * 0xca77u) & 0xe000u) == 0x6000u ? (g38f1900 & g38f1908) != 0 : false
//   (16K-aligned bases -> predicate permanently false -> 0x729b8 returns 0.0f)
bool gate2_enabled();

// 0x38f1900: written by BELoadAimModel (0x71960 @ 0x719a8) as (model_len > 0x1000)
bool model_len_ok();

// 0x37ffdc BEReportGuardArmed: *(u32*)(base + 0x38f1990) != 0
bool report_guard_armed();

// 0x4b8f8 BETelemetryIsArmed: *(u32*)(base + 0x38f18f0) != 0
bool telemetry_armed();

// 0x4b904 BERotateServerKey target global: *(u32*)(base + 0x38f18f8)
uint32_t server_key();

// 0x38f190c float score accumulator slot (nullptr / 0.0f if StarCore base not probed)
volatile float* score_slot();
float score();

// 0x37f34c: XOR of the 7 dlsym'd game symbol pointers, then ^ 0x15
uintptr_t fingerprint();

// 0x719e8 direct guard VM entry: float(uint32_t prog_id, const float* features, int32_t count)
// Chain: 0x719e8 -> 0x4ec4("prog", &len) -> pc = prog+0x1000+((uint32_t)prog_id*0x101u % (len-0x1040))
//        -> 0x7378c(pc, 0x40, features, count) -> returns float (s0). No network, no static-init call.
// TODO(需动态): 0x70eb8 (global block 0xe654f0 invoke) signature unconfirmed; do not hardcode.
float guard_vm_eval(uint32_t prog_id, const float* features, int32_t count);

// 0x729b8 BERunGuardProgram(w0, x1, w2) -> returns float (s0); 0.0f if unavailable.
// Note: gated by 0x72974 -> under 16KB-aligned iOS base always returns 0.0f (dead path on device).
float run_guard_program(uint32_t prog_id, const float* features, int32_t count);

// 0x37fe7c BEBypassAntiCheat: if gate_enabled() -> call base + 0x37f34c
void bypass();

} // namespace lux_antidetect
