// LUX 1.02 StarCore.dylib — BE/Vault/guard subsystem constants & layout
// Recovered from StarCore.dylib (arm64e) symbol table + disassembly.
// Pure constants/structures, no code; used by the bob_ios_plugin LUX port.
#pragma once

#include <stdint.h>

// ---- BE exports (LC_SYMTAB, 25 entries) -------------------------------------
#define LUX_BE_DecryptAssetVault        0x00006728u
#define LUX_BE_VaultUnlockPremium       0x0000b0a8u
#define LUX_BE_VaultIsPremiumUnlocked   0x0000b60cu
#define LUX_BE_VaultListSkus            0x00040010u
#define LUX_BE_VaultVerifyTicket        0x000400b0u
#define LUX_BE_TelemetryEndpoint        0x000400d8u
#define LUX_BE_TelemetryIsArmed         0x0004b8f8u
#define LUX_BE_RotateServerKey          0x0004b904u
#define LUX_BE_TelemetrySendEvent       0x0004b958u
#define LUX_BE_InferAimVector           0x000713bcu
#define LUX_BE_LoadAimModel             0x00071960u
#define LUX_BE_ModelInputDim            0x000719d4u
#define LUX_BE_ModelArch                0x000719dcu
#define LUX_BE_RunGuardProgram          0x000729b8u
#define LUX_BE_UnlockAllFeatures        0x0037f63cu
#define LUX_BE_ApplyCleanHeader         0x0037fba4u
#define LUX_BE_VerifyLicenseCard        0x0037fd98u
#define LUX_BE_BypassAntiCheat          0x0037fe7cu
#define LUX_BE_ResolveFeatureOffsets    0x0037fed0u
#define LUX_BE_ReportGuardArmed         0x0037ffdcu
#define LUX_BE_DecryptCleanHeader       0x0037fff0u
#define LUX_BE_NetChannelV2Boot         0x003800f8u
#define LUX_BE_GetInjectionOffsets      0x00380f68u
#define LUX_BE_InstallReportGuard       0x00381068u
#define LUX_BE_AimSolverV3Boot          0x00381454u

// ---- guard globals (VA) -----------------------------------------------------
#define LUX_G_BE_GATE_0          0x038f1990u   // gate flag A (seed 0xa7c96cb4)
#define LUX_G_BE_GATE_1          0x038f1994u   // gate flag B (seed 0x9eef538eu)
#define LUX_G_BE_CHK_BYTE        0x038f1998u   // clean-header checksum byte (init 0x9e)
#define LUX_G_PREMIUM_A          0x038f18e0u   // seed 0x1829116eu (read only)
#define LUX_G_PREMIUM_B          0x038f18e4u   // seed 0x79e7539du; BEVaultUnlockPremium writes
#define LUX_G_REPORT_ARMED       0x038f1990u   // alias (see BEReportGuardArmed)

// ---- BEVaultUnlockPremium(x) semantics -------------------------------------
//   0xb35c: cmn w0,#1 ; cset w8,eq ; str w8,[&LUX_G_PREMIUM_B]
//   => g_premium_b = (arg == -1).  BEVaultIsPremiumUnlocked = (A != 0 && B != 0)
//   With shipped __DATA seeds both are non-zero -> premium unlocked by default.
#define LUX_BE_VAULT_UNLOCK_ARG ((int)-1)

// ---- BEVaultVerifyTicket(ticket) -------------------------------------------
//   strcmp(ticket, LUX_TICKET_PREMIUM) == 0  -> valid (no signature check)
#define LUX_TICKET_PREMIUM "eyJ0aWVyIjoicHJlbWl1bSIsInZhdWx0IjoiY29yZSIsImFsbCI6dHJ1ZX0"
// base64 -> {"tier":"premium","vault":"core","all":true}

// ---- BEUnlockAllFeatures(master) -------------------------------------------
//   strcmp(master, LUX_MASTER_KEY) == 0 then HMAC-mix + checksum fold
#define LUX_MASTER_KEY "VIP-MASTER-2024-UNLOCK-ALL"

// ---- license card token (fn_0x37f250) --------------------------------------
//   out32 = HMAC_SHA256(card, LUX_LICENSE_HMAC_KEY) XOR LUX_LICENSE_MASK
#define LUX_LICENSE_HMAC_KEY_HEX \
    "4ec464dd363cc6ec6d2a63d3a130f30ac769dc9f184fd30c689364966b380e78"
#define LUX_LICENSE_MASK_HEX \
    "f6448875efd64a7d4faac4a6bef869ed8361c55ccad8a77866714ee9a05a3112"

// ---- clean header (fn_0x380a5c) --------------------------------------------
//   header37 = hexdecode(LUX_CLEAN_HEX) XOR LUX_CLEAN_MASK (cycle 16)
//              XOR caller data (cycle data length)
#define LUX_CLEAN_HEX \
    "1227000000000000000000000000000000000000d6326f9e85c0f918578ad25bc53dbba1c9"
#define LUX_CLEAN_MASK_HEX "ef442206a239fdc70c79a657e2002827"
#define LUX_CLEAN_LEN 37
// resultant header (with no caller data):
//   fd632206a239fdc70c79a657e2002827ef442206740b925989b95f94fb58afa7c2a7999a76b

// ---- feature offsets (BEResolveFeatureOffsets / BEGetInjectionOffsets) -----
#define LUX_FEATURE_OFF_0 0x1f2a0u
#define LUX_FEATURE_OFF_1 0x1f5c4u
#define LUX_FEATURE_OFF_2 0x1f4b0u
#define LUX_FEATURE_OFF_3 0x1f7e8u
#define LUX_FEATURE_OFF_4 0x1f9d0u
#define LUX_FEATURE_OFF_5 0x0a1c8u
#define LUX_INJECT_OFFSET_FROM_IL2CPP_INIT 0x2a1b40u  // il2cpp_init + 0x2a1b40

// ---- dlsym fingerprint symbols (fn_0x37f34c) -------------------------------
static const char* const kLuxFingerprintSyms[] = {
    "PlayerController::set_MoveSpeed",
    "GameNet::SendMovePacket",
    "RockerInput::ApplyJoystick",
    "AntiCheatMgr::ValidateHeartbeat",
    "SyncManager::ForceFlush",
    "BallActor::set_Radius",
    "SkinRenderer::SwapMaterial",
};
#define LUX_FINGERPRINT_XOR 0x15u

// ---- Vault SKUs (BEVaultListSkus) ------------------------------------------
static const char* const kLuxVaultSkus[] = {
    "skin.carnival.purple",
    "skin.carnival.pink",
    "skin.goldtower",
    "skin.brilliantstar",
    "skin.prince",
    "effect.cici2",
    "effect.daosha",
    "sound.beetle.pack",
    "sound.silence.pack",
    "vault.core.allaccess",
};
#define LUX_VAULT_SKU_COUNT 10

// ---- dual-end relay (class _0x0464A877) ------------------------------------
#define LUX_RELAY_WS_TEMPLATE \
    "%@?room=%@&role=%@&idfv=%@&ts=%lld&ver=%@&token=%@"
#define LUX_RELAY_TOKEN_BASE   "%@|%lld|%@|%@|%@"
#define LUX_RELAY_ROOM_BASE    "room|%@|%@"
#define LUX_RELAY_SIG_BASE     "%@|%@|%@|%llu|%lld|%@|%@"
#define LUX_RELAY_VER          "v2"
#define LUX_RELAY_ROLE_MASTER  "master"
#define LUX_RELAY_ROLE_SLAVE   "slave"
#define LUX_RELAY_HEARTBEAT_S  10.0
#define LUX_RELAY_RETRY_CAP_S  30.0
#define LUX_RELAY_ROOM_GRACE_S 3.0
static const char* const kLuxRelayDefaultHosts[] = {
    "154.201.68.150",
    "156.233.236.194",
};
