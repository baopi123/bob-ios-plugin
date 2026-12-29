// LUX 1.02 port — BE license/vault/clean-header pure algorithms
// Reconstructed from StarCore.dylib (fn_0x37f250 / BEVerifyLicenseCard /
// BEVaultVerifyTicket / BEUnlockAllFeatures / fn_0x380a5c / BEResolveFeatureOffsets)
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace lux_be {

// out32 = HMAC_SHA256(card, key) XOR mask
void license_token(const char* card, uint8_t out32[32]);

// strcmp against the fixed premium ticket (base64 JSON, no signature check)
bool vault_ticket_ok(const char* ticket);

// strcmp against the master unlock key
bool master_key_ok(const char* key);

// 37-byte clean header (opt. XOR-fold with caller data)
size_t clean_header(const uint8_t* data, size_t data_len, uint8_t out37[37]);

// 6 hard-coded feature offsets
void feature_offsets(uint32_t out6[6]);

// il2cpp_init + 0x2a1b40
uintptr_t inject_offset(uintptr_t il2cpp_init_addr);

// xor of the 7 dlsym'd game symbol addresses, ^ 0x15
uintptr_t fingerprint_mix(void);

} // namespace lux_be
