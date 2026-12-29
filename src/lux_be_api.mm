#include "lux_be_api.h"
#include "lux_be.h"

#include <CommonCrypto/CommonHMAC.h>
#include <dlfcn.h>
#include <cstring>

namespace lux_be {
namespace {

int hv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

size_t unhex(const char* hex, uint8_t* out, size_t cap) {
    size_t n = 0;
    for (size_t i = 0; hex && hex[i] && hex[i + 1] && n < cap; i += 2) {
        int a = hv(hex[i]), b = hv(hex[i + 1]);
        if (a < 0 || b < 0) break;
        out[n++] = uint8_t((a << 4) | b);
    }
    return n;
}

} // namespace

void license_token(const char* card, uint8_t out32[32]) {
    uint8_t key[32] = {0}, mask[32] = {0};
    unhex(LUX_LICENSE_HMAC_KEY_HEX, key, sizeof(key));
    unhex(LUX_LICENSE_MASK_HEX, mask, sizeof(mask));
    uint8_t mac[CC_SHA256_DIGEST_LENGTH] = {0};
    CCHmac(kCCHmacAlgSHA256, key, sizeof(key),
           card ? card : "", card ? std::strlen(card) : 0, mac);
    for (size_t i = 0; i < 32 && i < sizeof(mac); i++) out32[i] = mac[i] ^ mask[i];
}

bool vault_ticket_ok(const char* ticket) {
    if (!ticket) return false;
    return std::strcmp(ticket, LUX_TICKET_PREMIUM) == 0;
}

bool master_key_ok(const char* key) {
    if (!key) return false;
    return std::strcmp(key, LUX_MASTER_KEY) == 0;
}

size_t clean_header(const uint8_t* data, size_t data_len, uint8_t out37[37]) {
    uint8_t hexbuf[64] = {0};
    unhex(LUX_CLEAN_HEX, hexbuf, sizeof(hexbuf));
    uint8_t mask[16] = {0};
    unhex(LUX_CLEAN_MASK_HEX, mask, sizeof(mask));
    const size_t n = LUX_CLEAN_LEN;   // 37
    for (size_t i = 0; i < n; i++) {
        uint8_t v = hexbuf[i] ^ mask[i & 15];
        if (data && data_len) v ^= data[i % data_len];
        out37[i] = v;
    }
    return n;
}

void feature_offsets(uint32_t out6[6]) {
    out6[0] = LUX_FEATURE_OFF_0;
    out6[1] = LUX_FEATURE_OFF_1;
    out6[2] = LUX_FEATURE_OFF_2;
    out6[3] = LUX_FEATURE_OFF_3;
    out6[4] = LUX_FEATURE_OFF_4;
    out6[5] = LUX_FEATURE_OFF_5;
}

uintptr_t inject_offset(uintptr_t il2cpp_init_addr) {
    if (!il2cpp_init_addr) return 0;
    return il2cpp_init_addr + LUX_INJECT_OFFSET_FROM_IL2CPP_INIT;
}

uintptr_t fingerprint_mix() {
    uintptr_t acc = 0;
    for (const char* sym : kLuxFingerprintSyms) {
        void* p = dlsym(RTLD_DEFAULT, sym);
        acc ^= reinterpret_cast<uintptr_t>(p);
    }
    return acc ^ LUX_FINGERPRINT_XOR;
}

} // namespace lux_be
