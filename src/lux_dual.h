// LUX 1.02 port — dual-end relay link (StarCore class _0x0464A877)
// Protocol (recovered):
//   room  = "r" + hex(HMAC_SHA256(hmacKey, "room|v2|<pair>"))[:15]
//   url   = "<base>?room=<room>&role=<role>&idfv=<idfv>&ts=<s>&ver=v2&token=<hmac>"
//   token = hex(HMAC_SHA256(hmacKey, "v2|<ts>|<role>|<room>|<idfv>"))
//   seal  = { "send": role, "seq": n, "ts": ms, "iv": b64(16B),
//             "ct": b64(AES-CBC-PKCS7(json{"fn":..,"data":..})),
//             "sig": hex(HMAC_SHA256(hmacKey, "v2|<pair>|<role>|<seq>|<ts>|<iv>|<ct>")) }
#pragma once

#include <cstdint>
#include <string>

namespace lux_dual {

void init();

// keys (StarCore keeps them lazily initialised at 0x38bc050 / 0x38bc070)
void set_hmac_key_hex(const char* hex);
void set_aes_key_hex(const char* hex);

void set_pair_password(const char* utf8);
std::string room_from_pair(const char* utf8);

// envelope helpers (pure crypto, no network)
std::string seal(const char* fn, const char* info_json);
bool        open(const std::string& envelope_json, std::string& out_fn, std::string& out_info);

// websocket lifecycle
void set_server_url(const char* url);
void set_role(bool slave);
void start();
void stop();
bool connected();
int  state();          // 0 idle, 1 connecting, 2 open, 3 peer-online, 4 ...
uint64_t sent_count();
uint64_t recv_count();

// hook to receive inbound {fn,data} (registered from plugin layer)
typedef void (*Handler)(const char* fn, const char* data_json);
void register_handler(Handler h);

void tick(uint64_t now_ms);

} // namespace lux_dual
