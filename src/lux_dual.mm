// LUX 1.02 port — dual-end relay link (class _0x0464A877)
#include "lux_dual.h"
#include "plugin_log.h"

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <vector>

namespace lux_dual {
namespace {

struct St {
    uint8_t   hmac_key[32] = {0};
    uint8_t   aes_key[32]  = {0};
    std::string pair;
    std::string server_url;
    bool      slave      = false;
    bool      enabled    = false;
    bool      peer_online = false;
    int       state       = 0;
    int64_t   seq         = 0;
    uint64_t  sent        = 0;
    uint64_t  recv        = 0;
    double    server_off_ms = 0.0;
    double    last_retry_ms = 0.0;
    int       retry_count   = 0;
    Handler   handler     = nullptr;
};

St g;
NSURLSessionWebSocketTask* g_task = nil;   // retained websocket task
NSTimer*  g_ping = nil;
NSString* g_role_observer_peer = nil;

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

size_t parse_hex(const char* hex, uint8_t* out, size_t cap) {
    if (!hex) return 0;
    size_t n = 0;
    for (size_t i = 0; hex[i] && hex[i + 1] && n < cap; i += 2) {
        int hi = hexval(hex[i]), lo = hexval(hex[i + 1]);
        if (hi < 0 || lo < 0) break;
        out[n++] = uint8_t((hi << 4) | lo);
    }
    return n;
}

std::string to_hex(const uint8_t* p, size_t n) {
    static const char* kd = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; i++) { s.push_back(kd[p[i] >> 4]); s.push_back(kd[p[i] & 15]); }
    return s;
}

std::string hmac_hex(const std::string& msg, size_t take_chars = 0) {
    uint8_t mac[CC_SHA256_DIGEST_LENGTH] = {0};
    CCHmac(kCCHmacAlgSHA256, g.hmac_key, sizeof(g.hmac_key), msg.data(), msg.size(), mac);
    std::string hex = to_hex(mac, sizeof(mac));
    if (take_chars && take_chars < hex.size()) hex.resize(take_chars);
    return hex;
}

std::string b64(const uint8_t* p, size_t n) {
    NSData* d = [NSData dataWithBytes:p length:n];
    return std::string([[d base64EncodedStringWithOptions:0] UTF8String]);
}

std::vector<uint8_t> unb64(const std::string& s) {
    NSData* d = [[NSData alloc] initWithBase64EncodedString:[NSString stringWithUTF8String:s.c_str()]
                                                    options:0];
    std::vector<uint8_t> out;
    if (d) {
        out.resize(d.length);
        std::memcpy(out.data(), d.bytes, d.length);
    }
    return out;
}

std::vector<uint8_t> aes_crypt(bool enc, const uint8_t* iv, const uint8_t* in, size_t in_len) {
    if (g.aes_key[0] == 0) return {};
    size_t cap = in_len + kCCBlockSizeAES128;
    std::vector<uint8_t> out(cap, 0);
    size_t out_len = 0;
    CCCryptorStatus st = CCCrypt(enc ? kCCEncrypt : kCCDecrypt,
                                 kCCAlgorithmAES,
                                 kCCOptionPKCS7Padding,
                                 g.aes_key, sizeof(g.aes_key),
                                 iv,
                                 in, in_len,
                                 out.data(), cap, &out_len);
    if (st != kCCSuccess) return {};
    out.resize(out_len);
    return out;
}

double now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return double(ts.tv_sec) * 1000.0 + double(ts.tv_nsec) / 1e6;
}

void set_state(int s) { g.state = s; }

} // namespace

void init() {
    // defaults: zero keys mean crypto helpers no-op until set_*_key_hex is called
    bob_log::logf("[lux_dual] init");
}

void set_hmac_key_hex(const char* hex) { parse_hex(hex, g.hmac_key, sizeof(g.hmac_key)); }
void set_aes_key_hex(const char* hex)  { parse_hex(hex, g.aes_key,  sizeof(g.aes_key)); }
void set_pair_password(const char* utf8) { g.pair = utf8 ? utf8 : ""; }
void set_server_url(const char* url) { g.server_url = url ? url : ""; }
void set_role(bool slave) { g.slave = slave; }
void register_handler(Handler h) { g.handler = h; }
int state() { return g.state; }
bool connected() { return g_task != nil; }
uint64_t sent_count() { return g.sent; }
uint64_t recv_count() { return g.recv; }

std::string room_from_pair(const char* utf8) {
    const char* pair = utf8 ? utf8 : g.pair.c_str();
    if (!pair || !*pair) return std::string();
    std::string base = std::string("room|") + "v2" + "|" + pair;
    return std::string("r") + hmac_hex(base, 15);
}

std::string seal(const char* fn, const char* info_json) {
    if (!fn) return std::string();
    NSMutableDictionary* d = [NSMutableDictionary dictionary];
    d[[NSString stringWithUTF8String:"fn"]] = [NSString stringWithUTF8String:fn];
    if (info_json && *info_json) {
        NSData* infoData = [NSData dataWithBytes:info_json length:std::strlen(info_json)];
        id obj = [NSJSONSerialization JSONObjectWithData:infoData options:0 error:nil];
        if (obj) d[[NSString stringWithUTF8String:"data"]] = obj;
    }
    NSData* json = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
    if (!json || json.length == 0) return std::string();

    uint8_t iv[16];
    arc4random_buf(iv, sizeof(iv));
    std::vector<uint8_t> ct = aes_crypt(true, iv, (const uint8_t*)json.bytes, json.length);
    if (ct.empty()) return std::string();

    std::string iv_b64 = b64(iv, sizeof(iv));
    std::string ct_b64 = b64(ct.data(), ct.size());
    const char* role = g.slave ? "slave" : "master";
    int64_t ts = int64_t(now_ms() + g.server_off_ms);
    g.seq += 1;
    int64_t seq = g.seq;

    char base[512];
    snprintf(base, sizeof(base), "%s|%s|%s|%lld|%lld|%s|%s",
             "v2", g.pair.c_str(), role, (long long)seq, (long long)ts,
             iv_b64.c_str(), ct_b64.c_str());
    std::string sig = hmac_hex(base);

    NSMutableDictionary* env = [NSMutableDictionary dictionary];
    env[@"send"] = [NSString stringWithUTF8String:role];
    env[@"seq"]  = @(seq);
    env[@"ts"]   = @(ts);
    env[@"iv"]   = [NSString stringWithUTF8String:iv_b64.c_str()];
    env[@"ct"]   = [NSString stringWithUTF8String:ct_b64.c_str()];
    env[@"sig"]  = [NSString stringWithUTF8String:sig.c_str()];
    NSData* envData = [NSJSONSerialization dataWithJSONObject:env options:0 error:nil];
    if (!envData) return std::string();
    return std::string((const char*)envData.bytes, envData.length);
}

bool open(const std::string& envelope_json, std::string& out_fn, std::string& out_info) {
    NSData* d = [NSData dataWithBytes:envelope_json.data() length:envelope_json.size()];
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return false;
    NSDictionary* env = (NSDictionary*)obj;

    NSString* from = env[@"from"];
    NSString* iv_s = env[@"iv"];
    NSString* ct_s = env[@"ct"];
    NSString* sig  = env[@"sig"];
    if (![from isKindOfClass:[NSString class]] || from.length == 0) return false;
    if (![iv_s isKindOfClass:[NSString class]] || iv_s.length == 0) return false;
    if (![ct_s isKindOfClass:[NSString class]] || ct_s.length == 0) return false;
    if (![sig isKindOfClass:[NSString class]] || sig.length == 0) return false;

    const char* role = g.slave ? "slave" : "master";
    if (![from isEqualToString:[NSString stringWithUTF8String:role]]) return false;

    int64_t seq = [env[@"seq"] longLongValue];
    if (seq <= g.seq) return false;

    char base[512];
    snprintf(base, sizeof(base), "%s|%s|%s|%lld|%lld|%s|%s",
             "v2", g.pair.c_str(), role, (long long)seq,
             (long long)[env[@"ts"] longLongValue],
             [iv_s UTF8String], [ct_s UTF8String]);
    if (hmac_hex(base) != std::string([sig UTF8String])) return false;

    std::vector<uint8_t> iv  = unb64([iv_s UTF8String]);
    std::vector<uint8_t> ct  = unb64([ct_s UTF8String]);
    if (iv.size() != 16 || ct.empty()) return false;
    std::vector<uint8_t> pt = aes_crypt(false, iv.data(), ct.data(), ct.size());
    if (pt.empty()) return false;

    g.seq = seq;
    NSData* pd = [NSData dataWithBytes:pt.data() length:pt.size()];
    id payload = [NSJSONSerialization JSONObjectWithData:pd options:0 error:nil];
    if (![payload isKindOfClass:[NSDictionary class]]) return false;
    NSDictionary* p = (NSDictionary*)payload;
    NSString* fn = p[@"fn"];
    if (![fn isKindOfClass:[NSString class]]) return false;
    out_fn = [fn UTF8String];
    id data = p[@"data"];
    if (data) {
        NSData* dd = [NSJSONSerialization dataWithJSONObject:data options:0 error:nil];
        if (dd) out_info.assign((const char*)dd.bytes, dd.length);
    } else {
        out_info.clear();
    }
    return true;
}

static void send_dict(NSDictionary* dict) {
    if (!g_task || !(g_task != nil)) return;
    NSData* json = [NSJSONSerialization dataWithJSONObject:dict options:0 error:nil];
    if (!json) return;
    NSString* s = [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
    if (!s) return;
    NSURLSessionWebSocketTask* task = (NSURLSessionWebSocketTask*)g_task;
    [task sendMessage:[[NSURLSessionWebSocketMessage alloc] initWithString:s]
    completionHandler:^(NSError* err) {
        if (err) {
            bob_log::logf("[lux_dual] send error: %s", [[err localizedDescription] UTF8String]);
        } else {
            g.sent++;
        }
    }];
}

static void receive_loop() {
    if (!g_task || !(g_task != nil)) return;
    NSURLSessionWebSocketTask* task = (NSURLSessionWebSocketTask*)g_task;
    [task receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage* msg, NSError* err) {
        if (err || !msg) {
            bob_log::logf("[lux_dual] recv error: %s", err ? [[err localizedDescription] UTF8String] : "nil");
            return;
        }
        NSString* text = msg.string;
        if (!text) return;
        g.recv++;
        NSData* d = [text dataUsingEncoding:NSUTF8StringEncoding];
        id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
        if ([obj isKindOfClass:[NSDictionary class]]) {
            NSDictionary* m = (NSDictionary*)obj;
            NSString* op = m[@"op"];
            if ([op isKindOfClass:[NSString class]]) {
                if ([op isEqualToString:@"welcome"]) {
                    g.peer_online = [m[@"peer"] boolValue];
                    NSNumber* stime = m[@"stime"];
                    if ([stime longLongValue] >= 1) {
                        g.server_off_ms = double([stime longLongValue]) - now_ms();
                    }
                    set_state(g.peer_online ? 3 : 4);
                } else if ([op isEqualToString:@"online"]) {
                    bool was = g.peer_online;
                    g.peer_online = [m[@"online"] boolValue];
                    if (g.peer_online && !was) g.seq = 0;
                    set_state(g.peer_online ? 4 : 3);
                } else if ([op isEqualToString:@"pong"] || [op isEqualToString:@"ping"]) {
                    // ignore
                } else if ([op isEqualToString:@"kicked"]) {
                    stop();
                }
            } else {
                std::string fn, info;
                if (open(std::string([text UTF8String]), fn, info)) {
                    if (g.handler) g.handler(fn.c_str(), info.c_str());
                }
            }
        }
        receive_loop();
    }];
}

void start() {
    if (g.enabled) return;
    g.enabled = true;
    g.retry_count = 0;

    std::string room = room_from_pair(nullptr);
    if (room.empty() || g.server_url.empty()) {
        bob_log::logf("[lux_dual] start aborted: room=%s url=%s", room.c_str(), g.server_url.c_str());
        g.enabled = false;
        return;
    }
    NSString* idfv = [[[UIDevice currentDevice] identifierForVendor] UUIDString];
    if (!idfv) idfv = @"unknown";
    int64_t ts = int64_t(now_ms() / 1000.0);
    std::string tok_base = std::string("v2|") + std::to_string(ts) + "|" +
                            (g.slave ? "slave" : "master") + "|" + room + "|" + [idfv UTF8String];
    std::string token = hmac_hex(tok_base);

    char url[1024];
    snprintf(url, sizeof(url), "%s?room=%s&role=%s&idfv=%s&ts=%lld&ver=%s&token=%s",
             g.server_url.c_str(), room.c_str(), g.slave ? "slave" : "master",
             [idfv UTF8String], (long long)ts, "v2", token.c_str());

    NSURL* u = [NSURL URLWithString:[NSString stringWithUTF8String:url]];
    if (!u) { g.enabled = false; return; }
    NSURLSession* session = [NSURLSession sharedSession];
    NSURLSessionWebSocketTask* task = [session webSocketTaskWithURL:u];
    g_task = task;
    set_state(1);
    [task resume];
    receive_loop();

    if (g_ping) { [g_ping invalidate]; g_ping = nil; }
    g_ping = [NSTimer scheduledTimerWithTimeInterval:10.0 repeats:YES block:^(NSTimer* t) {
        NSMutableDictionary* d = [NSMutableDictionary dictionary];
        d[@"op"] = @"ping";
        d[@"ts"] = @((long long)(now_ms()));
        send_dict(d);
    }];
    bob_log::logf("[lux_dual] start url=%s", url);
}

void stop() {
    g.enabled = false;
    if (g_ping) { [g_ping invalidate]; g_ping = nil; }
    if (g_task) {
        [(NSURLSessionWebSocketTask*)g_task cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];
        g_task = nil;
    }
    set_state(0);
}

void tick(uint64_t now_ms_v) {
    if (!g.enabled) return;
    if (g_task) return;
    if (now_ms_v - uint64_t(g.last_retry_ms) < 3000) return;
    g.retry_count++;
    double delay = double(1u << std::min(g.retry_count, 5));
    if (delay > 30.0) delay = 30.0;
    if (now_ms_v - uint64_t(g.last_retry_ms) < uint64_t(delay * 1000.0)) return;
    g.last_retry_ms = double(now_ms_v);
    start();
}

} // namespace lux_dual
