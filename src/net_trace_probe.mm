#include "net_trace_probe.h"
#include "compat_guard.h"
#include "fishhook.h"
#include "plugin_log.h"

#if !ENABLE_NET_TRACE

namespace net_trace {
void install() {}
void check_event_hooks() {}
void check_il2cpp_hooks() {}
} // namespace net_trace

#else

#include "il2cpp_bridge.h"
#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <netinet/in.h>
#include <os/lock.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <strings.h>

namespace net_trace {

namespace {

using fn_send_t   = ssize_t (*)(int, const void*, size_t, int);
using fn_sendto_t = ssize_t (*)(int, const void*, size_t, int, const struct sockaddr*, socklen_t);
using fn_write_t  = ssize_t (*)(int, const void*, size_t);

fn_send_t   g_orig_send   = nullptr;
fn_sendto_t g_orig_sendto = nullptr;
fn_write_t  g_orig_write  = nullptr;

const void* g_self_fbase = nullptr;
std::atomic<uint64_t> g_t0_ns{0};
detail::RateLimiter g_rate_limiter;

// 线程局部重入保护：保证 bob_log / NSLog / stderr_tee / Foundation 内部写日志绝不递归触发探针
thread_local int t_net_trace_depth = 0;

struct TraceDepthGuard {
    bool first;
    TraceDepthGuard() : first(t_net_trace_depth == 0) {
        ++t_net_trace_depth;
    }
    ~TraceDepthGuard() {
        --t_net_trace_depth;
    }
};

uint64_t monotonic_ns() {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

uint64_t ensure_t0_ns() {
    uint64_t now = monotonic_ns();
    uint64_t expected = 0;
    if (g_t0_ns.load(std::memory_order_acquire) == 0 && now != 0) {
        g_t0_ns.compare_exchange_strong(expected, now, std::memory_order_acq_rel);
    }
    uint64_t base = g_t0_ns.load(std::memory_order_acquire);
    return (base != 0) ? base : now;
}

uint64_t elapsed_ms_since(uint64_t nowNs) {
    uint64_t base = ensure_t0_ns();
    return (nowNs >= base) ? ((nowNs - base) / 1000000ULL) : 0ULL;
}

void format_wall_time(char* out, size_t cap) {
    if (!out || cap == 0) return;
    struct timespec rt = {0, 0};
    if (clock_gettime(CLOCK_REALTIME, &rt) != 0) {
        strlcpy(out, "00:00:00.000", cap);
        return;
    }
    struct tm lt{};
    if (!localtime_r(&rt.tv_sec, &lt)) {
        strlcpy(out, "00:00:00.000", cap);
        return;
    }
    unsigned ms = static_cast<unsigned>(rt.tv_nsec / 1000000L);
    snprintf(out, cap, "%02d:%02d:%02d.%03u", lt.tm_hour, lt.tm_min, lt.tm_sec, ms);
}

bool extract_ip_port_from_sa(const struct sockaddr* sa, socklen_t slen,
                             char* ipOut, size_t ipCap, uint16_t* portOut) {
    if (!sa || slen == 0) return false;
    if (sa->sa_family == AF_INET && slen >= static_cast<socklen_t>(sizeof(struct sockaddr_in))) {
        const auto* a4 = reinterpret_cast<const struct sockaddr_in*>(sa);
        if (portOut) *portOut = ntohs(a4->sin_port);
        if (ipOut && ipCap > 0) {
            if (!inet_ntop(AF_INET, &a4->sin_addr, ipOut, static_cast<socklen_t>(ipCap))) {
                strlcpy(ipOut, "?", ipCap);
            }
        }
        return true;
    }
    if (sa->sa_family == AF_INET6 && slen >= static_cast<socklen_t>(sizeof(struct sockaddr_in6))) {
        const auto* a6 = reinterpret_cast<const struct sockaddr_in6*>(sa);
        if (portOut) *portOut = ntohs(a6->sin6_port);
        if (ipOut && ipCap > 0) {
            if (!inet_ntop(AF_INET6, &a6->sin6_addr, ipOut, static_cast<socklen_t>(ipCap))) {
                strlcpy(ipOut, "?", ipCap);
            }
        }
        return true;
    }
    return false;
}

bool extract_peer_from_fd(int fd, char* ipOut, size_t ipCap, uint16_t* portOut) {
    struct sockaddr_storage ss{};
    socklen_t slen = sizeof(ss);
    if (getpeername(fd, reinterpret_cast<struct sockaddr*>(&ss), &slen) != 0) {
        return false;
    }
    return extract_ip_port_from_sa(reinterpret_cast<const struct sockaddr*>(&ss), slen,
                                   ipOut, ipCap, portOut);
}

struct CapturedTrace {
    bool     active;
    uint32_t seq;
    uint64_t elapsedMs;
    char     wallTime[20];
    char     ip[INET6_ADDRSTRLEN];
    uint16_t port;
    size_t   len;
    char     headHex[detail::kHexDumpBytes * 2u + 1u];
    void*    rawFrames[32];
    int      rawFrameCount;
};

void capture_before_send(CapturedTrace* out, int fd, const void* buf, size_t len,
                         const struct sockaddr* destAddr, socklen_t addrLen) {
    out->active = false;
    out->seq = 0;
    out->elapsedMs = 0;
    out->wallTime[0] = '\0';
    out->ip[0] = '\0';
    out->port = 0;
    out->len = len;
    out->headHex[0] = '\0';
    out->rawFrameCount = 0;

    char ipBuf[INET6_ADDRSTRLEN] = "-";
    uint16_t port = 0;
    bool peerOk = false;
    if (destAddr && addrLen > 0) {
        peerOk = extract_ip_port_from_sa(destAddr, addrLen, ipBuf, sizeof(ipBuf), &port);
    }
    if (!peerOk) {
        peerOk = extract_peer_from_fd(fd, ipBuf, sizeof(ipBuf), &port);
    }
    if (!peerOk || port != detail::kTargetPort) {
        return;
    }

    uint64_t nowNs = monotonic_ns();
    uint32_t seq = 0;
    if (!g_rate_limiter.try_acquire(len, nowNs, &seq)) {
        return;
    }

    out->active = true;
    out->seq = seq;
    out->elapsedMs = elapsed_ms_since(nowNs);
    format_wall_time(out->wallTime, sizeof(out->wallTime));
    strlcpy(out->ip, ipBuf, sizeof(out->ip));
    out->port = port;
    detail::format_hex_prefix(buf, len, detail::kHexDumpBytes, out->headHex, sizeof(out->headHex));
    out->rawFrameCount = backtrace(out->rawFrames, 32);
}

void format_native_frames(void* const* rawFrames, int rawFrameCount,
                          char frameStrs[][128], const char* framePtrs[], int* outCount) {
    int n = 0;
    bool skippedSelfPrefix = false;

    for (int i = 0; i < rawFrameCount && n < detail::kMaxStackFrames; ++i) {
        void* addr = rawFrames[i];
        if (!addr) continue;
        Dl_info info{};
        memset(&info, 0, sizeof(info));
        int ok = dladdr(addr, &info);
        if (!skippedSelfPrefix && i < 4 && ok != 0 && g_self_fbase != nullptr &&
            info.dli_fbase == g_self_fbase) {
            continue;
        }
        skippedSelfPrefix = true;

        char* dst = frameStrs[n];
        if (ok != 0 && info.dli_fbase != nullptr) {
            const char* img = "?";
            if (info.dli_fname && info.dli_fname[0]) {
                const char* slash = strrchr(info.dli_fname, '/');
                img = (slash && slash[1]) ? (slash + 1) : info.dli_fname;
            }
            uintptr_t off = reinterpret_cast<uintptr_t>(addr) - reinterpret_cast<uintptr_t>(info.dli_fbase);
            if (info.dli_sname && info.dli_sname[0] && strcmp(info.dli_sname, "<redacted>") != 0) {
                snprintf(dst, 128, "%s+0x%llx(%.48s)",
                         img, static_cast<unsigned long long>(off), info.dli_sname);
            } else {
                snprintf(dst, 128, "%s+0x%llx",
                         img, static_cast<unsigned long long>(off));
            }
        } else {
            snprintf(dst, 128, "0x%llx",
                     static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(addr)));
        }
        framePtrs[n] = dst;
        ++n;
    }
    if (outCount) *outCount = n;
}

void emit_captured_trace(const char* apiName, int fd, const CapturedTrace& cap,
                         ssize_t ret, int outErrno) {
    if (!cap.active) return;

    char frameStrs[detail::kMaxStackFrames][128];
    const char* framePtrs[detail::kMaxStackFrames];
    int outCount = 0;
    format_native_frames(cap.rawFrames, cap.rawFrameCount, frameStrs, framePtrs, &outCount);

    @autoreleasepool {
        unsigned long long sec = cap.elapsedMs / 1000ULL;
        unsigned long long ms = cap.elapsedMs % 1000ULL;
        const char* tag = detail::len_priority_tag(cap.len);
        bob_log::logf("[NET-TRACE] #%u +%llu.%03llus (%s) [%s] api=%s fd=%d peer=%s:%u len=%zu ret=%zd err=%d head64=%s",
                      cap.seq, sec, ms, cap.wallTime, tag, apiName, fd,
                      cap.ip, static_cast<unsigned>(cap.port), cap.len,
                      ret, outErrno, cap.headHex[0] ? cap.headHex : "-");

        if (outCount > 0) {
            detail::chunk_and_emit_frames(framePtrs, outCount, [&](int part, const char* text) {
                bob_log::logf("[NET-TRACE] #%u bt(n=%d p=%d): %s",
                              cap.seq, outCount, part, text);
            });
        }
    }
}

ssize_t hooked_send(int fd, const void* buf, size_t len, int flags) {
    fn_send_t orig = g_orig_send ? g_orig_send : reinterpret_cast<fn_send_t>(dlsym(RTLD_DEFAULT, "send"));
    if (!detail::should_trace_candidate(fd, buf, len, false) || t_net_trace_depth > 0) {
        if (!orig) { errno = ENOSYS; return -1; }
        return orig(fd, buf, len, flags);
    }

    int savedInErrno = errno;
    CapturedTrace cap{};
    {
        TraceDepthGuard guard;
        capture_before_send(&cap, fd, buf, len, nullptr, 0);
    }
    errno = savedInErrno;

    ssize_t ret = orig ? orig(fd, buf, len, flags) : -1;
    int outErrno = orig ? errno : ENOSYS;

    if (cap.active) {
        TraceDepthGuard guard;
        emit_captured_trace("send", fd, cap, ret, outErrno);
    }
    errno = outErrno;
    return ret;
}

ssize_t hooked_sendto(int fd, const void* buf, size_t len, int flags,
                      const struct sockaddr* dest_addr, socklen_t addrlen) {
    fn_sendto_t orig = g_orig_sendto ? g_orig_sendto : reinterpret_cast<fn_sendto_t>(dlsym(RTLD_DEFAULT, "sendto"));
    if (!detail::should_trace_candidate(fd, buf, len, false) || t_net_trace_depth > 0) {
        if (!orig) { errno = ENOSYS; return -1; }
        return orig(fd, buf, len, flags, dest_addr, addrlen);
    }

    int savedInErrno = errno;
    CapturedTrace cap{};
    {
        TraceDepthGuard guard;
        capture_before_send(&cap, fd, buf, len, dest_addr, addrlen);
    }
    errno = savedInErrno;

    ssize_t ret = orig ? orig(fd, buf, len, flags, dest_addr, addrlen) : -1;
    int outErrno = orig ? errno : ENOSYS;

    if (cap.active) {
        TraceDepthGuard guard;
        emit_captured_trace("sendto", fd, cap, ret, outErrno);
    }
    errno = outErrno;
    return ret;
}

ssize_t hooked_write(int fd, const void* buf, size_t nbyte) {
    fn_write_t orig = g_orig_write ? g_orig_write : reinterpret_cast<fn_write_t>(dlsym(RTLD_DEFAULT, "write"));
    if (!detail::should_trace_candidate(fd, buf, nbyte, true) || t_net_trace_depth > 0) {
        if (!orig) { errno = ENOSYS; return -1; }
        return orig(fd, buf, nbyte);
    }

    int savedInErrno = errno;
    CapturedTrace cap{};
    {
        TraceDepthGuard guard;
        capture_before_send(&cap, fd, buf, nbyte, nullptr, 0);
    }
    errno = savedInErrno;

    ssize_t ret = orig ? orig(fd, buf, nbyte) : -1;
    int outErrno = orig ? errno : ENOSYS;

    if (cap.active) {
        TraceDepthGuard guard;
        emit_captured_trace("write", fd, cap, ret, outErrno);
    }
    errno = outErrno;
    return ret;
}

// ============================================================================
// GiantSDK_nativeOnEvent / ObjC 事件派发只读日志（符号可用时挂载，无硬编码 VA）
// ============================================================================
static constexpr uint32_t kMaxEventLogs = 500u;
std::atomic<uint32_t> g_event_seq{0};
thread_local int t_event_depth = 0;

void copy_clean_nsstring(NSString* s, char* out, size_t outCap, size_t maxChars) {
    if (!out || outCap == 0) return;
    out[0] = '\0';
    if (!s || ![s isKindOfClass:[NSString class]]) {
        strlcpy(out, "(nil)", outCap);
        return;
    }
    NSUInteger used = 0;
    NSUInteger slen = s.length;
    NSUInteger take = (slen > maxChars) ? static_cast<NSUInteger>(maxChars) : slen;
    NSRange rem = NSMakeRange(0, 0);
    if (take > 0) {
        BOOL ok = [s getBytes:out
                    maxLength:(outCap - 1)
                   usedLength:&used
                     encoding:NSUTF8StringEncoding
                      options:0
                        range:NSMakeRange(0, take)
               remainingRange:&rem];
        if (!ok) used = 0;
    }
    if (used >= outCap) used = outCap - 1;
    out[used] = '\0';
    for (NSUInteger i = 0; i < used; ++i) {
        unsigned char c = static_cast<unsigned char>(out[i]);
        if (c == '\r' || c == '\n' || c == '\t') out[i] = ' ';
        else if (c < 0x20u || c == 0x7fu) out[i] = '.';
    }
    if ((slen > take || rem.length > 0) && outCap >= 4) {
        size_t p = (used + 3 < outCap) ? static_cast<size_t>(used) : (outCap - 4);
        while (p > 0 && (static_cast<unsigned char>(out[p]) & 0xC0u) == 0x80u) --p;
        out[p] = '.';
        out[p + 1] = '.';
        out[p + 2] = '.';
        out[p + 3] = '\0';
    }
}

void summarize_event_payload(id payload, char* out, size_t outCap) {
    if (!out || outCap == 0) return;
    out[0] = '\0';
    if (!payload || [payload isKindOfClass:[NSNull class]]) {
        strlcpy(out, "nil", outCap);
        return;
    }
    NSDictionary* dict = nil;
    if ([payload isKindOfClass:[NSDictionary class]]) {
        dict = (NSDictionary*)payload;
    } else if ([payload isKindOfClass:[NSString class]]) {
        NSString* s = (NSString*)payload;
        NSString* trimmed = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if ([trimmed hasPrefix:@"{"]) {
            NSData* jd = [trimmed dataUsingEncoding:NSUTF8StringEncoding];
            id obj = jd ? [NSJSONSerialization JSONObjectWithData:jd options:0 error:nil] : nil;
            if ([obj isKindOfClass:[NSDictionary class]]) {
                dict = (NSDictionary*)obj;
            }
        }
        if (!dict) {
            copy_clean_nsstring(s, out, outCap, 380);
            return;
        }
    } else {
        snprintf(out, outCap, "<%s>", object_getClassName(payload));
        return;
    }

    NSArray* keys = [[dict allKeys] sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
        return [[a description] compare:[b description]];
    }];
    size_t pos = 0;
    char hdr[32];
    snprintf(hdr, sizeof(hdr), "n=%lu{", static_cast<unsigned long>(dict.count));
    strlcat(out, hdr, outCap);
    pos = strlen(out);

    NSUInteger shown = 0;
    for (id k in keys) {
        if (pos + 24 >= outCap || shown >= 16) {
            if (dict.count > shown && pos + 4 < outCap) strlcat(out, ",...", outCap);
            break;
        }
        if (shown > 0 && pos + 2 < outCap) {
            out[pos++] = ',';
            out[pos] = '\0';
        }
        char kbuf[48] = {0};
        char vbuf[96] = {0};
        if ([k isKindOfClass:[NSString class]]) {
            copy_clean_nsstring((NSString*)k, kbuf, sizeof(kbuf), 40);
        } else {
            snprintf(kbuf, sizeof(kbuf), "<%s>", object_getClassName(k));
        }
        id v = [dict objectForKey:k];
        if (!v || [v isKindOfClass:[NSNull class]]) {
            strlcpy(vbuf, "null", sizeof(vbuf));
        } else if ([v isKindOfClass:[NSString class]]) {
            copy_clean_nsstring((NSString*)v, vbuf, sizeof(vbuf), 72);
        } else if ([v isKindOfClass:[NSNumber class]]) {
            snprintf(vbuf, sizeof(vbuf), "%s", [[(NSNumber*)v stringValue] UTF8String]);
        } else if ([v isKindOfClass:[NSArray class]]) {
            snprintf(vbuf, sizeof(vbuf), "arr(%lu)", static_cast<unsigned long>([(NSArray*)v count]));
        } else if ([v isKindOfClass:[NSDictionary class]]) {
            snprintf(vbuf, sizeof(vbuf), "dict(%lu)", static_cast<unsigned long>([(NSDictionary*)v count]));
        } else {
            snprintf(vbuf, sizeof(vbuf), "<%s>", object_getClassName(v));
        }
        size_t rem = (pos < outCap) ? (outCap - pos - 1) : 0;
        if (rem > 2) {
            snprintf(out + pos, rem + 1, "%s=%s", kbuf, vbuf);
            pos = strlen(out);
        }
        ++shown;
    }
    if (pos + 2 <= outCap) strlcat(out, "}", outCap);
}

void log_event_readonly(const char* src, id eventId, id eventType, id eventData, int policyType, BOOL baseData) {
    if (t_event_depth > 0 || t_net_trace_depth > 0) return;
    uint32_t seq = g_event_seq.fetch_add(1, std::memory_order_relaxed) + 1u;
    if (seq > kMaxEventLogs) return;

    int savedErrno = errno;
    TraceDepthGuard traceGuard;
    @autoreleasepool {
        @try {
            char wall[20] = {0};
            format_wall_time(wall, sizeof(wall));
            uint64_t ms = elapsed_ms_since(monotonic_ns());
            char idBuf[96] = {0};
            char typeBuf[64] = {0};
            char dataBuf[480] = {0};
            copy_clean_nsstring([eventId isKindOfClass:[NSString class]] ? (NSString*)eventId : nil, idBuf, sizeof(idBuf), 80);
            copy_clean_nsstring([eventType isKindOfClass:[NSString class]] ? (NSString*)eventType : nil, typeBuf, sizeof(typeBuf), 56);
            summarize_event_payload(eventData, dataBuf, sizeof(dataBuf));
            bob_log::logf("[NET-TRACE] [EVENT] #%u +%llu.%03llus (%s) src=%s id=\"%s\" type=\"%s\" policy=%d base=%d data=%s",
                          seq,
                          static_cast<unsigned long long>(ms / 1000ULL),
                          static_cast<unsigned long long>(ms % 1000ULL),
                          wall, src, idBuf, typeBuf, policyType, baseData ? 1 : 0, dataBuf);
        } @catch (NSException* __unused ex) {
        }
    }
    errno = savedErrno;
}

IMP g_orig_gadc_onGAEvent = nullptr;
void hooked_gadc_onGAEvent(id self, SEL _cmd, id eventId, id eventType, id eventData, int policyType, BOOL baseData) {
    if (t_event_depth == 0) {
        log_event_readonly("GADCSDK.onGAEvent", eventId, eventType, eventData, policyType, baseData);
    }
    ++t_event_depth;
    if (g_orig_gadc_onGAEvent) {
        ((void (*)(id, SEL, id, id, id, int, BOOL))g_orig_gadc_onGAEvent)(
            self, _cmd, eventId, eventType, eventData, policyType, baseData);
    }
    --t_event_depth;
}

IMP g_orig_gadc_event = nullptr;
void hooked_gadc_event(id self, SEL _cmd, id eventId, id eventData, NSUInteger policy, BOOL baseData) {
    if (t_event_depth == 0) {
        log_event_readonly("GADCSDK.event", eventId, nil, eventData, static_cast<int>(policy), baseData);
    }
    ++t_event_depth;
    if (g_orig_gadc_event) {
        ((void (*)(id, SEL, id, id, NSUInteger, BOOL))g_orig_gadc_event)(
            self, _cmd, eventId, eventData, policy, baseData);
    }
    --t_event_depth;
}

IMP g_orig_zt_onGAEvent = nullptr;
void hooked_zt_onGAEvent(id self, SEL _cmd, id eventId, id eventType, id eventData, int policyType, BOOL baseData) {
    if (t_event_depth == 0) {
        log_event_readonly("ZTLibBaseInterface.onGAEvent", eventId, eventType, eventData, policyType, baseData);
    }
    ++t_event_depth;
    if (g_orig_zt_onGAEvent) {
        ((void (*)(id, SEL, id, id, id, int, BOOL))g_orig_zt_onGAEvent)(
            self, _cmd, eventId, eventType, eventData, policyType, baseData);
    }
    --t_event_depth;
}

bool safe_swizzle_method(const char* clsName, bool isClassMethod, const char* selName,
                         unsigned expectedArgs, IMP newImp, IMP* outOrig) {
    Class c = objc_getClass(clsName);
    if (!c) return false;
    SEL s = sel_registerName(selName);
    Method m = isClassMethod ? class_getClassMethod(c, s) : class_getInstanceMethod(c, s);
    if (!m) return false;
    if (method_getNumberOfArguments(m) != expectedArgs) return false;
    char* retType = method_copyReturnType(m);
    bool isVoid = (retType != nullptr && retType[0] == 'v');
    if (retType) free(retType);
    if (!isVoid) return false;

    IMP prev = method_getImplementation(m);
    if (prev == newImp) return true;
    IMP old = method_setImplementation(m, newImp);
    if (outOrig) *outOrig = old ? old : prev;
    compat_guard::record_swz_hook(clsName, s, old ? old : prev, newImp);
    return true;
}

bool is_unity_framework_present() {
    if (objc_getClass("GADCSDK") != Nil ||
        objc_getClass("ZTLibBaseInterface") != Nil ||
        objc_getClass("NTESRiskUniPerception") != Nil) {
        return true;
    }
    return false;
}

std::atomic<bool> g_uf_socket_rebind_done{false};

void apply_socket_rebinds() {
    if (!g_orig_send)   g_orig_send   = reinterpret_cast<fn_send_t>(dlsym(RTLD_DEFAULT, "send"));
    if (!g_orig_sendto) g_orig_sendto = reinterpret_cast<fn_sendto_t>(dlsym(RTLD_DEFAULT, "sendto"));
    if (!g_orig_write)  g_orig_write  = reinterpret_cast<fn_write_t>(dlsym(RTLD_DEFAULT, "write"));

    struct rebinding rebinds[] = {
        { "send",   reinterpret_cast<void*>(hooked_send),   g_orig_send   ? nullptr : reinterpret_cast<void**>(&g_orig_send) },
        { "sendto", reinterpret_cast<void*>(hooked_sendto), g_orig_sendto ? nullptr : reinterpret_cast<void**>(&g_orig_sendto) },
        { "write",  reinterpret_cast<void*>(hooked_write),  g_orig_write  ? nullptr : reinterpret_cast<void**>(&g_orig_write) },
    };
    rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));

    compat_guard::record_c_rebind("send",   reinterpret_cast<const void*>(hooked_send),   reinterpret_cast<const void*>(g_orig_send));
    compat_guard::record_c_rebind("sendto", reinterpret_cast<const void*>(hooked_sendto), reinterpret_cast<const void*>(g_orig_sendto));
    compat_guard::record_c_rebind("write",  reinterpret_cast<const void*>(hooked_write),  reinterpret_cast<const void*>(g_orig_write));
}

} // namespace

void install() {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        int savedErrno = errno;
        (void)ensure_t0_ns();

        Dl_info selfInfo{};
        if (dladdr(reinterpret_cast<const void*>(&net_trace::install), &selfInfo) != 0) {
            g_self_fbase = selfInfo.dli_fbase;
        }

        // 先通过 dlsym 解析真实系统地址，防止 lazy __stub_helper 触发 dyld_stub_binder 覆写 GOT
        apply_socket_rebinds();

        bob_log::logf("[NET-TRACE] socket hooks active (send=%p sendto=%p write=%p port=%u minLen=%zu maxFrames=%d)",
                      reinterpret_cast<const void*>(g_orig_send),
                      reinterpret_cast<const void*>(g_orig_sendto),
                      reinterpret_cast<const void*>(g_orig_write),
                      static_cast<unsigned>(detail::kTargetPort),
                      detail::kMinTraceLen,
                      detail::kMaxStackFrames);

        check_event_hooks();
        errno = savedErrno;
    });
}

void check_event_hooks() {
    if (!is_unity_framework_present()) {
        return;
    }
    static dispatch_once_t evOnce;
    dispatch_once(&evOnce, ^{
        int savedErrno = errno;
        void* symOnEvent = dlsym(RTLD_DEFAULT, "GiantSDK_nativeOnEvent");
        void* symInit    = dlsym(RTLD_DEFAULT, "GiantSDK_nativeInit");
        void* symEnable  = dlsym(RTLD_DEFAULT, "GiantSDK_nativeEnableData");

        bool hGadcOnEvent = safe_swizzle_method(
            "GADCSDK", true, "onGAEvent:eventType:eventdata:policyType:isCollectBasedata:",
            7u, reinterpret_cast<IMP>(hooked_gadc_onGAEvent), &g_orig_gadc_onGAEvent);
        bool hGadcEvent = safe_swizzle_method(
            "GADCSDK", true, "event:data:policy:baseData:",
            6u, reinterpret_cast<IMP>(hooked_gadc_event), &g_orig_gadc_event);
        bool hZtOnEvent = safe_swizzle_method(
            "ZTLibBaseInterface", false, "onGAEvent:eventType:eventdata:policyType:isCollectBasedata:",
            7u, reinterpret_cast<IMP>(hooked_zt_onGAEvent), &g_orig_zt_onGAEvent);

        bob_log::logf("[NET-TRACE] [EVENT-INIT] dlsym(GiantSDK_nativeOnEvent)=%p%s init=%p enable=%p | ObjC hooks: GADCSDK.onGAEvent=%d GADCSDK.event=%d ZTLibBaseInterface.onGAEvent=%d",
                      symOnEvent,
                      symOnEvent ? "" : " (stripped/unexported)",
                      symInit,
                      symEnable,
                      hGadcOnEvent ? 1 : 0,
                      hGadcEvent ? 1 : 0,
                      hZtOnEvent ? 1 : 0);
        errno = savedErrno;
    });
}

// ============================================================================
// Enqueue-side IL2CPP / HybridCLR hooks (ExternDllManager.RpcCall / RpcInit / TcpSend)
// Runs on the caller managed thread BEFORE queuing to native SendLoop pthread.
// Only patches writable MethodInfo function pointer slots (never touches __TEXT).
// ============================================================================
namespace {

using fn_il2cpp_walk_stack_t = void (*)(void (*)(const void*, void*), void*);
using fn_il2cpp_meth_name_t  = const char* (*)(const il2cpp::MethodInfo*);
using fn_il2cpp_meth_cls_t   = il2cpp::Class* (*)(const il2cpp::MethodInfo*);
using fn_il2cpp_cls_name_t   = const char* (*)(il2cpp::Class*);
using fn_il2cpp_cls_ns_t     = const char* (*)(il2cpp::Class*);

using fn_ext_rpc_call_t   = int32_t   (*)(uint8_t, uint16_t, uint32_t, uintptr_t, uint32_t, const il2cpp::MethodInfo*);
using fn_ext_rpc_result_t = int32_t   (*)(uint32_t*, uintptr_t, int32_t*, uint8_t*, const il2cpp::MethodInfo*);
using fn_ext_rpc_init_t   = int32_t   (*)(void*, uint16_t, void*, void*, const il2cpp::MethodInfo*);
using fn_ext_tcp_send_t   = int32_t   (*)(uintptr_t, void*, int32_t, int32_t, const il2cpp::MethodInfo*);
using fn_ext_udp_conn_t     = uintptr_t (*)(void*, uint16_t, const il2cpp::MethodInfo*);
using fn_ext_udp_send_t     = int32_t   (*)(uintptr_t, uint16_t, void*, int32_t, uint8_t, const il2cpp::MethodInfo*);
using fn_ext_udp_recv_t     = int32_t   (*)(uintptr_t, uintptr_t, int32_t*, const il2cpp::MethodInfo*);
using fn_ext_udp_send_opt_t = int32_t   (*)(uintptr_t, uint8_t, uint8_t, uint8_t, uint8_t,
                                            uint16_t, uint16_t, const il2cpp::MethodInfo*);

fn_il2cpp_walk_stack_t g_walk_stack = nullptr;
fn_il2cpp_meth_name_t  g_meth_name  = nullptr;
fn_il2cpp_meth_cls_t   g_meth_cls   = nullptr;
fn_il2cpp_cls_name_t   g_cls_name   = nullptr;
fn_il2cpp_cls_ns_t     g_cls_ns     = nullptr;

fn_ext_rpc_call_t     g_orig_ext_rpc_call     = nullptr;
fn_ext_rpc_result_t   g_orig_ext_rpc_result   = nullptr;
fn_ext_rpc_init_t     g_orig_ext_rpc_init     = nullptr;
fn_ext_tcp_send_t     g_orig_ext_tcp_send     = nullptr;
fn_ext_udp_conn_t     g_orig_ext_udp_connect  = nullptr;
fn_ext_udp_send_t     g_orig_ext_udp_send     = nullptr;
fn_ext_udp_recv_t     g_orig_ext_udp_recv     = nullptr;
fn_ext_udp_send_opt_t g_orig_ext_udp_send_opt = nullptr;

os_unfair_lock g_il2cpp_hook_lock = OS_UNFAIR_LOCK_INIT;
std::atomic<bool> g_il2cpp_hook_done{false};
detail::RpcFilterState g_rpc_filter;
detail::UdpRecvLimiter g_udp_recv_limiter;
detail::UdpOptTracker g_udp_opt_tracker;
std::atomic<uint32_t> g_rpc_resp_seq{0};
std::atomic<uint32_t> g_rpc_resp_emitted{0};
std::atomic<uint32_t> g_tcp_enq_seq{0};
std::atomic<uint32_t> g_udp_conn_seq{0};
std::atomic<uint32_t> g_udp_enq_seq{0};
static constexpr uint32_t kMaxTcpEnqLogs = detail::kMaxTcpEnqLogs;

void* resolve_il2cpp_export(const char* name) {
    if (!name) return nullptr;
    static void* s_uf = nullptr;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        uint32_t cnt = _dyld_image_count();
        for (uint32_t i = 0; i < cnt; ++i) {
            const char* nm = _dyld_get_image_name(i);
            if (nm && strstr(nm, "UnityFramework") != nullptr) {
                s_uf = dlopen(nm, RTLD_NOLOAD | RTLD_LAZY);
                if (s_uf) break;
            }
        }
        if (!s_uf) s_uf = dlopen("@rpath/UnityFramework.framework/UnityFramework", RTLD_NOLOAD | RTLD_LAZY);
    });
    void* p = s_uf ? dlsym(s_uf, name) : nullptr;
    return p ? p : dlsym(RTLD_DEFAULT, name);
}

void init_managed_stack_apis() {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        g_walk_stack = reinterpret_cast<fn_il2cpp_walk_stack_t>(resolve_il2cpp_export("il2cpp_current_thread_walk_frame_stack"));
        g_meth_name  = reinterpret_cast<fn_il2cpp_meth_name_t>(resolve_il2cpp_export("il2cpp_method_get_name"));
        g_meth_cls   = reinterpret_cast<fn_il2cpp_meth_cls_t>(resolve_il2cpp_export("il2cpp_method_get_class"));
        g_cls_name   = reinterpret_cast<fn_il2cpp_cls_name_t>(resolve_il2cpp_export("il2cpp_class_get_name"));
        g_cls_ns     = reinterpret_cast<fn_il2cpp_cls_ns_t>(resolve_il2cpp_export("il2cpp_class_get_namespace"));
    });
}

bool is_writable_mem(const void* ptr, size_t len) {
    if (!il2cpp::is_valid_ptr(ptr) || len == 0 || len > 0x1000u) return false;
    vm_address_t addr = reinterpret_cast<vm_address_t>(ptr);
    vm_address_t end  = addr + len;
    while (addr < end) {
        vm_address_t cur = addr;
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info{};
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &cur, &size, VM_REGION_BASIC_INFO_64,
                                        reinterpret_cast<vm_region_info_t>(&info), &count, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || size == 0 || cur > addr) return false;
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) != (VM_PROT_READ | VM_PROT_WRITE)) {
            return false;
        }
        vm_address_t regEnd = cur + size;
        if (regEnd <= addr) return false;
        addr = regEnd;
    }
    return true;
}

unsigned patch_method_info_slots(const il2cpp::MethodInfo* mi, void* hookFn, void** outOrig) {
    if (!mi || !hookFn || !outOrig) return 0u;
    if (!il2cpp::is_readable_mem(mi, 0x70u) || !is_writable_mem(mi, 0x70u)) {
        return 0u;
    }
    auto* slots = reinterpret_cast<uintptr_t*>(const_cast<il2cpp::MethodInfo*>(mi));
    const uintptr_t orig0 = slots[0];
    const uintptr_t hookVal = reinterpret_cast<uintptr_t>(hookFn);
    if (orig0 == 0 || orig0 == hookVal) {
        return 0u;
    }
    *outOrig = reinterpret_cast<void*>(orig0);
    unsigned mask = 0u;
    slots[0] = hookVal;
    mask |= 1u << 0;
    if (slots[1] == orig0) {
        slots[1] = hookVal;
        mask |= 1u << 1;
    }
    if (slots[12] == orig0) {
        slots[12] = hookVal;
        mask |= 1u << 2;
    }
    if (slots[13] == orig0) {
        slots[13] = hookVal;
        mask |= 1u << 3;
    }
    return mask;
}

struct ManagedStackCapture {
    char frames[detail::kMaxStackFrames][128];
    const char* ptrs[detail::kMaxStackFrames];
    int count;
};

void on_managed_stack_frame(const void* framePtr, void* userData) {
    if (!framePtr || !userData) return;
    auto* cap = static_cast<ManagedStackCapture*>(userData);
    if (cap->count >= detail::kMaxStackFrames) return;
    const auto* method = *reinterpret_cast<const il2cpp::MethodInfo* const*>(framePtr);
    if (!il2cpp::is_readable_mem(method, 0x28u)) return;

    const char* mname = g_meth_name ? g_meth_name(method) : nullptr;
    il2cpp::Class* cls = g_meth_cls ? g_meth_cls(method) : nullptr;
    const char* cname = (cls && il2cpp::is_readable_mem(cls, 0x20u) && g_cls_name) ? g_cls_name(cls) : nullptr;
    const char* cns   = (cls && il2cpp::is_readable_mem(cls, 0x20u) && g_cls_ns)   ? g_cls_ns(cls)   : nullptr;

    char* dst = cap->frames[cap->count];
    if (cns && cns[0] && cname && cname[0]) {
        snprintf(dst, 128, "%.40s.%.44s:%.40s", cns, cname, (mname && mname[0]) ? mname : "?");
    } else if (cname && cname[0]) {
        snprintf(dst, 128, "%.60s:%.64s", cname, (mname && mname[0]) ? mname : "?");
    } else {
        snprintf(dst, 128, "%.124s", (mname && mname[0]) ? mname : "<unknown>");
    }
    cap->ptrs[cap->count] = dst;
    ++cap->count;
}

void capture_managed_stack(ManagedStackCapture* cap) {
    cap->count = 0;
    if (!g_walk_stack) return;
    g_walk_stack(&on_managed_stack_frame, cap);
}

int32_t hooked_ext_rpc_call(uint8_t mainCmd, uint16_t subCmd, uint32_t uiSeq,
                              uintptr_t buff, uint32_t len, const il2cpp::MethodInfo* method) {
    fn_ext_rpc_call_t orig = g_orig_ext_rpc_call;
    if (t_net_trace_depth > 0) {
        return orig ? orig(mainCmd, subCmd, uiSeq, buff, len, method) : -1;
    }

    int savedInErrno = errno;
    const size_t rawLen = static_cast<size_t>(len);
    const size_t wireEst = detail::rpc_wire_est(rawLen);
    uint32_t seq = 0;
    uint32_t telCount = 0;
    detail::RpcLogAction action = g_rpc_filter.decide(mainCmd, subCmd, &seq, &telCount);
    const bool captureFull = (action == detail::RpcLogAction::FullDetail);
    const bool captureSummary = (action == detail::RpcLogAction::TelemetrySummary);

    char wall[20] = {0};
    uint64_t elapsedMs = 0;
    char plainHex[detail::kHexDumpBytes * 2u + 1u] = {0};
    char plainAscii[220] = {0};
    ManagedStackCapture csCap{};
    char btStrs[detail::kMaxStackFrames][128];
    const char* btPtrs[detail::kMaxStackFrames];
    int btCount = 0;

    if (captureFull || captureSummary) {
        TraceDepthGuard guard;
        uint64_t nowNs = monotonic_ns();
        elapsedMs = elapsed_ms_since(nowNs);
        format_wall_time(wall, sizeof(wall));

        if (captureFull) {
            if (buff != 0 && rawLen > 0) {
                size_t peekLen = (rawLen < 512u) ? rawLen : 512u;
                const void* ptr = reinterpret_cast<const void*>(buff);
                if (il2cpp::is_readable_mem(ptr, peekLen)) {
                    detail::format_hex_prefix(ptr, peekLen, detail::kHexDumpBytes, plainHex, sizeof(plainHex));
                    detail::format_ascii_preview(ptr, peekLen, 512u, plainAscii, sizeof(plainAscii));
                }
            }
            capture_managed_stack(&csCap);
            void* rawFrames[32]{};
            int rawCnt = backtrace(rawFrames, 32);
            format_native_frames(rawFrames, rawCnt, btStrs, btPtrs, &btCount);
        }
    }

    errno = savedInErrno;
    int32_t ret = orig ? orig(mainCmd, subCmd, uiSeq, buff, len, method) : -1;
    int outErrno = errno;

    if (captureFull) {
        TraceDepthGuard guard;
        @autoreleasepool {
            const char* tag = (wireEst == detail::kMarkLen852) ? "WIRE852"
                            : (wireEst == detail::kMarkLen100) ? "WIRE100"
                            : "WIRE_RPC";
            unsigned long long sec = elapsedMs / 1000ULL;
            unsigned long long ms  = elapsedMs % 1000ULL;
            bob_log::logf("[NET-TRACE] [RPC-ENQ] #%u +%llu.%03llus (%s) [%s] main=0x%02x sub=0x%04x seq=0x%08x rawLen=%u wireEst=%zu ret=%d plain64=%s ascii=\"%s\"",
                          seq, sec, ms, wall, tag,
                          static_cast<unsigned>(mainCmd),
                          static_cast<unsigned>(subCmd),
                          static_cast<unsigned>(uiSeq),
                          static_cast<unsigned>(len),
                          wireEst,
                          static_cast<int>(ret),
                          plainHex[0] ? plainHex : "-",
                          plainAscii[0] ? plainAscii : "");
            if (csCap.count > 0) {
                detail::chunk_and_emit_frames(csCap.ptrs, csCap.count, [&](int part, const char* text) {
                    bob_log::logf("[NET-TRACE] [RPC-CS] #%u cs(n=%d p=%d): %s",
                                  seq, csCap.count, part, text);
                });
            }
            if (btCount > 0) {
                detail::chunk_and_emit_frames(btPtrs, btCount, [&](int part, const char* text) {
                    bob_log::logf("[NET-TRACE] [RPC-BT] #%u bt(n=%d p=%d): %s",
                                  seq, btCount, part, text);
                });
            }
        }
    } else if (captureSummary) {
        TraceDepthGuard guard;
        @autoreleasepool {
            unsigned long long sec = elapsedMs / 1000ULL;
            unsigned long long ms  = elapsedMs % 1000ULL;
            bob_log::logf("[NET-TRACE] [RPC-TEL] #%u +%llu.%03llus (%s) telCount=%u main=0x%02x sub=0x%04x seq=0x%08x rawLen=%u wireEst=%zu ret=%d",
                          seq, sec, ms, wall,
                          telCount,
                          static_cast<unsigned>(mainCmd),
                          static_cast<unsigned>(subCmd),
                          static_cast<unsigned>(uiSeq),
                          static_cast<unsigned>(len),
                          wireEst,
                          static_cast<int>(ret));
        }
    }
    errno = outErrno;
    return ret;
}

int32_t hooked_ext_rpc_result(uint32_t* seqId, uintptr_t szBuff, int32_t* iLen,
                                uint8_t* uiFlag, const il2cpp::MethodInfo* method) {
    fn_ext_rpc_result_t orig = g_orig_ext_rpc_result;
    if (t_net_trace_depth > 0) {
        return orig ? orig(seqId, szBuff, iLen, uiFlag, method) : -1;
    }

    int savedInErrno = errno;
    int32_t inCap = 0;
    if (iLen && il2cpp::is_readable_mem(iLen, sizeof(int32_t))) {
        inCap = *iLen;
    }
    errno = savedInErrno;

    int32_t ret = orig ? orig(seqId, szBuff, iLen, uiFlag, method) : -1;
    int outErrno = errno;

    int32_t outLen = 0;
    if (ret >= 0 && iLen && il2cpp::is_readable_mem(iLen, sizeof(int32_t))) {
        outLen = *iLen;
    }
    // _RpcResult 返回 0 表示成功取到解包后的下行消息（-6 表示队列为空，-5 表示已断开）
    if (ret >= 0 && outLen > 0) {
        if (g_rpc_resp_emitted.load(std::memory_order_relaxed) < detail::kMaxRpcRespLogs &&
            (g_rpc_resp_emitted.fetch_add(1, std::memory_order_relaxed) + 1u) <= detail::kMaxRpcRespLogs) {
            TraceDepthGuard guard;
            uint32_t seq = g_rpc_resp_seq.fetch_add(1, std::memory_order_relaxed) + 1u;
            uint64_t elapsedMs = elapsed_ms_since(monotonic_ns());
            char wall[20] = {0};
            format_wall_time(wall, sizeof(wall));

            uint32_t outSeqId = (seqId && il2cpp::is_readable_mem(seqId, sizeof(uint32_t))) ? *seqId : 0u;
            uint8_t outFlag   = (uiFlag && il2cpp::is_readable_mem(uiFlag, sizeof(uint8_t))) ? *uiFlag : 0u;

            char plainHex[detail::kHexDumpBytes * 2u + 1u] = {0};
            char plainAscii[220] = {0};
            if (szBuff != 0 && inCap > 0 && outLen <= inCap) {
                size_t peekLen = (static_cast<size_t>(outLen) < 512u) ? static_cast<size_t>(outLen) : 512u;
                const void* rawPtr = reinterpret_cast<const void*>(szBuff);
                if (il2cpp::is_readable_mem(rawPtr, peekLen)) {
                    detail::format_hex_prefix(rawPtr, peekLen, detail::kHexDumpBytes, plainHex, sizeof(plainHex));
                    detail::format_ascii_preview(rawPtr, peekLen, peekLen, plainAscii, sizeof(plainAscii));
                }
            }
            @autoreleasepool {
                bob_log::logf("[NET-TRACE] [RPC-RESP] #%u +%llu.%03llus (%s) seqId=0x%08x flag=0x%02x iLen=%d ret=%d plain64=%s ascii=\"%s\"",
                              seq,
                              static_cast<unsigned long long>(elapsedMs / 1000ULL),
                              static_cast<unsigned long long>(elapsedMs % 1000ULL),
                              wall,
                              static_cast<unsigned>(outSeqId),
                              static_cast<unsigned>(outFlag),
                              static_cast<int>(outLen),
                              static_cast<int>(ret),
                              plainHex[0] ? plainHex : "-",
                              plainAscii[0] ? plainAscii : "");
            }
        }
    }
    errno = outErrno;
    return ret;
}

int32_t hooked_ext_tcp_send(uintptr_t tcpInst, void* byteArrObj, int32_t len, int32_t flag,
                              const il2cpp::MethodInfo* method) {
    fn_ext_tcp_send_t orig = g_orig_ext_tcp_send;
    if (t_net_trace_depth > 0) {
        return orig ? orig(tcpInst, byteArrObj, len, flag, method) : -1;
    }

    int savedInErrno = errno;
    uint32_t seq = g_tcp_enq_seq.fetch_add(1, std::memory_order_relaxed) + 1u;
    bool shouldLog = (seq <= kMaxTcpEnqLogs);

    char wall[20] = {0};
    uint64_t elapsedMs = 0;
    char plainHex[detail::kHexDumpBytes * 2u + 1u] = {0};
    char plainAscii[220] = {0};
    ManagedStackCapture csCap{};

    if (shouldLog) {
        TraceDepthGuard guard;
        uint64_t nowNs = monotonic_ns();
        elapsedMs = elapsed_ms_since(nowNs);
        format_wall_time(wall, sizeof(wall));

        if (len > 0 && byteArrObj && il2cpp::is_readable_mem(byteArrObj, 0x20u)) {
            uint32_t arrLen = *reinterpret_cast<const uint32_t*>(
                reinterpret_cast<const uint8_t*>(byteArrObj) + 0x18u);
            size_t avail = static_cast<size_t>(arrLen);
            size_t req = static_cast<size_t>(len);
            size_t n = (req < avail) ? req : avail;
            if (n > 512u) n = 512u;
            const void* payload = reinterpret_cast<const uint8_t*>(byteArrObj) + 0x20u;
            if (n > 0 && il2cpp::is_readable_mem(payload, n)) {
                detail::format_hex_prefix(payload, n, detail::kHexDumpBytes, plainHex, sizeof(plainHex));
                detail::format_ascii_preview(payload, n, n, plainAscii, sizeof(plainAscii));
            }
        }
        capture_managed_stack(&csCap);
    }

    errno = savedInErrno;
    int32_t ret = orig ? orig(tcpInst, byteArrObj, len, flag, method) : -1;
    int outErrno = errno;

    if (shouldLog) {
        TraceDepthGuard guard;
        @autoreleasepool {
            unsigned long long sec = elapsedMs / 1000ULL;
            unsigned long long ms  = elapsedMs % 1000ULL;
            bob_log::logf("[NET-TRACE] [TCP-ENQ] #%u +%llu.%03llus (%s) inst=0x%llx len=%d flag=0x%02x ret=%d plain64=%s ascii=\"%s\"",
                          seq, sec, ms, wall,
                          static_cast<unsigned long long>(tcpInst),
                          static_cast<int>(len),
                          static_cast<unsigned>(flag & 0xff),
                          static_cast<int>(ret),
                          plainHex[0] ? plainHex : "-",
                          plainAscii[0] ? plainAscii : "");
            if (csCap.count > 0) {
                detail::chunk_and_emit_frames(csCap.ptrs, csCap.count, [&](int part, const char* text) {
                    bob_log::logf("[NET-TRACE] [TCP-CS] #%u cs(n=%d p=%d): %s",
                                  seq, csCap.count, part, text);
                });
            }
        }
    }
    errno = outErrno;
    return ret;
}

int32_t hooked_ext_rpc_init(void* szIpStr, uint16_t port, void* keyStr, void* verStr,
                              const il2cpp::MethodInfo* method) {
    fn_ext_rpc_init_t orig = g_orig_ext_rpc_init;
    int savedInErrno = errno;
    if (t_net_trace_depth == 0) {
        TraceDepthGuard guard;
        std::string ip = il2cpp::read_string(szIpStr);
        std::string ver = il2cpp::read_string(verStr);
        std::string key = il2cpp::read_string(keyStr);
        bob_log::logf("[NET-TRACE] [RPC-INIT] ip=%s port=%u ver=%s keyLen=%zu",
                      ip.empty() ? "-" : ip.c_str(),
                      static_cast<unsigned>(port),
                      ver.empty() ? "-" : ver.c_str(),
                      key.size());
    }
    errno = savedInErrno;
    return orig ? orig(szIpStr, port, keyStr, verStr, method) : -1;
}

uintptr_t hooked_ext_udp_connect(void* addrStr, uint16_t port, const il2cpp::MethodInfo* method) {
    fn_ext_udp_conn_t orig = g_orig_ext_udp_connect;
    if (t_net_trace_depth > 0) {
        return orig ? orig(addrStr, port, method) : 0;
    }

    int savedInErrno = errno;
    uint32_t seq = g_udp_conn_seq.fetch_add(1, std::memory_order_relaxed) + 1u;
    bool shouldLog = (seq <= detail::kMaxUdpConnLogs);
    std::string addr;
    uint64_t elapsedMs = 0;
    char wall[20] = {0};

    if (shouldLog) {
        TraceDepthGuard guard;
        addr = il2cpp::read_string(addrStr);
        elapsedMs = elapsed_ms_since(monotonic_ns());
        format_wall_time(wall, sizeof(wall));
    }

    errno = savedInErrno;
    uintptr_t inst = orig ? orig(addrStr, port, method) : 0;
    int outErrno = errno;

    if (shouldLog) {
        TraceDepthGuard guard;
        @autoreleasepool {
            bob_log::logf("[NET-TRACE] [UDP-CONN] #%u +%llu.%03llus (%s) addr=%s port=%u inst=0x%llx",
                          seq,
                          static_cast<unsigned long long>(elapsedMs / 1000ULL),
                          static_cast<unsigned long long>(elapsedMs % 1000ULL),
                          wall,
                          addr.empty() ? "-" : addr.c_str(),
                          static_cast<unsigned>(port),
                          static_cast<unsigned long long>(inst));
        }
    }
    errno = outErrno;
    return inst;
}

int32_t hooked_ext_udp_send(uintptr_t udpInst, uint16_t msgNo, void* byteArrObj,
                              int32_t len, uint8_t reliable, const il2cpp::MethodInfo* method) {
    fn_ext_udp_send_t orig = g_orig_ext_udp_send;
    if (t_net_trace_depth > 0 || !byteArrObj || len <= 0) {
        return orig ? orig(udpInst, msgNo, byteArrObj, len, reliable, method) : -1;
    }

    int savedInErrno = errno;
    bool arrHdrOk = il2cpp::is_readable_mem(byteArrObj, 0x20u);
    uint32_t arrLen = 0;
    if (arrHdrOk) {
        arrLen = *reinterpret_cast<const uint32_t*>(
            reinterpret_cast<const uint8_t*>(byteArrObj) + 0x18u);
    }
    if (arrHdrOk && arrLen == 0) {
        errno = savedInErrno;
        return orig ? orig(udpInst, msgNo, byteArrObj, len, reliable, method) : -1;
    }

    uint32_t seq = g_udp_enq_seq.fetch_add(1, std::memory_order_relaxed) + 1u;
    bool shouldLog = (seq <= detail::kMaxUdpEnqLogs);

    char wall[20] = {0};
    uint64_t elapsedMs = 0;
    char plainHex[detail::kHexDumpBytes * 2u + 1u] = {0};
    char plainAscii[220] = {0};
    ManagedStackCapture csCap{};

    if (shouldLog) {
        TraceDepthGuard guard;
        elapsedMs = elapsed_ms_since(monotonic_ns());
        format_wall_time(wall, sizeof(wall));

        if (arrHdrOk) {
            size_t avail = static_cast<size_t>(arrLen);
            size_t req = static_cast<size_t>(len);
            size_t n = (req < avail) ? req : avail;
            if (n > 512u) n = 512u;
            const void* rawPtr = reinterpret_cast<const uint8_t*>(byteArrObj) + 0x20u;
            if (n > 0 && il2cpp::is_readable_mem(rawPtr, n)) {
                detail::format_hex_prefix(rawPtr, n, detail::kHexDumpBytes, plainHex, sizeof(plainHex));
                detail::format_ascii_preview(rawPtr, n, n, plainAscii, sizeof(plainAscii));
            }
        }
        capture_managed_stack(&csCap);
    }

    errno = savedInErrno;
    int32_t ret = orig ? orig(udpInst, msgNo, byteArrObj, len, reliable, method) : -1;
    int outErrno = errno;

    if (shouldLog) {
        TraceDepthGuard guard;
        @autoreleasepool {
            bob_log::logf("[NET-TRACE] [UDP-ENQ] #%u +%llu.%03llus (%s) inst=0x%llx msg=0x%04x len=%d rel=%u ret=%d plain64=%s ascii=\"%s\"",
                          seq,
                          static_cast<unsigned long long>(elapsedMs / 1000ULL),
                          static_cast<unsigned long long>(elapsedMs % 1000ULL),
                          wall,
                          static_cast<unsigned long long>(udpInst),
                          static_cast<unsigned>(msgNo),
                          static_cast<int>(len),
                          static_cast<unsigned>(reliable & 1u),
                          static_cast<int>(ret),
                          plainHex[0] ? plainHex : "-",
                          plainAscii[0] ? plainAscii : "");
            if (csCap.count > 0) {
                detail::chunk_and_emit_frames(csCap.ptrs, csCap.count, [&](int part, const char* text) {
                    bob_log::logf("[NET-TRACE] [UDP-CS] #%u cs(n=%d p=%d): %s",
                                  seq, csCap.count, part, text);
                });
            }
        }
    }
    errno = outErrno;
    return ret;
}

int32_t hooked_ext_udp_recv(uintptr_t udpInst, uintptr_t dataPtr, int32_t* lenPtr,
                              const il2cpp::MethodInfo* method) {
    fn_ext_udp_recv_t orig = g_orig_ext_udp_recv;
    if (t_net_trace_depth > 0) {
        return orig ? orig(udpInst, dataPtr, lenPtr, method) : -1;
    }

    int savedInErrno = errno;
    int32_t inCap = 0;
    if (lenPtr && il2cpp::is_readable_mem(lenPtr, sizeof(int32_t))) {
        inCap = *lenPtr;
    }
    errno = savedInErrno;

    int32_t ret = orig ? orig(udpInst, dataPtr, lenPtr, method) : -1;
    int outErrno = errno;

    int32_t outLen = 0;
    if (ret >= 0 && lenPtr && il2cpp::is_readable_mem(lenPtr, sizeof(int32_t))) {
        outLen = *lenPtr;
    }
    // _UdpRecv 返回 0 表示有有效 UDP 消息，负数 (-6/-11/-5/-4/-1) 表示空队列或错误
    if (ret >= 0 && outLen > 0) {
        uint64_t nowNs = monotonic_ns();
        uint32_t seq = 0;
        uint32_t skippedShort = 0;
        if (g_udp_recv_limiter.try_acquire(outLen, nowNs, &seq, &skippedShort)) {
            TraceDepthGuard guard;
            uint64_t elapsedMs = elapsed_ms_since(nowNs);
            char wall[20] = {0};
            format_wall_time(wall, sizeof(wall));

            char plainHex[detail::kHexDumpBytes * 2u + 1u] = {0};
            char plainAscii[220] = {0};
            if (dataPtr != 0 && inCap > 0 && outLen <= inCap) {
                size_t peekLen = (static_cast<size_t>(outLen) < 512u) ? static_cast<size_t>(outLen) : 512u;
                const void* rawPtr = reinterpret_cast<const void*>(dataPtr);
                if (il2cpp::is_readable_mem(rawPtr, peekLen)) {
                    detail::format_hex_prefix(rawPtr, peekLen, detail::kHexDumpBytes, plainHex, sizeof(plainHex));
                    detail::format_ascii_preview(rawPtr, peekLen, peekLen, plainAscii, sizeof(plainAscii));
                }
            }
            @autoreleasepool {
                bob_log::logf("[NET-TRACE] [UDP-RESP] #%u +%llu.%03llus (%s) inst=0x%llx len=%d ret=%d skipShort=%u plain64=%s ascii=\"%s\"",
                              seq,
                              static_cast<unsigned long long>(elapsedMs / 1000ULL),
                              static_cast<unsigned long long>(elapsedMs % 1000ULL),
                              wall,
                              static_cast<unsigned long long>(udpInst),
                              static_cast<int>(outLen),
                              static_cast<int>(ret),
                              skippedShort,
                              plainHex[0] ? plainHex : "-",
                              plainAscii[0] ? plainAscii : "");
            }
        }
    }
    errno = outErrno;
    return ret;
}

int32_t hooked_ext_udp_send_opt(uintptr_t udpInst, uint8_t hasMove, uint8_t hasFeed,
                                  uint8_t hasBreak, uint8_t hasRelife,
                                  uint16_t param1, uint16_t param2,
                                  const il2cpp::MethodInfo* method) {
    fn_ext_udp_send_opt_t orig = g_orig_ext_udp_send_opt;
    if (t_net_trace_depth > 0) {
        return orig ? orig(udpInst, hasMove, hasFeed, hasBreak, hasRelife, param1, param2, method) : -1;
    }

    int savedInErrno = errno;
    errno = savedInErrno;
    int32_t ret = orig ? orig(udpInst, hasMove, hasFeed, hasBreak, hasRelife, param1, param2, method) : -1;
    int outErrno = errno;

    uint64_t nowNs = monotonic_ns();
    detail::UdpOptEmitInfo emitInfo{};
    detail::UdpOptLogKind emitKind = g_udp_opt_tracker.observe(
        hasMove, hasFeed, hasBreak, hasRelife, ret, nowNs, &emitInfo);
    if (emitKind != detail::UdpOptLogKind::None) {
        TraceDepthGuard guard;
        uint64_t elapsedMs = elapsed_ms_since(nowNs);
        char wall[20] = {0};
        format_wall_time(wall, sizeof(wall));

        uint32_t natTotal = 0, natPeak = 0, natCur = 0;
        int natConn = -1;
        if (udpInst != 0 &&
            il2cpp::is_valid_ptr(reinterpret_cast<const void*>(udpInst)) &&
            il2cpp::is_readable_mem(reinterpret_cast<const void*>(udpInst), 0x3e8u)) {
            natTotal = *reinterpret_cast<const uint32_t*>(udpInst + 0x70u);
            natPeak  = *reinterpret_cast<const uint32_t*>(udpInst + 0x78u);
            natCur   = *reinterpret_cast<const uint32_t*>(udpInst + 0x7cu);
            natConn  = static_cast<int>(
                __atomic_load_n(reinterpret_cast<const uint8_t*>(udpInst + 0x3e2u), __ATOMIC_ACQUIRE) & 1u);
        }

        if (emitKind == detail::UdpOptLogKind::BurstOp) {
            ManagedStackCapture csCap{};
            if (emitInfo.capture_cs) {
                capture_managed_stack(&csCap);
            }
            @autoreleasepool {
                bob_log::logf(
                    "[NET-TRACE] [UDP-OPT] #%u +%llu.%03llus (%s) mode=OP inst=0x%llx mv=%u fd=%u br=%u rl=%u p1=%u p2=%u ret=%d conn=%d nat=(tot=%u pk=%u cur=%u) seq=%llu",
                    emitInfo.emit_idx,
                    static_cast<unsigned long long>(elapsedMs / 1000ULL),
                    static_cast<unsigned long long>(elapsedMs % 1000ULL),
                    wall,
                    static_cast<unsigned long long>(udpInst),
                    static_cast<unsigned>(hasMove ? 1u : 0u),
                    static_cast<unsigned>(hasFeed ? 1u : 0u),
                    static_cast<unsigned>(hasBreak ? 1u : 0u),
                    static_cast<unsigned>(hasRelife ? 1u : 0u),
                    static_cast<unsigned>(param1),
                    static_cast<unsigned>(param2),
                    static_cast<int>(ret),
                    natConn,
                    natTotal, natPeak, natCur,
                    static_cast<unsigned long long>(emitInfo.total_calls));
                if (csCap.count > 0) {
                    detail::chunk_and_emit_frames(csCap.ptrs, csCap.count, [&](int part, const char* text) {
                        bob_log::logf("[NET-TRACE] [UDP-OPT-CS] #%u cs(n=%d p=%d): %s",
                                      emitInfo.emit_idx, csCap.count, part, text);
                    });
                }
            }
        } else {
            @autoreleasepool {
                bob_log::logf(
                    "[NET-TRACE] [UDP-OPT] #%u +%llu.%03llus (%s) mode=1S inst=0x%llx conn=%d wTot=%u wFd=%u wBr=%u wRl=%u wErr=%u pkTot=%u pkFd=%u minFdMs=%d tot=%llu fd=%llu br=%llu rl=%llu err=%llu nat=(tot=%u pk=%u cur=%u)",
                    emitInfo.emit_idx,
                    static_cast<unsigned long long>(elapsedMs / 1000ULL),
                    static_cast<unsigned long long>(elapsedMs % 1000ULL),
                    wall,
                    static_cast<unsigned long long>(udpInst),
                    natConn,
                    emitInfo.win_total, emitInfo.win_feed, emitInfo.win_break,
                    emitInfo.win_relife, emitInfo.win_err,
                    emitInfo.peak_total_sec, emitInfo.peak_feed_sec,
                    static_cast<int>(emitInfo.min_feed_dt_ms),
                    static_cast<unsigned long long>(emitInfo.total_calls),
                    static_cast<unsigned long long>(emitInfo.feed_calls),
                    static_cast<unsigned long long>(emitInfo.break_calls),
                    static_cast<unsigned long long>(emitInfo.relife_calls),
                    static_cast<unsigned long long>(emitInfo.err_calls),
                    natTotal, natPeak, natCur);
            }
        }
    }
    errno = outErrno;
    return ret;
}

} // namespace

void check_il2cpp_hooks() {
    if (g_il2cpp_hook_done.load(std::memory_order_acquire)) {
        return;
    }
    if (!il2cpp::is_ready()) {
        return;
    }
    net_trace::install();

    bool installedNow = false;
    il2cpp::Class* extCls = nullptr;
    const il2cpp::MethodInfo* mRpcCall   = nullptr;
    const il2cpp::MethodInfo* mRpcResult = nullptr;
    const il2cpp::MethodInfo* mRpcInit   = nullptr;
    const il2cpp::MethodInfo* mTcpSend   = nullptr;
    const il2cpp::MethodInfo* mUdpConn    = nullptr;
    const il2cpp::MethodInfo* mUdpSend    = nullptr;
    const il2cpp::MethodInfo* mUdpRecv    = nullptr;
    const il2cpp::MethodInfo* mUdpSendOpt = nullptr;
    unsigned maskCall = 0u, maskResult = 0u, maskInit = 0u, maskTcp = 0u;
    unsigned maskUdpConn = 0u, maskUdpSend = 0u, maskUdpRecv = 0u, maskUdpSendOpt = 0u;
    void* origCallCopy = nullptr;
    int walkApi = 0;

    os_unfair_lock_lock(&g_il2cpp_hook_lock);
    if (!g_il2cpp_hook_done.load(std::memory_order_relaxed)) {
        init_managed_stack_apis();
        extCls = il2cpp::find_class("", "ExternDllManager");
        if (extCls) {
            mRpcCall    = il2cpp::find_method(extCls, "RpcCall", 5);
            mRpcResult  = il2cpp::find_method(extCls, "RpcResult", 4);
            mRpcInit    = il2cpp::find_method(extCls, "RpcInit", 4);
            mTcpSend    = il2cpp::find_method(extCls, "TcpSend", 4);
            mUdpConn    = il2cpp::find_method(extCls, "UdpConnect", 2);
            mUdpSend    = il2cpp::find_method(extCls, "UdpSend", 5);
            mUdpRecv    = il2cpp::find_method(extCls, "UdpRecv", 3);
            mUdpSendOpt = il2cpp::find_method(extCls, "UdpSendOpt", 7);

            maskCall = mRpcCall
                ? patch_method_info_slots(mRpcCall, reinterpret_cast<void*>(&hooked_ext_rpc_call),
                                          reinterpret_cast<void**>(&g_orig_ext_rpc_call))
                : 0u;
            maskResult = mRpcResult
                ? patch_method_info_slots(mRpcResult, reinterpret_cast<void*>(&hooked_ext_rpc_result),
                                          reinterpret_cast<void**>(&g_orig_ext_rpc_result))
                : 0u;
            maskInit = mRpcInit
                ? patch_method_info_slots(mRpcInit, reinterpret_cast<void*>(&hooked_ext_rpc_init),
                                          reinterpret_cast<void**>(&g_orig_ext_rpc_init))
                : 0u;
            maskTcp = mTcpSend
                ? patch_method_info_slots(mTcpSend, reinterpret_cast<void*>(&hooked_ext_tcp_send),
                                          reinterpret_cast<void**>(&g_orig_ext_tcp_send))
                : 0u;
            maskUdpConn = mUdpConn
                ? patch_method_info_slots(mUdpConn, reinterpret_cast<void*>(&hooked_ext_udp_connect),
                                          reinterpret_cast<void**>(&g_orig_ext_udp_connect))
                : 0u;
            maskUdpSend = mUdpSend
                ? patch_method_info_slots(mUdpSend, reinterpret_cast<void*>(&hooked_ext_udp_send),
                                          reinterpret_cast<void**>(&g_orig_ext_udp_send))
                : 0u;
            maskUdpRecv = mUdpRecv
                ? patch_method_info_slots(mUdpRecv, reinterpret_cast<void*>(&hooked_ext_udp_recv),
                                          reinterpret_cast<void**>(&g_orig_ext_udp_recv))
                : 0u;
            maskUdpSendOpt = mUdpSendOpt
                ? patch_method_info_slots(mUdpSendOpt, reinterpret_cast<void*>(&hooked_ext_udp_send_opt),
                                          reinterpret_cast<void**>(&g_orig_ext_udp_send_opt))
                : 0u;

            if (maskCall || maskResult || maskInit || maskTcp || maskUdpConn || maskUdpSend || maskUdpRecv || maskUdpSendOpt) {
                g_il2cpp_hook_done.store(true, std::memory_order_release);
                installedNow = true;
                origCallCopy = reinterpret_cast<void*>(g_orig_ext_rpc_call);
                walkApi = (g_walk_stack && g_meth_name && g_meth_cls) ? 1 : 0;
            }
        }
    }
    os_unfair_lock_unlock(&g_il2cpp_hook_lock);

    if (installedNow) {
        int savedErrno = errno;
        if (!g_uf_socket_rebind_done.exchange(true, std::memory_order_acq_rel)) {
            apply_socket_rebinds();
            bob_log::logf("[NET-TRACE] [SOCK-REBIND] deferred check after UnityFramework ready (send=%p sendto=%p write=%p)",
                          reinterpret_cast<const void*>(g_orig_send),
                          reinterpret_cast<const void*>(g_orig_sendto),
                          reinterpret_cast<const void*>(g_orig_write));
        }

        unsigned long long callRva = 0;
        if (origCallCopy) {
            Dl_info di{};
            if (dladdr(origCallCopy, &di) != 0 && di.dli_fbase) {
                callRva = static_cast<unsigned long long>(
                    reinterpret_cast<uintptr_t>(origCallCopy) - reinterpret_cast<uintptr_t>(di.dli_fbase));
            }
        }
        bob_log::logf("[NET-TRACE] [IL2CPP-HOOK] ExternDllManager cls=%p RpcCall=%p(slots=0x%x orig=%p uf+0x%llx) RpcResult=%p(slots=0x%x) RpcInit=%p(slots=0x%x) TcpSend=%p(slots=0x%x) UdpConn=%p(slots=0x%x) UdpSend=%p(slots=0x%x) UdpRecv=%p(slots=0x%x) UdpSendOpt=%p(slots=0x%x) walkApi=%d",
                      extCls,
                      mRpcCall, maskCall, origCallCopy, callRva,
                      mRpcResult, maskResult,
                      mRpcInit, maskInit,
                      mTcpSend, maskTcp,
                      mUdpConn, maskUdpConn,
                      mUdpSend, maskUdpSend,
                      mUdpRecv, maskUdpRecv,
                      mUdpSendOpt, maskUdpSendOpt,
                      walkApi);
        errno = savedErrno;
    }
}

} // namespace net_trace

#endif // ENABLE_NET_TRACE
