#include "net_trace_probe.h"
#include "compat_guard.h"
#include "fishhook.h"
#include "plugin_log.h"

#if !ENABLE_NET_TRACE

namespace net_trace {
void install() {}
void check_event_hooks() {}
} // namespace net_trace

#else

#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <execinfo.h>
#include <mach-o/dyld.h>
#include <netinet/in.h>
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

void emit_captured_trace(const char* apiName, int fd, const CapturedTrace& cap,
                         ssize_t ret, int outErrno) {
    if (!cap.active) return;

    char frameStrs[detail::kMaxStackFrames][128];
    const char* framePtrs[detail::kMaxStackFrames];
    int outCount = 0;
    bool skippedSelfPrefix = false;

    for (int i = 0; i < cap.rawFrameCount && outCount < detail::kMaxStackFrames; ++i) {
        void* addr = cap.rawFrames[i];
        if (!addr) continue;
        Dl_info info{};
        memset(&info, 0, sizeof(info));
        int ok = dladdr(addr, &info);
        if (!skippedSelfPrefix && i < 4 && ok != 0 && g_self_fbase != nullptr &&
            info.dli_fbase == g_self_fbase) {
            continue;
        }
        skippedSelfPrefix = true;

        char* dst = frameStrs[outCount];
        if (ok != 0 && info.dli_fbase != nullptr) {
            const char* img = "?";
            if (info.dli_fname && info.dli_fname[0]) {
                const char* slash = strrchr(info.dli_fname, '/');
                img = (slash && slash[1]) ? (slash + 1) : info.dli_fname;
            }
            uintptr_t off = reinterpret_cast<uintptr_t>(addr) - reinterpret_cast<uintptr_t>(info.dli_fbase);
            if (info.dli_sname && info.dli_sname[0] && strcmp(info.dli_sname, "<redacted>") != 0) {
                snprintf(dst, sizeof(frameStrs[outCount]), "%s+0x%llx(%.48s)",
                         img, static_cast<unsigned long long>(off), info.dli_sname);
            } else {
                snprintf(dst, sizeof(frameStrs[outCount]), "%s+0x%llx",
                         img, static_cast<unsigned long long>(off));
            }
        } else {
            snprintf(dst, sizeof(frameStrs[outCount]), "0x%llx",
                     static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(addr)));
        }
        framePtrs[outCount] = dst;
        ++outCount;
    }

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
        g_orig_send   = reinterpret_cast<fn_send_t>(dlsym(RTLD_DEFAULT, "send"));
        g_orig_sendto = reinterpret_cast<fn_sendto_t>(dlsym(RTLD_DEFAULT, "sendto"));
        g_orig_write  = reinterpret_cast<fn_write_t>(dlsym(RTLD_DEFAULT, "write"));

        struct rebinding rebinds[] = {
            { "send",   reinterpret_cast<void*>(hooked_send),   reinterpret_cast<void**>(&g_orig_send) },
            { "sendto", reinterpret_cast<void*>(hooked_sendto), reinterpret_cast<void**>(&g_orig_sendto) },
            { "write",  reinterpret_cast<void*>(hooked_write),  reinterpret_cast<void**>(&g_orig_write) },
        };
        rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));

        compat_guard::record_c_rebind("send",   reinterpret_cast<const void*>(hooked_send),   reinterpret_cast<const void*>(g_orig_send));
        compat_guard::record_c_rebind("sendto", reinterpret_cast<const void*>(hooked_sendto), reinterpret_cast<const void*>(g_orig_sendto));
        compat_guard::record_c_rebind("write",  reinterpret_cast<const void*>(hooked_write),  reinterpret_cast<const void*>(g_orig_write));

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

} // namespace net_trace

#endif // ENABLE_NET_TRACE
