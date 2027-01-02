#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include "plugin_log.h"
#include "compat_guard.h"
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string>
#include <string.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_log_cpath[1024] = {0};
static NSUncaughtExceptionHandler* g_prev_exc_handler = nullptr;

NSString* bob_log_path_ns(void) {
    static NSString* s_path = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // 2026-12-30 晚：不再落 Documents（沙盒残留、可被风控扫描当异常文件），改 tmp + 中性文件名
        NSString* base = NSTemporaryDirectory();
        if (!base || base.length == 0) base = @"/tmp";
        s_path = [base stringByAppendingPathComponent:@"bob_dbg.log"];
        const char* cp = s_path.fileSystemRepresentation;
        if (cp) strlcpy(g_log_cpath, cp, sizeof(g_log_cpath));
    });
    return s_path;
}

static void bob_log_schedule_upload(void);

static const char kLogQKey = 0;

static dispatch_queue_t bob_log_queue(void) {
    static dispatch_queue_t s_log_q = nil;
    static dispatch_once_t q_once;
    dispatch_once(&q_once, ^{
        s_log_q = dispatch_queue_create("com.bob.plugin.log", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(s_log_q, &kLogQKey, (void*)&kLogQKey, NULL);
    });
    return s_log_q;
}

static void write_log_line(const char* utf8, bool mirror_nslog = true) {
    if (!utf8 || !utf8[0]) return;

    std::string copy(utf8);
    while (!copy.empty() && (copy.back() == '\n' || copy.back() == '\r')) {
        copy.pop_back();
    }
    if (copy.empty()) return;

    if (mirror_nslog) {
        NSLog(@"[BOB-LOG] %s", copy.c_str());
    }

    dispatch_queue_t q = bob_log_queue();
    void (^writeBlock)(void) = ^{
        @autoreleasepool {
            NSString* path = bob_log_path_ns();
            const char* cpath = path.fileSystemRepresentation;
            if (!cpath) return;

            struct stat st;
            if (stat(cpath, &st) == 0 && st.st_size > (10 * 1024 * 1024)) {
                NSString* rot = [path stringByAppendingString:@".1"];
                const char* crot = rot.fileSystemRepresentation;
                if (crot) (void)rename(cpath, crot);
            }

            FILE* fp = fopen(cpath, "a");
            if (!fp) return;

            time_t now = time(NULL);
            struct tm lt;
            char ts[16] = "00:00:00";
            if (localtime_r(&now, &lt) != NULL) {
                strftime(ts, sizeof(ts), "%H:%M:%S", &lt);
            }
            (void)fprintf(fp, "%s [BOB-LOG] %s\n", ts, copy.c_str());
            (void)fflush(fp);
            (void)fclose(fp);
            bob_log_schedule_upload();
        }
    };

    if (dispatch_get_specific(&kLogQKey) != NULL) {
        writeBlock();
    } else {
        dispatch_async(q, writeBlock);
    }
}


// ======================= 远程日志上传（默认关闭，仅本地显式配置时开启） =======================
// 默认不连接任何外部地址；仅在 Caches/bob_upload_url.txt 写入 http://<局域网IP>:<port>/log 时才开启。
#ifndef BOB_LOG_UPLOAD_URL
#define BOB_LOG_UPLOAD_URL @""
#endif

static NSString* bob_upload_url(void) {
    static NSString* s_url = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
        NSString* base = dirs.firstObject;
        if (base) {
            NSString* f = [base stringByAppendingPathComponent:@"bob_upload_url.txt"];
            NSString* t = [NSString stringWithContentsOfFile:f encoding:NSUTF8StringEncoding error:nil];
            if (t.length > 0) {
                NSArray<NSString*>* lines = [t componentsSeparatedByCharactersInSet:
                    [NSCharacterSet whitespaceAndNewlineCharacterSet]];
                for (NSString* l in lines) {
                    if (l.length > 8 && [l hasPrefix:@"http"]) { s_url = [l copy]; break; }
                }
            }
        }
        if (!s_url) s_url = BOB_LOG_UPLOAD_URL;
    });
    return s_url;
}

static void bob_log_upload_once(void) {
    NSString* us = bob_upload_url();
    if (us.length < 8) return;
    NSString* path = bob_log_path_ns();
    NSData* d = [NSData dataWithContentsOfFile:path];
    if (!d || d.length == 0) return;
    static NSUInteger s_last = 0;
    if (d.length == s_last) return;
    s_last = d.length;
    NSURL* url = [NSURL URLWithString:us];
    if (!url) return;
    NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 10;
    [req setValue:@"text/plain" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = d;
    NSURLSessionDataTask* t = [[NSURLSession sharedSession]
        dataTaskWithRequest:req completionHandler:^(NSData* _Nullable data, NSURLResponse* _Nullable resp, NSError* _Nullable err) {
            (void)data; (void)resp; (void)err;
        }];
    [t resume];
}

// 写日志后立即触发一次上传（节流 2s；后台队列，绝不阻塞写日志的线程）
static void bob_log_schedule_upload(void) {
    if (bob_upload_url().length < 8) return;
    static time_t s_last_fire = 0;
    time_t now = time(NULL);
    if (now - s_last_fire < 2) return;
    s_last_fire = now;
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ bob_log_upload_once(); });
}

static void bob_log_start_uploader(void) {
    if (bob_upload_url().length < 8) return;
    static dispatch_once_t once;
    static dispatch_source_t g_up_timer = nil;
    dispatch_once(&once, ^{
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3ull * NSEC_PER_SEC),
                       dispatch_get_global_queue(0, 0), ^{ bob_log_upload_once(); });
        g_up_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                            dispatch_get_global_queue(0, 0));
        dispatch_source_set_timer(g_up_timer,
                                  dispatch_time(DISPATCH_TIME_NOW, 10ull * NSEC_PER_SEC),
                                  10ull * NSEC_PER_SEC, 2ull * NSEC_PER_SEC);
        dispatch_source_set_event_handler(g_up_timer, ^{ bob_log_upload_once(); });
        dispatch_resume(g_up_timer);
    });
}

// 异步信号安全崩溃落盘：只使用 open / write / backtrace_symbols_fd / fsync / close，绝不死锁或二次崩溃
static void bob_signal_handler(int sig, siginfo_t* info, void* __unused uctx) {
    if (g_log_cpath[0] != '\0') {
        int fd = open(g_log_cpath, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (fd >= 0) {
            char hdr[160];
            const char* sname = "SIG?";
            switch (sig) {
                case SIGSEGV: sname = "SIGSEGV"; break;
                case SIGBUS:  sname = "SIGBUS";  break;
                case SIGABRT: sname = "SIGABRT"; break;
                case SIGILL:  sname = "SIGILL";  break;
                case SIGTRAP: sname = "SIGTRAP"; break;
                case SIGFPE:  sname = "SIGFPE";  break;
            }
            // 手写极简无 malloc 格式化
            int p = 0;
            auto append_str = [&](const char* s) {
                while (*s && p < (int)sizeof(hdr) - 1) hdr[p++] = *s++;
            };
            auto append_hex = [&](uintptr_t v) {
                static const char kHex[] = "0123456789abcdef";
                append_str("0x");
                for (int shift = (int)(sizeof(uintptr_t) * 8) - 4; shift >= 0; shift -= 4) {
                    if (p < (int)sizeof(hdr) - 1) hdr[p++] = kHex[(v >> shift) & 0xf];
                }
            };
            append_str("\n=== CRASH ");
            append_str(sname);
            append_str(" addr=");
            append_hex(info ? (uintptr_t)info->si_addr : 0);
            append_str(" ===\n");
            (void)write(fd, hdr, (size_t)p);

            void* frames[32];
            int nframes = backtrace(frames, 32);
            if (nframes > 0) {
                backtrace_symbols_fd(frames, nframes, fd);
            }
            const char* tail = "=== END CRASH ===\n";
            (void)write(fd, tail, strlen(tail));
            (void)fsync(fd);
            (void)close(fd);
        }
    }
    // SA_RESETHAND 已恢复默认信号处理，重新抛出保留系统崩溃报告
    raise(sig);
}

static void bob_uncaught_exception_handler(NSException* ex) {
    if (ex) {
        bob_log_ns(@"=== OBJC EXCEPTION: %@ | reason=%@ ===\n%@",
                   ex.name, ex.reason, ex.callStackSymbols);
    }
    if (g_prev_exc_handler) {
        g_prev_exc_handler(ex);
    }
}

void bob_log_ns(NSString* fmt, ...) {
    if (!fmt) return;
    NSString* s = nil;
    @try {
        va_list ap;
        va_start(ap, fmt);
        s = [[NSString alloc] initWithFormat:fmt arguments:ap];
        va_end(ap);
    } @catch (NSException* __unused ex) {
        return;
    }
    if (s) write_log_line(s.UTF8String);
}

// ======================= 全量诊断采集（模块偏移栈 / 弹窗 / FD / 镜像基址 / stderr） =======================

#if ENABLE_FULL_LOG
static std::string format_offset_backtrace(int max_frames, int skip_frames) {
    void* frames[32];
    int n = backtrace(frames, 32);
    if (n <= skip_frames) return "";
    std::string out;
    out.reserve(512);
    int emitted = 0;
    for (int i = skip_frames; i < n && emitted < max_frames; ++i) {
        Dl_info info;
        memset(&info, 0, sizeof(info));
        char item[160];
        if (dladdr(frames[i], &info) && info.dli_fname && info.dli_fbase) {
            const char* slash = strrchr(info.dli_fname, '/');
            const char* img = slash ? (slash + 1) : info.dli_fname;
            uintptr_t off = reinterpret_cast<uintptr_t>(frames[i]) - reinterpret_cast<uintptr_t>(info.dli_fbase);
            if (info.dli_sname && info.dli_sname[0]) {
                snprintf(item, sizeof(item), "%s+0x%llx(%s)", img, (unsigned long long)off, info.dli_sname);
            } else {
                snprintf(item, sizeof(item), "%s+0x%llx", img, (unsigned long long)off);
            }
        } else {
            snprintf(item, sizeof(item), "0x%llx", (unsigned long long)reinterpret_cast<uintptr_t>(frames[i]));
        }
        if (emitted > 0) out += " <- ";
        out += item;
        emitted++;
    }
    return out;
}
#endif

static void collect_visible_texts(UIView* root, NSMutableArray<NSString*>* out, int depth) {
    if (!root || depth > 8 || out.count >= 24) return;
    if (root.hidden || root.alpha < 0.05) return;
    if ([root isKindOfClass:[UILabel class]]) {
        NSString* t = ((UILabel*)root).text;
        if (t.length > 0) {
            NSString* clean = [[t stringByReplacingOccurrencesOfString:@"\n" withString:@" "]
                               stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (clean.length > 0) [out addObject:(clean.length > 120 ? [clean substringToIndex:120] : clean)];
        }
    } else if ([root isKindOfClass:[UITextView class]]) {
        NSString* t = ((UITextView*)root).text;
        if (t.length > 0) {
            NSString* clean = [[t stringByReplacingOccurrencesOfString:@"\n" withString:@" "]
                               stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (clean.length > 0) [out addObject:(clean.length > 120 ? [clean substringToIndex:120] : clean)];
        }
    } else if ([root isKindOfClass:[UIButton class]]) {
        NSString* t = [((UIButton*)root) titleForState:UIControlStateNormal];
        if (t.length > 0) {
            [out addObject:[NSString stringWithFormat:@"[Btn:%@]", t.length > 40 ? [t substringToIndex:40] : t]];
        }
    }
    for (UIView* sub in root.subviews) {
        if (out.count >= 24) break;
        collect_visible_texts(sub, out, depth + 1);
    }
}

#if ENABLE_FULL_LOG
static void (*g_orig_present_vc)(id, SEL, UIViewController*, BOOL, void (^)(void)) = nullptr;

static void bob_swizzled_present_vc(id self, SEL _cmd, UIViewController* vc, BOOL animated, void (^completion)(void)) {
    @try {
        NSString* presenterCls = NSStringFromClass([self class]) ?: @"?";
        NSString* vcCls = vc ? (NSStringFromClass([vc class]) ?: @"?") : @"nil";
        if ([vc isKindOfClass:[UIAlertController class]]) {
            UIAlertController* ac = (UIAlertController*)vc;
            NSMutableArray<NSString*>* acts = [NSMutableArray array];
            for (UIAlertAction* a in ac.actions) {
                if (a.title.length > 0) [acts addObject:a.title];
            }
            std::string bt = format_offset_backtrace(14, 1);
            bob_log_ns(@"[POPUP-ALERT] presenter=%@ style=%ld title=%@ msg=%@ actions=[%@] off_bt=%s",
                       presenterCls, (long)ac.preferredStyle, ac.title ?: @"", ac.message ?: @"",
                       [acts componentsJoinedByString:@","], bt.c_str());
        } else if (vc &&
                   ![vcCls isEqualToString:@"UIActivityViewController"] &&
                   ![vcCls isEqualToString:@"SHSheetRemoteSceneViewController"] &&
                   ![vcCls isEqualToString:@"SLComposeViewController"] &&
                   ![presenterCls isEqualToString:@"UIActivityViewController"] &&
                   ![presenterCls isEqualToString:@"SHSheetRemoteSceneViewController"]) {
            NSMutableArray<NSString*>* texts = [NSMutableArray array];
            if (vc.isViewLoaded) collect_visible_texts(vc.view, texts, 0);
            std::string bt = format_offset_backtrace(12, 1);
            bob_log_ns(@"[POPUP-VC] presenter=%@ presented=%@ title=%@ texts=[%@] off_bt=%s",
                       presenterCls, vcCls, vc.title ?: @"",
                       [texts componentsJoinedByString:@" / "], bt.c_str());
        }
    } @catch (NSException* __unused ex) {
    }
    if (g_orig_present_vc) {
        g_orig_present_vc(self, _cmd, vc, animated, completion);
    }
}

struct StderrTeeCtx {
    int read_fd;
    int orig_fd;
};

static void* stderr_tee_thread(void* arg) {
    StderrTeeCtx* ctx = static_cast<StderrTeeCtx*>(arg);
    int rfd = ctx->read_fd;
    int ofd = ctx->orig_fd;
    delete ctx;

    char buf[1024];
    std::string pending;
    pending.reserve(1024);
    for (;;) {
        ssize_t n = read(rfd, buf, sizeof(buf));
        if (n <= 0) break;
        if (ofd >= 0) {
            (void)write(ofd, buf, (size_t)n);
        }
        for (ssize_t i = 0; i < n; ++i) {
            char c = buf[i];
            if (c == '\n') {
                if (!pending.empty() && pending.find("[BOB-LOG]") == std::string::npos) {
                    if (pending.size() > 512) pending.resize(512);
                    std::string tagged = "[STDERR] " + pending;
                    write_log_line(tagged.c_str(), false);
                }
                pending.clear();
            } else if (c != '\r') {
                if (pending.size() < 600) pending.push_back(c);
            }
        }
    }
    close(rfd);
    return nullptr;
}

static void start_stderr_tee(void) {
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) return;
    int orig_err = dup(STDERR_FILENO);
    if (orig_err < 0) {
        close(fds[0]);
        close(fds[1]);
        return;
    }
    if (dup2(fds[1], STDERR_FILENO) < 0) {
        close(fds[0]);
        close(fds[1]);
        close(orig_err);
        return;
    }
    close(fds[1]);
    setvbuf(stderr, NULL, _IOLBF, 0);

    StderrTeeCtx* ctx = new StderrTeeCtx{fds[0], orig_err};
    pthread_t th;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&th, &attr, stderr_tee_thread, ctx) != 0) {
        (void)dup2(orig_err, STDERR_FILENO);
        close(orig_err);
        close(fds[0]);
        delete ctx;
    }
    pthread_attr_destroy(&attr);
}
#endif

namespace bob_log {

const char* log_path() {
    (void)bob_log_path_ns();
    return g_log_cpath[0] ? g_log_cpath : "/tmp/bob_dbg.log";
}

void flush_sync() {
    dispatch_queue_t q = bob_log_queue();
    if (dispatch_get_specific(&kLogQKey) != NULL) return;
    dispatch_sync(q, ^{
        NSString* path = bob_log_path_ns();
        const char* cpath = path.fileSystemRepresentation;
        if (!cpath) return;
        int fd = open(cpath, O_RDONLY);
        if (fd >= 0) {
            (void)fsync(fd);
            close(fd);
        }
    });
}

void dump_image_table() {
    uint32_t cnt = _dyld_image_count();
    logf("[IMG-TABLE] total=%u (app bundle & custom images):", cnt);
    for (uint32_t i = 0; i < cnt; ++i) {
        const char* name = _dyld_get_image_name(i);
        if (!name) continue;
        // Log all app-bundle binaries/frameworks/dylibs (skip Apple /System/Library shared cache noise)
        if (strstr(name, ".app/") != nullptr || strstr(name, "/var/") != nullptr) {
            const void* hdr = _dyld_get_image_header(i);
            intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            const char* slash = strrchr(name, '/');
            const char* base_name = slash ? (slash + 1) : name;
            logf("[IMG] idx=%u name=%s base=0x%llx slide=0x%llx",
                 i, base_name,
                 (unsigned long long)reinterpret_cast<uintptr_t>(hdr),
                 (unsigned long long)static_cast<uintptr_t>(slide));
        }
    }
}

void dump_open_fds() {
    int count = 0;
    for (int fd = 0; fd < 256; ++fd) {
        struct stat st;
        if (fstat(fd, &st) != 0) continue;
        count++;
        if (S_ISSOCK(st.st_mode)) {
            struct sockaddr_storage lss, pss;
            socklen_t llen = sizeof(lss), plen = sizeof(pss);
            char lbuf[64] = "-", pbuf[64] = "-";
            uint16_t lport = 0, pport = 0;
            if (getsockname(fd, reinterpret_cast<struct sockaddr*>(&lss), &llen) == 0) {
                if (lss.ss_family == AF_INET) {
                    auto* a = reinterpret_cast<struct sockaddr_in*>(&lss);
                    inet_ntop(AF_INET, &a->sin_addr, lbuf, sizeof(lbuf));
                    lport = ntohs(a->sin_port);
                } else if (lss.ss_family == AF_INET6) {
                    auto* a = reinterpret_cast<struct sockaddr_in6*>(&lss);
                    inet_ntop(AF_INET6, &a->sin6_addr, lbuf, sizeof(lbuf));
                    lport = ntohs(a->sin6_port);
                }
            }
            if (getpeername(fd, reinterpret_cast<struct sockaddr*>(&pss), &plen) == 0) {
                if (pss.ss_family == AF_INET) {
                    auto* a = reinterpret_cast<struct sockaddr_in*>(&pss);
                    inet_ntop(AF_INET, &a->sin_addr, pbuf, sizeof(pbuf));
                    pport = ntohs(a->sin_port);
                } else if (pss.ss_family == AF_INET6) {
                    auto* a = reinterpret_cast<struct sockaddr_in6*>(&pss);
                    inet_ntop(AF_INET6, &a->sin6_addr, pbuf, sizeof(pbuf));
                    pport = ntohs(a->sin6_port);
                }
            }
            logf("[FD] fd=%d type=SOCK local=%s:%u peer=%s:%u", fd, lbuf, (unsigned)lport, pbuf, (unsigned)pport);
        } else {
            char fpath[MAXPATHLEN];
            fpath[0] = '\0';
            if (fcntl(fd, F_GETPATH, fpath) == 0 && fpath[0] != '\0') {
                const char* kind = S_ISREG(st.st_mode) ? "FILE" : (S_ISDIR(st.st_mode) ? "DIR" : (S_ISFIFO(st.st_mode) ? "PIPE" : "OTHER"));
                logf("[FD] fd=%d type=%s size=%lld path=%s", fd, kind, (long long)st.st_size, fpath);
            } else {
                const char* kind = S_ISFIFO(st.st_mode) ? "PIPE" : (S_ISCHR(st.st_mode) ? "CHR" : "OTHER");
                logf("[FD] fd=%d type=%s mode=0%o", fd, kind, (unsigned)(st.st_mode & 07777));
            }
        }
    }
    logf("[FD] total_open_0_255=%d", count);
}

void dump_ui_snapshot() {
    if (![NSThread isMainThread]) return;
    @try {
        NSMutableArray<UIWindow*>* wins = [NSMutableArray array];
        for (UIScene* sc in UIApplication.sharedApplication.connectedScenes) {
            if ([sc isKindOfClass:[UIWindowScene class]]) {
                [wins addObjectsFromArray:((UIWindowScene*)sc).windows];
            }
        }
        bob_log_ns(@"[UI-SNAP] windows=%lu", (unsigned long)wins.count);
        for (UIWindow* w in wins) {
            NSString* wcls = NSStringFromClass([w class]) ?: @"?";
            if ([wcls isEqualToString:@"BobPassThroughWindow"]) continue;
            if (w.hidden || w.alpha < 0.05) continue;
            UIViewController* rvc = w.rootViewController;
            UIViewController* pvc = rvc.presentedViewController;
            NSMutableArray<NSString*>* texts = [NSMutableArray array];
            collect_visible_texts(w, texts, 0);
            bob_log_ns(@"[UI-SNAP] win=%@ lvl=%.1f key=%d rootVC=%@ presentedVC=%@ texts=[%@]",
                       wcls, (double)w.windowLevel, (int)w.isKeyWindow,
                       rvc ? NSStringFromClass([rvc class]) : @"nil",
                       pvc ? NSStringFromClass([pvc class]) : @"nil",
                       [texts componentsJoinedByString:@" / "]);
        }
    } @catch (NSException* __unused ex) {
    }
}

void install_full_capture() {
#if ENABLE_FULL_LOG
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method m = class_getInstanceMethod([UIViewController class], @selector(presentViewController:animated:completion:));
        if (m) {
            g_orig_present_vc = reinterpret_cast<void (*)(id, SEL, UIViewController*, BOOL, void (^)(void))>(
                method_setImplementation(m, reinterpret_cast<IMP>(bob_swizzled_present_vc)));
            compat_guard::record_swz_hook("UIViewController",
                                          @selector(presentViewController:animated:completion:),
                                          reinterpret_cast<IMP>(g_orig_present_vc),
                                          reinterpret_cast<IMP>(bob_swizzled_present_vc));
        }

        struct SeenKeyWin {
            uintptr_t winPtr;
            char      rvcCls[64];
            uint32_t  count;
        };
        static SeenKeyWin s_seenKeyWins[16] = {};
        static uint32_t s_seenKeyWinNext = 0;

        void (^logWinNote)(NSNotification*) = ^(NSNotification* note) {
            UIWindow* w = [note.object isKindOfClass:[UIWindow class]] ? (UIWindow*)note.object : nil;
            if (!w) return;
            NSString* wcls = NSStringFromClass([w class]) ?: @"?";
            if ([wcls isEqualToString:@"BobPassThroughWindow"]) return;

            UIViewController* rvcNow = w.rootViewController;
            NSString* rvcNameNow = rvcNow ? (NSStringFromClass([rvcNow class]) ?: @"?") : @"nil";
            if ([note.name isEqualToString:UIWindowDidBecomeKeyNotification]) {
                uintptr_t wp = reinterpret_cast<uintptr_t>(w);
                const char* rvcUtf8 = rvcNameNow.UTF8String ?: "nil";
                int matchIdx = -1;
                uint32_t used = (s_seenKeyWinNext < 16u) ? s_seenKeyWinNext : 16u;
                for (uint32_t i = 0; i < used; ++i) {
                    if (s_seenKeyWins[i].winPtr == wp &&
                        strncmp(s_seenKeyWins[i].rvcCls, rvcUtf8, sizeof(s_seenKeyWins[i].rvcCls) - 1) == 0) {
                        matchIdx = static_cast<int>(i);
                        break;
                    }
                }
                if (matchIdx >= 0) {
                    uint32_t c = ++s_seenKeyWins[matchIdx].count;
                    if (c == 2u || (c % 20u) == 0u) {
                        bob_log_ns(@"[POPUP-WIN] note=%@ win=%@ lvl=%.1f rootVC=%@ repeat=%u off_bt=(dedup-omitted)",
                                   note.name, wcls, (double)w.windowLevel, rvcNameNow, c);
                    }
                    return;
                }
                uint32_t slot = (s_seenKeyWinNext++) % 16u;
                s_seenKeyWins[slot].winPtr = wp;
                strlcpy(s_seenKeyWins[slot].rvcCls, rvcUtf8, sizeof(s_seenKeyWins[slot].rvcCls));
                s_seenKeyWins[slot].count = 1u;
            }

            std::string bt = format_offset_backtrace(12, 1);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(120 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
                @try {
                    NSMutableArray<NSString*>* texts = [NSMutableArray array];
                    collect_visible_texts(w, texts, 0);
                    UIViewController* rvc = w.rootViewController;
                    bob_log_ns(@"[POPUP-WIN] note=%@ win=%@ lvl=%.1f rootVC=%@ texts=[%@] off_bt=%s",
                               note.name, wcls, (double)w.windowLevel,
                               rvc ? NSStringFromClass([rvc class]) : @"nil",
                               [texts componentsJoinedByString:@" / "], bt.c_str());
                } @catch (NSException* __unused ex) {
                }
            });
        };
        [[NSNotificationCenter defaultCenter] addObserverForName:UIWindowDidBecomeVisibleNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:logWinNote];
        [[NSNotificationCenter defaultCenter] addObserverForName:UIWindowDidBecomeKeyNotification
                                                          object:nil
                                                           queue:[NSOperationQueue mainQueue]
                                                      usingBlock:logWinNote];

        start_stderr_tee();
        dump_image_table();
        dump_open_fds();
        logf("[full-log] capture installed (presentVC+UIWindow off_bt + IMG + FD + stderr tee, rot=10MB)");
    });
#endif
}

static void cleanup_legacy_sandbox_files(void) {
    NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSString* doc = dirs.firstObject;
    NSArray<NSString*>* cdirs = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
    NSString* cacheDir = cdirs.firstObject;
    if (doc.length > 0) {
        NSArray<NSString*>* oldDocFiles = @[
            @"ac_bypass.log", @"ac_bypass.log.1",
            @"ac_compat.log", @"ac_compat.log.1",
            @"cloud_manifest.json",
            @"bob_upload_url.txt"
        ];
        for (NSString* name in oldDocFiles) {
            NSString* p = [doc stringByAppendingPathComponent:name];
            if (p.fileSystemRepresentation) (void)unlink(p.fileSystemRepresentation);
        }
        // 仅当新配置已迁入 Caches 后再删除旧 Documents/bob_plugin_v23.cfg，避免丢失已保存设置
        if (cacheDir.length > 0) {
            NSString* newCfg = [cacheDir stringByAppendingPathComponent:@"bob_plugin_v23.cfg"];
            NSString* oldCfg = [doc stringByAppendingPathComponent:@"bob_plugin_v23.cfg"];
            struct stat st;
            if (newCfg.fileSystemRepresentation && oldCfg.fileSystemRepresentation &&
                stat(newCfg.fileSystemRepresentation, &st) == 0) {
                (void)unlink(oldCfg.fileSystemRepresentation);
            }
        }
    }
    if (cacheDir.length > 0) {
        NSString* oldManifest = [cacheDir stringByAppendingPathComponent:@"cloud_manifest.json"];
        if (oldManifest.fileSystemRepresentation) (void)unlink(oldManifest.fileSystemRepresentation);
    }
}

void install_crash_handlers() {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        cleanup_legacy_sandbox_files();
        (void)bob_log_path_ns();
        bob_log_start_uploader();
        g_prev_exc_handler = NSGetUncaughtExceptionHandler();
        NSSetUncaughtExceptionHandler(&bob_uncaught_exception_handler);

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = bob_signal_handler;
        sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
        sigemptyset(&sa.sa_mask);
        int sigs[] = { SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGTRAP, SIGFPE };
        for (int s : sigs) {
            sigaction(s, &sa, nullptr);
        }
    });
}

void logf(const char* fmt, ...) {
    if (!fmt) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) write_log_line(buf);
}

} // namespace bob_log
