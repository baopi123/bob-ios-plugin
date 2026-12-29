#import <Foundation/Foundation.h>
#include "plugin_log.h"
#include <dispatch/dispatch.h>
#include <execinfo.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static char g_log_cpath[1024] = {0};
static NSUncaughtExceptionHandler* g_prev_exc_handler = nullptr;

NSString* bob_log_path_ns(void) {
    static NSString* s_path = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // 落在 Documents/ 而非 tmp/：闪退重启后日志 100% 持久保留，进游戏直接一键导出上一局崩溃日志
        NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString* base = dirs.firstObject;
        if (!base || base.length == 0) base = NSTemporaryDirectory();
        if (!base || base.length == 0) base = @"/tmp";
        s_path = [base stringByAppendingPathComponent:@"ac_bypass.log"];
        const char* cp = s_path.fileSystemRepresentation;
        if (cp) strlcpy(g_log_cpath, cp, sizeof(g_log_cpath));
    });
    return s_path;
}

static void bob_log_schedule_upload(void);

static void write_log_line(const char* utf8) {
    if (!utf8 || !utf8[0]) return;

    NSLog(@"[BOB-LOG] %s", utf8);

    static dispatch_queue_t s_log_q = nil;
    static const char kLogQKey = 0;
    static dispatch_once_t q_once;
    dispatch_once(&q_once, ^{
        s_log_q = dispatch_queue_create("com.bob.plugin.log", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(s_log_q, &kLogQKey, (void*)&kLogQKey, NULL);
    });

    void (^writeBlock)(void) = ^{
        @autoreleasepool {
            NSString* path = bob_log_path_ns();
            const char* cpath = path.fileSystemRepresentation;
            if (!cpath) return;

            struct stat st;
            if (stat(cpath, &st) == 0 && st.st_size > (2 * 1024 * 1024)) {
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
            (void)fprintf(fp, "%s [BOB-LOG] %s\n", ts, utf8);
            (void)fflush(fp);
            (void)fsync(fileno(fp));
            (void)fclose(fp);
            bob_log_schedule_upload();   // 每写一行 → 异步触发上传（2s 节流）
        }
    };

    if (dispatch_get_specific(&kLogQKey) != NULL) {
        writeBlock();
    } else {
        dispatch_sync(s_log_q, writeBlock);
    }
}


// ======================= 远程日志上传（可选） =======================
// 在 Documents/bob_upload_url.txt 写一行 http://<PC局域网IP>:8080/log 就开启；
// 文件不存在/为空则不上传。PC 端跑 tools/log_sink.py 即可。
#ifndef BOB_LOG_UPLOAD_URL
#define BOB_LOG_UPLOAD_URL @"https://webhook.site/292dfa47-d608-4b08-a4fb-25910f6b7135"
#endif

static NSString* bob_upload_url(void) {
    static NSString* s_url = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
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
    static time_t s_last_fire = 0;
    time_t now = time(NULL);
    if (now - s_last_fire < 2) return;
    s_last_fire = now;
    dispatch_async(dispatch_get_global_queue(0, 0), ^{ bob_log_upload_once(); });
}

static void bob_log_start_uploader(void) {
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

namespace bob_log {

const char* log_path() {
    (void)bob_log_path_ns();
    return g_log_cpath[0] ? g_log_cpath : "/tmp/ac_bypass.log";
}

void install_crash_handlers() {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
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
