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
        }
    };

    if (dispatch_get_specific(&kLogQKey) != NULL) {
        writeBlock();
    } else {
        dispatch_sync(s_log_q, writeBlock);
    }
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
