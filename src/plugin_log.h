#pragma once

// 2026-12-30 晚：full-log 的 UIViewController swizzle / UIWindow 通知观察 / stderr tee / IMG+FD dump
// 都是“改客户端运行态”的指纹（12 次测试全开）→ 默认 0，要抓 UI 弹窗时再改 1
#define ENABLE_FULL_LOG 0

#ifdef __OBJC__
#import <Foundation/Foundation.h>
NSString* bob_log_path_ns(void);
void bob_log_ns(NSString* fmt, ...);
#endif

namespace bob_log {

const char* log_path();
void install_crash_handlers();
void install_full_capture();
void flush_sync();
void dump_ui_snapshot();
void dump_image_table();
void dump_open_fds();
void logf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

} // namespace bob_log
