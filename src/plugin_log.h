#pragma once

// 默认 0（Release 态关闭 STDERR tee 与 UIViewController/UIWindow 诊断监听）；调试包通过 -DENABLE_FULL_LOG=1 开启
#ifndef ENABLE_FULL_LOG
#define ENABLE_FULL_LOG 0
#endif

// 只读 SDK 生命周期与错误回调诊断开关（默认 0，排查时通过 -DENABLE_SDK_DIAG=1 开启）
#ifndef ENABLE_SDK_DIAG
#define ENABLE_SDK_DIAG 0
#endif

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
