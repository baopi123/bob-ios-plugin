#pragma once

// 诊断期临时开启 full-log（保留 STDERR tee 与完整启动/对局采集）；确认无 892 后正式打包前改回 0
#ifndef ENABLE_FULL_LOG
#define ENABLE_FULL_LOG 1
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
