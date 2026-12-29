#pragma once

#ifdef __OBJC__
#import <Foundation/Foundation.h>
NSString* bob_log_path_ns(void);
void bob_log_ns(NSString* fmt, ...);
#endif

namespace bob_log {

const char* log_path();
void install_crash_handlers();
void logf(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

} // namespace bob_log
