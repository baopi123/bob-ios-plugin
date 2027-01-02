#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCrypto.h>
#import <mach-o/dyld.h>
#import <mach-o/dyld_images.h>
#import <mach-o/loader.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <sys/ioctl.h>
#import <sys/mman.h>
#import <mach/mach.h>
#import <libkern/OSCacheControl.h>
#import <fcntl.h>
#import <unistd.h>
#import <dirent.h>
#import <ifaddrs.h>
#import <net/if.h>
#import <sys/mount.h>
#import <errno.h>
#import <dlfcn.h>
#import <stdarg.h>
#import <stdio.h>
#import <string.h>
#import <strings.h>
#import <limits.h>
#import <os/lock.h>
#include <atomic>
#include <stdlib.h>
#include "compat_guard.h"
#include "cloud_updater.h"
#include "config_store.h"
#include "il2cpp_bridge.h"
#include "orig_sig.h"
#include "orig_balls_bin.h"
#include "fishhook.h"
#include "plugin_log.h"
#include "net_trace_probe.h"
#if ENABLE_SDK_DIAG
#import <objc/message.h>
#include <pthread.h>
#include <time.h>
#endif

static NSString* g_orig_bundle_id = @"com.juzi.balls";
static NSString* g_spoof_version  = @"19.7.6";
static BOOL      g_block_update   = NO;
static os_unfair_lock g_info_cache_lock = OS_UNFAIR_LOCK_INIT;

// 诊断 probe（按 tag 分别限流，总上限 800）：避免 sysctlbyname 刷屏占满配额；发布态 ENABLE_FULL_LOG=0 时完全静默
#if ENABLE_FULL_LOG
static int g_probe_n = 0;
static os_unfair_lock g_probe_lock = OS_UNFAIR_LOCK_INIT;
struct ProbeBucket {
    char tag[24];
    int count;
};
static ProbeBucket g_probe_buckets[32] = {};
static int g_probe_bucket_n = 0;

static void ac_probe_log(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
static void ac_probe_log(const char* fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    char tag[24] = {0};
    int tlen = 0;
    while (tlen < 23 && buf[tlen] && buf[tlen] != '(' && buf[tlen] != ' ' && buf[tlen] != ':') {
        tag[tlen] = buf[tlen];
        tlen++;
    }
    tag[tlen] = '\0';
    int tagCap = (strcmp(tag, "sysctlbyname") == 0) ? 10 : 40;

    bool allow = false;
    os_unfair_lock_lock(&g_probe_lock);
    if (g_probe_n < 800) {
        int idx = -1;
        for (int i = 0; i < g_probe_bucket_n; i++) {
            if (strcmp(g_probe_buckets[i].tag, tag) == 0) { idx = i; break; }
        }
        if (idx < 0 && g_probe_bucket_n < 32) {
            idx = g_probe_bucket_n++;
            strlcpy(g_probe_buckets[idx].tag, tag, sizeof(g_probe_buckets[idx].tag));
            g_probe_buckets[idx].count = 0;
        }
        if (idx >= 0) {
            if (g_probe_buckets[idx].count < tagCap) {
                g_probe_buckets[idx].count++;
                g_probe_n++;
                allow = true;
            }
        } else {
            g_probe_n++;
            allow = true;
        }
    }
    os_unfair_lock_unlock(&g_probe_lock);
    if (!allow) return;
    bob_log::logf("[AC-BYPASS] probe: %s", buf);
}
#else
static inline void ac_probe_log(const char*, ...) {}
#endif

// 安全版开关：ENABLE_EXPORT_PATCH 保持 0（避免写代码页崩溃）
#define ENABLE_EXPORT_PATCH   0   // _IsJailBroken/_IsPirated inline patch (vm_protect+写 __TEXT)
#define ENABLE_IMP_HOOK       1   // class_getMethodImplementation 全局 rebind（先调 orig 并仅对插件 IMP 还原）
#define ENABLE_METH_IMP_HOOK  1   // method_getImplementation 全局 rebind（隐藏 UIKit/SDK SWIZZLE IMP）
#define ENABLE_IFADDRS_HOOK   1   // getifaddrs utun -> lo0 原地改名

// ---- 二分定位用分组开关（bisect）----
#define ADD_ON_REBINDS   1   // sysctlbyname/getenv/readlink/statfs/dlopen/CFNetwork 代理

// ---- L1 环境 hook 细分组 ----
#define ENABLE_L1_ENV_GUARDS 1
#define L1_G_DYLD  1         // _dyld_* / _dyld_register_func_for_add_image / task_info / dladdr / vm_region_*
#define L1_G_PROC  1         // sysctl / isatty / getppid / ioctl
#define L1_G_FILE  1         // stat / lstat / access / fopen / opendir / readdir / open / openat / read / pread / lseek / fstat / fcntl / mmap / close
#define ENABLE_MAIN_HEADER_COMPAT 1 // _dyld_get_image_header(0)/slide(0)/dladdr 与 kOrigBallsBin 保持一致
#define ENABLE_WINDOW_HIDE 1        // 从 UIApplication/UIWindowScene/UIWindow 窗口树隐藏第 3 个悬浮窗（含 KVC）
#define ENABLE_VM_REGION_HOOK 1     // vm_region_64 / vm_region_recurse_64 / mach_vm_region* 过滤本插件段
#define ENABLE_SIG_ENT_COMPAT 1     // SecTask* / csops / csops_audittoken 签名与 Entitlements 读取一致化
#define ADD_ON_NSBUNDLE  1   // NSBundle pathForResource/URLForResource -> 隐藏 mobileprovision
#define ADD_ON_SWZ_BOTH  1   // 6 个调试/模拟器布尔位 swizzle
#define ADD_ON_SHUMEI    1   // SmAppCollector getExecuteFilePath + fopen 主二进制 -> shadow
#define ADD_ON_DYLD_FIX  0   // 保持 0：Mach-O strtab 为 __dyld_*，fishhook 跳过 1 个 '_' 后匹配 "_dyld_*"
#define ENABLE_NTES_SWIZZLE 0 // 是否 swizzle 易盾 NTESRiskUniPerception / AntiCheatResult 方法
                              // 0 = 完全不碰易盾（IMP 不指向 libbob_plugin.dylib），只留 L1 环境 hook。
                              // 依据 12-30 日志：token 链路已原生（code=200/codeStr=success/token 40 字），
                              // 但仍进对局 ~3-45s 出 892；剩下唯一能碰易盾的就是这层 swizzle（易盾若自检
                              // IMP 是否落在本镜像内/是否被 hook，就会把结果写进 token → 服务端 892）。

struct ReentryGuard {
    int& depth;
    bool first;
    explicit ReentryGuard(int& d) : depth(d), first(d == 0) {
        ++depth;
    }
    ~ReentryGuard() {
        --depth;
    }
};

static IMP g_orig_bundleIdentifier = nullptr;
static IMP g_orig_infoDictionary   = nullptr;
static IMP g_orig_objectForInfoKey = nullptr;
static IMP g_orig_canOpenURL       = nullptr;
static IMP g_orig_openURLOptions   = nullptr;
static IMP g_orig_fileExists       = nullptr;
static char g_self_image_base[128] = {0};

// 注：ugcframework.framework 经核验为原版 App Store 官方一方框架（balls / UnityFramework 均 LC_LOAD_DYLIB
// 链接且带 FairPlay SC_Info 与 CodeResources 条目），严禁加入隐藏名单。
static BOOL is_hidden_bundle_item(const char* name) {
    if (!name || !name[0]) return NO;
    if (strcasestr(name, "libbob_plugin") != nullptr) return YES;
    if (strcasestr(name, "mobileprovision") != nullptr) return YES;
    if (strcasestr(name, "balls_shadow.bin") != nullptr) return YES;
    if (strcasestr(name, ".com.apple.balls.info.cache") != nullptr) return YES;
    if (strcasestr(name, ".com.apple.balls.cr.cache") != nullptr) return YES;
    if (strcasestr(name, "bob_plugin_v23.cfg") != nullptr) return YES;
    if (strcasestr(name, "bob_dbg.log") != nullptr) return YES;
    if (strcasestr(name, "bob_upload_url") != nullptr) return YES;
    if (strcasestr(name, "cloud_manifest.json") != nullptr) return YES;
    if (strcasestr(name, "ac_compat.log") != nullptr) return YES;
    if (strcasestr(name, "ac_bypass.log") != nullptr) return YES;
    if (g_self_image_base[0] && strcasestr(name, g_self_image_base) != nullptr) return YES;
    return NO;
}

// 统一越狱/注入路径黑名单（L1 C 函数与 NSFileManager 共用）
static BOOL is_jb_cpath(const char* p) {
    if (!p || !p[0]) return NO;
    // 快路径：Unity 游戏资源目录（/balls.app/Data/）启动加载期会被 stat/open 数千次，直接 O(1) 放行
    if ((strncmp(p, "/private/var/containers/Bundle/Application/", 43) == 0 ||
         strncmp(p, "/var/containers/Bundle/Application/", 35) == 0) &&
        strstr(p, "/balls.app/Data/") != nullptr) {
        return NO;
    }
    if (g_self_image_base[0] && strcasestr(p, g_self_image_base) != nullptr) return YES;
    return strcasestr(p, "cydia") != nullptr ||
           strcasestr(p, "substrate") != nullptr ||
           strcasestr(p, "substitute-inserter") != nullptr ||
           strcasestr(p, "ellekit") != nullptr ||
           strstr(p, "/var/jb") != nullptr ||
           strcasestr(p, "nekojb") != nullptr ||
           strcasestr(p, "jbloader") != nullptr ||
           strcasestr(p, "sileo") != nullptr ||
           strcasestr(p, "intelliscreen") != nullptr ||
           strcasestr(p, "clutch") != nullptr ||
           strcasestr(p, "overdrive.dylib") != nullptr ||
           strstr(p, "dream.trans.joy") != nullptr ||
           strcasestr(p, "entitlements_afc2d") != nullptr ||
           strstr(p, "/etc/apt") != nullptr ||
           strstr(p, "/private/var/lib/apt") != nullptr ||
           strstr(p, "/usr/bin/ssh") != nullptr ||
           strstr(p, "/usr/sbin/sshd") != nullptr ||
           strstr(p, "/bin/bash") != nullptr ||
           strcasestr(p, "libbob_plugin") != nullptr ||
           strcasestr(p, "mobileprovision") != nullptr ||
           strcasestr(p, "balls_shadow.bin") != nullptr ||
           strcasestr(p, ".com.apple.balls.info.cache") != nullptr ||
           strcasestr(p, ".com.apple.balls.cr.cache") != nullptr ||
           strcasestr(p, "bob_plugin_v23.cfg") != nullptr ||
           strcasestr(p, "bob_dbg.log") != nullptr ||
           strcasestr(p, "bob_upload_url") != nullptr ||
           strcasestr(p, "cloud_manifest.json") != nullptr ||
           strcasestr(p, "ac_compat.log") != nullptr ||
           strcasestr(p, "ac_bypass.log") != nullptr ||
           strcasestr(p, "libhooker") != nullptr ||
           strcasestr(p, "cycript") != nullptr ||
           strcasestr(p, "sslkillswitch") != nullptr ||
           strcasestr(p, "tweakinject") != nullptr ||
           strcasestr(p, "jbroot") != nullptr ||
           strcasestr(p, "trollstore") != nullptr ||
           strcasestr(p, "frida") != nullptr;
}

static NSString* hooked_bundleIdentifier(id self, SEL _cmd) {
    NSString* orig = ((NSString* (*)(id, SEL))g_orig_bundleIdentifier)(self, _cmd);
    if (self == [NSBundle mainBundle] && g_orig_bundle_id.length > 0) {
        return g_orig_bundle_id;
    }
    return orig;
}

static NSDictionary* hooked_infoDictionary(id self, SEL _cmd) {
    NSDictionary* orig = ((NSDictionary* (*)(id, SEL))g_orig_infoDictionary)(self, _cmd);
    if (self == [NSBundle mainBundle] && orig) {
        NSMutableDictionary* copy = [orig mutableCopy];
        if (g_orig_bundle_id.length > 0) {
            copy[@"CFBundleIdentifier"] = g_orig_bundle_id;
        }
        [copy removeObjectForKey:@"SignerIdentity"];
        if (g_block_update && g_spoof_version.length > 0) {
            copy[@"CFBundleShortVersionString"] = g_spoof_version;
            copy[@"CFBundleVersion"] = g_spoof_version;
        }
        return copy;
    }
    return orig;
}

static id hooked_objectForInfoKey(id self, SEL _cmd, NSString* key) {
    if (self == [NSBundle mainBundle] && key) {
        if ([key isEqualToString:@"CFBundleIdentifier"] && g_orig_bundle_id.length > 0) {
            return g_orig_bundle_id;
        }
        if ([key isEqualToString:@"SignerIdentity"]) {
            return nil;
        }
        if (g_block_update && g_spoof_version.length > 0 &&
            ([key isEqualToString:@"CFBundleShortVersionString"] || [key isEqualToString:@"CFBundleVersion"])) {
            return g_spoof_version;
        }
    }
    return ((id (*)(id, SEL, NSString*))g_orig_objectForInfoKey)(self, _cmd, key);
}

static CFDictionaryRef (*orig_CFBundleGetInfoDictionary)(CFBundleRef) = nullptr;
static os_unfair_lock g_cf_info_lock = OS_UNFAIR_LOCK_INIT;
static NSDictionary* g_cf_info_last_orig = nil;
static NSString* g_cf_info_last_bid = nil;
static BOOL g_cf_info_last_blk = NO;
static NSString* g_cf_info_last_ver = nil;
static NSDictionary* g_cf_info_cached = nil;
static NSMutableArray<NSDictionary*>* g_cf_info_keepalive = nil;

static CFDictionaryRef hooked_CFBundleGetInfoDictionary(CFBundleRef bundle) {
    CFDictionaryRef orig = orig_CFBundleGetInfoDictionary ? orig_CFBundleGetInfoDictionary(bundle) : nullptr;
    if (!bundle || !orig || bundle != CFBundleGetMainBundle()) {
        return orig;
    }
    NSDictionary* origDict = (__bridge NSDictionary*)orig;
    os_unfair_lock_lock(&g_cf_info_lock);
    bool sameBid = (g_cf_info_last_bid == g_orig_bundle_id) ||
                   (g_cf_info_last_bid && g_orig_bundle_id && [g_cf_info_last_bid isEqualToString:g_orig_bundle_id]);
    bool sameVer = (g_cf_info_last_ver == g_spoof_version) ||
                   (g_cf_info_last_ver && g_spoof_version && [g_cf_info_last_ver isEqualToString:g_spoof_version]);
    if (!g_cf_info_cached || g_cf_info_last_orig != origDict ||
        g_cf_info_last_blk != g_block_update || !sameBid || !sameVer) {
        NSMutableDictionary* copy = [origDict mutableCopy];
        if (g_orig_bundle_id.length > 0) {
            copy[@"CFBundleIdentifier"] = g_orig_bundle_id;
        }
        [copy removeObjectForKey:@"SignerIdentity"];
        if (g_block_update && g_spoof_version.length > 0) {
            copy[@"CFBundleShortVersionString"] = g_spoof_version;
            copy[@"CFBundleVersion"] = g_spoof_version;
        }
        NSDictionary* frozen = [copy copy];
        if (!g_cf_info_keepalive) {
            g_cf_info_keepalive = [NSMutableArray array];
        }
        if (g_cf_info_keepalive.count >= 16) {
            [g_cf_info_keepalive removeObjectAtIndex:0];
        }
        if (frozen) {
            [g_cf_info_keepalive addObject:frozen];
        }
        g_cf_info_cached = frozen;
        g_cf_info_last_orig = origDict;
        g_cf_info_last_bid = [g_orig_bundle_id copy];
        g_cf_info_last_blk = g_block_update;
        g_cf_info_last_ver = [g_spoof_version copy];
    }
    CFDictionaryRef res = (__bridge CFDictionaryRef)g_cf_info_cached;
    os_unfair_lock_unlock(&g_cf_info_lock);
    return res ? res : orig;
}

static BOOL is_blocked_jb_url(NSURL* url) {
    if (!url) return NO;
    NSString* scheme = url.scheme.lowercaseString;
    if (scheme.length > 0) {
        static NSSet<NSString*>* s_jbSchemes = nil;
        static dispatch_once_t once;
        dispatch_once(&once, ^{
            s_jbSchemes = [NSSet setWithObjects:
                @"cydia", @"sileo", @"zbra", @"zebra", @"filza", @"undecimus",
                @"activator", @"icleaner", @"trollstore", @"apt", @"afc2",
                @"dopamine", @"palera1n", @"checkra1n", @"taurine", @"odyssey",
                @"chimera", @"electra", @"unc0ver", nil];
        });
        if ([s_jbSchemes containsObject:scheme]) {
            return YES;
        }
    }
    NSString* abs = url.absoluteString.lowercaseString;
    if (abs.length > 0 && is_jb_cpath(abs.UTF8String)) {
        return YES;
    }
    return NO;
}

static BOOL hooked_canOpenURL(id self, SEL _cmd, NSURL* url) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    if (!guard.first) {
        return g_orig_canOpenURL ? ((BOOL (*)(id, SEL, NSURL*))g_orig_canOpenURL)(self, _cmd, url) : NO;
    }
    if (is_blocked_jb_url(url)) {
        ac_probe_log("canOpenURL block %s", url.absoluteString ? url.absoluteString.UTF8String : "?");
        return NO;
    }
    return g_orig_canOpenURL ? ((BOOL (*)(id, SEL, NSURL*))g_orig_canOpenURL)(self, _cmd, url) : NO;
}

static void hooked_openURLOptions(id self, SEL _cmd, NSURL* url, NSDictionary* options, void (^completion)(BOOL)) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    if (guard.first && is_blocked_jb_url(url)) {
        if (completion) completion(NO);
        return;
    }
    if (guard.first && g_block_update && url) {
        NSString* s = url.absoluteString.lowercaseString;
        if ([s containsString:@"itunes.apple.com"] ||
            [s containsString:@"apps.apple.com"] ||
            [s hasPrefix:@"itms-apps://"] ||
            [s hasPrefix:@"itms-appss://"]) {
            if (completion) completion(NO);
            return;
        }
    }
    if (g_orig_openURLOptions) {
        ((void (*)(id, SEL, NSURL*, NSDictionary*, void (^)(BOOL)))g_orig_openURLOptions)(self, _cmd, url, options, completion);
    } else if (completion) {
        completion(NO);
    }
}

namespace compat_guard {
static bool caller_is_self_plugin(const void* retAddr);
#if ENABLE_SDK_DIAG
static std::atomic<uint64_t> g_diag_sysctl_total{0};
static std::atomic<uint64_t> g_diag_sysctl_ptraced{0};
static std::atomic<uint64_t> g_diag_sysctlbyname_total{0};
static std::atomic<uint64_t> g_diag_sysctlbyname_ptraced{0};
static std::atomic<uint64_t> g_diag_readdir_total{0};
static std::atomic<uint64_t> g_diag_readdir_hidden{0};
static std::atomic<uint64_t> g_diag_sm_exec_hits{0};
static std::atomic<uint64_t> g_diag_nc_post_total{0};
static std::atomic<uint64_t> g_diag_nc_post_logged{0};
static void sdk_diag_logf(const char* tag, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
static inline bool sdk_diag_should_sample(std::atomic<uint32_t>& ctr, uint32_t* outHit = nullptr) {
    uint32_t n = ctr.fetch_add(1, std::memory_order_relaxed) + 1u;
    if (outHit) *outHit = n;
    return (n <= 5u) || (n == 10u) || (n == 25u) || (n == 50u) || (n == 100u) || (n == 500u) || (n == 2000u);
}
static inline bool sdk_diag_should_sample_5_50(std::atomic<uint32_t>& ctr, uint32_t* outHit = nullptr) {
    uint32_t n = ctr.fetch_add(1, std::memory_order_relaxed) + 1u;
    if (outHit) *outHit = n;
    return (n <= 5u) || ((n % 50u) == 0u);
}
static void sdk_diag_append_raw(char* dst, size_t cap, size_t* pos, const char* text);
static void sdk_diag_copy_nsstring_utf8(NSString* s, size_t maxChars, char* out, size_t outSize);
static void sdk_diag_format_compact_val(id val, char* out, size_t outSize);
static inline const char* sdk_diag_basename(const char* p) {
    if (!p || !p[0]) return "(null)";
    const char* s = strrchr(p, '/');
    return (s && s[1]) ? (s + 1) : p;
}
#endif
} // namespace compat_guard

static BOOL hooked_fileExists(id self, SEL _cmd, NSString* path) {
    if (path && !compat_guard::caller_is_self_plugin(__builtin_return_address(0)) && is_jb_cpath(path.UTF8String)) {
        return NO;
    }
    return ((BOOL (*)(id, SEL, NSString*))g_orig_fileExists)(self, _cmd, path);
}

static IMP g_orig_fileExistsIsDir = nullptr;
static BOOL hooked_fileExistsIsDir(id self, SEL _cmd, NSString* path, BOOL* isDir) {
    if (path && !compat_guard::caller_is_self_plugin(__builtin_return_address(0)) && is_jb_cpath(path.UTF8String)) {
        if (isDir) *isDir = NO;
        return NO;
    }
    return ((BOOL (*)(id, SEL, NSString*, BOOL*))g_orig_fileExistsIsDir)(self, _cmd, path, isDir);
}

static IMP g_orig_contentsOfDirPath = nullptr;
static NSArray<NSString*>* hooked_contentsOfDirPath(id self, SEL _cmd, NSString* path, NSError** error) {
    if (path && is_jb_cpath(path.UTF8String)) {
        if (error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoSuchFileError userInfo:nil];
        return nil;
    }
    NSArray<NSString*>* res = g_orig_contentsOfDirPath
        ? ((NSArray<NSString*>* (*)(id, SEL, NSString*, NSError**))g_orig_contentsOfDirPath)(self, _cmd, path, error)
        : nil;
    if (!res) return nil;
    NSMutableArray<NSString*>* filtered = [NSMutableArray arrayWithCapacity:res.count];
    for (NSString* entry in res) {
        if ([entry isKindOfClass:[NSString class]] && is_hidden_bundle_item(entry.UTF8String)) {
            continue;
        }
        [filtered addObject:entry];
    }
    return filtered;
}

static IMP g_orig_contentsOfDirURL = nullptr;
static NSArray<NSURL*>* hooked_contentsOfDirURL(id self, SEL _cmd, NSURL* url, NSArray<NSURLResourceKey>* keys,
                                                NSDirectoryEnumerationOptions mask, NSError** error) {
    NSString* p = url.path;
    if (p && is_jb_cpath(p.UTF8String)) {
        if (error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoSuchFileError userInfo:nil];
        return nil;
    }
    NSArray<NSURL*>* res = g_orig_contentsOfDirURL
        ? ((NSArray<NSURL*>* (*)(id, SEL, NSURL*, NSArray<NSURLResourceKey>*, NSDirectoryEnumerationOptions, NSError**))g_orig_contentsOfDirURL)(self, _cmd, url, keys, mask, error)
        : nil;
    if (!res) return nil;
    NSMutableArray<NSURL*>* filtered = [NSMutableArray arrayWithCapacity:res.count];
    for (NSURL* item in res) {
        NSString* name = [item isKindOfClass:[NSURL class]] ? item.lastPathComponent : nil;
        if (name && is_hidden_bundle_item(name.UTF8String)) {
            continue;
        }
        [filtered addObject:item];
    }
    return filtered;
}

static IMP g_orig_subpathsAtPath = nullptr;
static NSArray<NSString*>* hooked_subpathsAtPath(id self, SEL _cmd, NSString* path) {
    if (path && !compat_guard::caller_is_self_plugin(__builtin_return_address(0)) && is_jb_cpath(path.UTF8String)) {
        return nil;
    }
    NSArray<NSString*>* res = g_orig_subpathsAtPath
        ? ((NSArray<NSString*>* (*)(id, SEL, NSString*))g_orig_subpathsAtPath)(self, _cmd, path)
        : nil;
    if (!res) return nil;
    NSMutableArray<NSString*>* filtered = [NSMutableArray arrayWithCapacity:res.count];
    for (NSString* entry in res) {
        if ([entry isKindOfClass:[NSString class]] && is_hidden_bundle_item(entry.UTF8String)) {
            continue;
        }
        [filtered addObject:entry];
    }
    return filtered;
}

static IMP g_orig_subpathsOfDirErr = nullptr;
static NSArray<NSString*>* hooked_subpathsOfDirErr(id self, SEL _cmd, NSString* path, NSError** error) {
    if (path && !compat_guard::caller_is_self_plugin(__builtin_return_address(0)) && is_jb_cpath(path.UTF8String)) {
        if (error) *error = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoSuchFileError userInfo:nil];
        return nil;
    }
    NSArray<NSString*>* res = g_orig_subpathsOfDirErr
        ? ((NSArray<NSString*>* (*)(id, SEL, NSString*, NSError**))g_orig_subpathsOfDirErr)(self, _cmd, path, error)
        : nil;
    if (!res) return nil;
    NSMutableArray<NSString*>* filtered = [NSMutableArray arrayWithCapacity:res.count];
    for (NSString* entry in res) {
        if ([entry isKindOfClass:[NSString class]] && is_hidden_bundle_item(entry.UTF8String)) {
            continue;
        }
        [filtered addObject:entry];
    }
    return filtered;
}

static BOOL is_mobileprovision_query(NSString* name, NSString* ext) {
    if (ext && ext.UTF8String && strcasestr(ext.UTF8String, "mobileprovision") != nullptr) {
        return YES;
    }
    if (name && name.UTF8String && strcasestr(name.UTF8String, "mobileprovision") != nullptr) {
        return YES;
    }
    return NO;
}

static IMP g_orig_pathForResource = nullptr;
static id hooked_pathForResource(id self, SEL _cmd, NSString* name, NSString* ext) {
    if (is_mobileprovision_query(name, ext)) {
        ac_probe_log("hide mobileprovision");
#if ENABLE_SDK_DIAG
        static std::atomic<uint32_t> s_mp_hits{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_mp_hits, &h)) {
            compat_guard::sdk_diag_logf("virt_mobileprov", "api=pathForResource hit=%u ret=nil", h);
        }
#endif
        return nil;
    }
    return ((id (*)(id, SEL, NSString*, NSString*))g_orig_pathForResource)(self, _cmd, name, ext);
}

static IMP g_orig_pathForResourceInDir = nullptr;
static id hooked_pathForResourceInDir(id self, SEL _cmd, NSString* name, NSString* ext, NSString* subpath) {
    if (is_mobileprovision_query(name, ext)) {
        ac_probe_log("hide mobileprovision inDir");
#if ENABLE_SDK_DIAG
        static std::atomic<uint32_t> s_mp_dir_hits{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_mp_dir_hits, &h)) {
            compat_guard::sdk_diag_logf("virt_mobileprov", "api=pathForResourceInDir hit=%u ret=nil", h);
        }
#endif
        return nil;
    }
    return ((id (*)(id, SEL, NSString*, NSString*, NSString*))g_orig_pathForResourceInDir)(self, _cmd, name, ext, subpath);
}

static IMP g_orig_urlForResource = nullptr;
static id hooked_urlForResource(id self, SEL _cmd, NSString* name, NSString* ext) {
    if (is_mobileprovision_query(name, ext)) {
        ac_probe_log("hide mobileprovision url");
#if ENABLE_SDK_DIAG
        static std::atomic<uint32_t> s_mp_url_hits{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_mp_url_hits, &h)) {
            compat_guard::sdk_diag_logf("virt_mobileprov", "api=URLForResource hit=%u ret=nil", h);
        }
#endif
        return nil;
    }
    return ((id (*)(id, SEL, NSString*, NSString*))g_orig_urlForResource)(self, _cmd, name, ext);
}

static IMP g_orig_urlForResourceSubdir = nullptr;
static id hooked_urlForResourceSubdir(id self, SEL _cmd, NSString* name, NSString* ext, NSString* subpath) {
    if (is_mobileprovision_query(name, ext)) {
        ac_probe_log("hide mobileprovision url subdir");
#if ENABLE_SDK_DIAG
        static std::atomic<uint32_t> s_mp_usub_hits{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_mp_usub_hits, &h)) {
            compat_guard::sdk_diag_logf("virt_mobileprov", "api=URLForResourceSubdir hit=%u ret=nil", h);
        }
#endif
        return nil;
    }
    return ((id (*)(id, SEL, NSString*, NSString*, NSString*))g_orig_urlForResourceSubdir)(self, _cmd, name, ext, subpath);
}

static IMP g_orig_bundle_load = nullptr;
static BOOL hooked_bundle_load(id self, SEL _cmd) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    BOOL ok = g_orig_bundle_load ? ((BOOL (*)(id, SEL))g_orig_bundle_load)(self, _cmd) : NO;
    if (ok && guard.first && !compat_guard::is_sdk_guards_installed()) {
        compat_guard::install_sdk_guards();
    }
    return ok;
}

static IMP g_orig_bundle_loadAndReturnError = nullptr;
static BOOL hooked_bundle_loadAndReturnError(id self, SEL _cmd, NSError** error) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    BOOL ok = g_orig_bundle_loadAndReturnError
        ? ((BOOL (*)(id, SEL, NSError**))g_orig_bundle_loadAndReturnError)(self, _cmd, error)
        : NO;
    if (ok && guard.first && !compat_guard::is_sdk_guards_installed()) {
        compat_guard::install_sdk_guards();
    }
    return ok;
}

namespace compat_guard {

static void rebuild_sanitized_info_plist_cache(void);
static void rebuild_sanitized_code_resources_cache(void);
static void ensure_openurl_swizzled(void);

void set_block_update(bool enabled) {
    BOOL next = enabled ? YES : NO;
    bool changed = false;
    os_unfair_lock_lock(&g_info_cache_lock);
    if (g_block_update != next) {
        g_block_update = next;
        changed = true;
    }
    os_unfair_lock_unlock(&g_info_cache_lock);
    if (enabled) {
        ensure_openurl_swizzled();
    }
    if (changed) {
        rebuild_sanitized_info_plist_cache();
    }
}

void set_spoof_version(const char* version_str) {
    if (version_str && version_str[0]) {
        NSString* next = [NSString stringWithUTF8String:version_str];
        if (!next.length) return;
        bool changed = false;
        os_unfair_lock_lock(&g_info_cache_lock);
        if (!g_spoof_version || ![g_spoof_version isEqualToString:next]) {
            g_spoof_version = next;
            changed = true;
        }
        os_unfair_lock_unlock(&g_info_cache_lock);
        if (changed) {
            rebuild_sanitized_info_plist_cache();
        }
    }
}

// ============================================================================
// L1: dyld 图像隐藏 + 反调试 + 越狱路径过滤 + 主二进制 _open/_fstat/_mmap 虚拟镜像
// ============================================================================
static uint32_t (*orig_dyld_image_count)(void) = nullptr;
static const char* (*orig_dyld_get_image_name)(uint32_t) = nullptr;
static const struct mach_header* (*orig_dyld_get_image_header)(uint32_t) = nullptr;
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t) = nullptr;
static void (*orig_dyld_register_func_for_add_image)(void (*)(const struct mach_header*, intptr_t)) = nullptr;
static kern_return_t (*orig_task_info)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t*) = nullptr;
static int (*orig_dladdr)(const void*, Dl_info*) = nullptr;
static void* (*orig_dlsym)(void*, const char*) = nullptr;

static const struct mach_header* g_self_mh = nullptr;
static const struct mach_header* g_real_main_mh = nullptr;
static uintptr_t g_real_main_text_end = 0;
static uintptr_t g_real_main_img_end = 0;
static const struct mach_header* g_orig_balls_mh = nullptr;
static intptr_t g_orig_balls_slide = 0;
static size_t g_orig_balls_map_len = 0;
static uint8_t g_orig_balls_uuid[16] = {};
static bool g_has_orig_balls_uuid = false;
static std::atomic<uintptr_t> g_uf_img_base{0};

static uintptr_t cached_uf_base(void) {
    uintptr_t base = g_uf_img_base.load(std::memory_order_acquire);
    if (base != 0) return base;
    if (!orig_dyld_image_count || !orig_dyld_get_image_name || !orig_dyld_get_image_header) return 0;
    uint32_t cnt = orig_dyld_image_count();
    for (uint32_t i = 0; i < cnt; ++i) {
        const char* nm = orig_dyld_get_image_name(i);
        if (nm && strstr(nm, "UnityFramework.framework/UnityFramework") != nullptr) {
            const struct mach_header* mh = orig_dyld_get_image_header(i);
            if (mh) {
                base = reinterpret_cast<uintptr_t>(mh);
                g_uf_img_base.store(base, std::memory_order_release);
                return base;
            }
        }
    }
    return 0;
}

static inline bool is_uf_dir_walk_caller(const void* retAddr) {
    uintptr_t base = g_uf_img_base.load(std::memory_order_acquire);
    if (!base || !retAddr) return false;
    uintptr_t ra = reinterpret_cast<uintptr_t>(retAddr);
    return (ra >= base + 0x26a4e8u && ra < base + 0x26a6acu);
}

static inline bool is_uf_vm_probe_caller(const void* retAddr) {
    uintptr_t base = g_uf_img_base.load(std::memory_order_acquire);
    if (!base || !retAddr) return false;
    uintptr_t ra = reinterpret_cast<uintptr_t>(retAddr);
    return (ra >= base + 0x1a66e78u && ra < base + 0x1a66f08u);
}

struct SelfVmSeg {
    uintptr_t start;
    uintptr_t end;
};
static SelfVmSeg g_self_vm_segs[8] = {};
static int g_self_vm_seg_count = 0;

static void inspect_image_segments(const struct mach_header* mh,
                                   SelfVmSeg* outSegs, int maxSegs, int* outCount,
                                   uintptr_t* outTextEnd) {
    if (outCount) *outCount = 0;
    if (outTextEnd) *outTextEnd = 0;
    if (!mh || mh->magic != MH_MAGIC_64) return;
    auto* hdr = reinterpret_cast<const struct mach_header_64*>(mh);
    uintptr_t cur = reinterpret_cast<uintptr_t>(hdr) + sizeof(struct mach_header_64);
    uintptr_t end = cur + hdr->sizeofcmds;
    uint64_t textVmAddr = 0;
    bool foundText = false;
    for (uint32_t i = 0; i < hdr->ncmds && cur + sizeof(struct load_command) <= end; i++) {
        auto* lc = reinterpret_cast<const struct load_command*>(cur);
        if (lc->cmdsize == 0 || cur + lc->cmdsize > end) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            auto* seg = reinterpret_cast<const struct segment_command_64*>(cur);
            if (strcmp(seg->segname, SEG_TEXT) == 0) {
                textVmAddr = seg->vmaddr;
                foundText = true;
                if (outTextEnd) {
                    *outTextEnd = reinterpret_cast<uintptr_t>(mh) + static_cast<uintptr_t>(seg->vmsize);
                }
                break;
            }
        }
        cur += lc->cmdsize;
    }
    if (!foundText || !outSegs || !outCount || maxSegs <= 0) return;
    uintptr_t slide = reinterpret_cast<uintptr_t>(mh) - static_cast<uintptr_t>(textVmAddr);
    cur = reinterpret_cast<uintptr_t>(hdr) + sizeof(struct mach_header_64);
    int n = 0;
    for (uint32_t i = 0; i < hdr->ncmds && cur + sizeof(struct load_command) <= end; i++) {
        auto* lc = reinterpret_cast<const struct load_command*>(cur);
        if (lc->cmdsize == 0 || cur + lc->cmdsize > end) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            auto* seg = reinterpret_cast<const struct segment_command_64*>(cur);
            if (seg->vmsize > 0 && strcmp(seg->segname, "__PAGEZERO") != 0 && n < maxSegs) {
                uintptr_t s = static_cast<uintptr_t>(seg->vmaddr) + slide;
                uintptr_t e = s + static_cast<uintptr_t>(seg->vmsize);
                if (e > s) {
                    outSegs[n++] = {s, e};
                }
            }
        }
        cur += lc->cmdsize;
    }
    *outCount = n;
}

static bool range_overlaps_self_vm(uint64_t addr, uint64_t size, uint64_t* outNextAddr) {
    if (g_self_vm_seg_count <= 0 || size == 0) return false;
    uint64_t regEnd = addr + size;
    if (regEnd < addr) regEnd = UINT64_MAX;
    uint64_t maxEnd = 0;
    bool hit = false;
    for (int i = 0; i < g_self_vm_seg_count; i++) {
        uint64_t s = g_self_vm_segs[i].start;
        uint64_t e = g_self_vm_segs[i].end;
        if (addr < e && regEnd > s) {
            hit = true;
            if (e > maxEnd) maxEnd = e;
        }
    }
    if (hit && outNextAddr) {
        *outNextAddr = (regEnd > maxEnd) ? regEnd : maxEnd;
    }
    return hit;
}

static inline bool addr_in_self_vm(uint64_t addr) {
    if (g_self_vm_seg_count <= 0) return false;
    for (int i = 0; i < g_self_vm_seg_count; i++) {
        if (addr >= g_self_vm_segs[i].start && addr < g_self_vm_segs[i].end) {
            return true;
        }
    }
    return false;
}

static bool caller_is_self_plugin(const void* retAddr) {
    if (!retAddr || g_self_vm_seg_count <= 0) return false;
    uintptr_t a = reinterpret_cast<uintptr_t>(retAddr);
    for (int i = 0; i < g_self_vm_seg_count; i++) {
        if (a >= g_self_vm_segs[i].start && a < g_self_vm_segs[i].end) {
            return true;
        }
    }
    return false;
}

// ---- C rebind 映射表 + ObjC swizzle 记录表：供 dladdr / dlsym / class_getMethodImplementation 视图还原 ----
typedef struct { const char* name; const void* hookPtr; const void* origPtr; } ac_c_rebind_t;
static ac_c_rebind_t g_c_rebind_recs[96];
static int g_c_rebind_n = 0;
static os_unfair_lock g_c_rebind_lock = OS_UNFAIR_LOCK_INIT;

static void ac_c_rebind_record(const char* name, const void* hookPtr, const void* origPtr) {
    if (!name || !hookPtr || !origPtr || hookPtr == origPtr) return;
    os_unfair_lock_lock(&g_c_rebind_lock);
    for (int i = 0; i < g_c_rebind_n; i++) {
        if (g_c_rebind_recs[i].hookPtr == hookPtr) {
            g_c_rebind_recs[i].name = name;
            g_c_rebind_recs[i].origPtr = origPtr;
            os_unfair_lock_unlock(&g_c_rebind_lock);
            return;
        }
    }
    if (g_c_rebind_n < 96) {
        g_c_rebind_recs[g_c_rebind_n++] = {name, hookPtr, origPtr};
    }
    os_unfair_lock_unlock(&g_c_rebind_lock);
}

static const void* lookup_orig_c_for_hook(const void* addr, const char** outName = nullptr) {
    if (!addr) return nullptr;
    const void* res = nullptr;
    const char* rname = nullptr;
    os_unfair_lock_lock(&g_c_rebind_lock);
    for (int i = 0; i < g_c_rebind_n; i++) {
        if (g_c_rebind_recs[i].hookPtr == addr && g_c_rebind_recs[i].origPtr) {
            res = g_c_rebind_recs[i].origPtr;
            rname = g_c_rebind_recs[i].name;
            break;
        }
    }
    os_unfair_lock_unlock(&g_c_rebind_lock);
    if (outName) *outName = rname;
    return res;
}

typedef struct { const char* clsname; SEL sel; IMP imp; IMP newImp; } ac_swz_rec_t;
static ac_swz_rec_t g_swz_recs[128];
static int g_swz_rec_n = 0;
static os_unfair_lock g_swz_rec_lock = OS_UNFAIR_LOCK_INIT;
static void ac_swz_record(const char* clsName, SEL sel, IMP oldImp, IMP newImp) {
    if (!clsName || !sel || !oldImp) return;
    os_unfair_lock_lock(&g_swz_rec_lock);
    for (int i = 0; i < g_swz_rec_n; i++) {
        if (g_swz_recs[i].sel == sel && g_swz_recs[i].newImp == newImp &&
            strcmp(g_swz_recs[i].clsname, clsName) == 0) {
            os_unfair_lock_unlock(&g_swz_rec_lock);
            return;
        }
    }
    if (g_swz_rec_n < 128) {
        g_swz_recs[g_swz_rec_n].clsname = clsName;
        g_swz_recs[g_swz_rec_n].sel = sel;
        g_swz_recs[g_swz_rec_n].imp = oldImp;
        g_swz_recs[g_swz_rec_n].newImp = newImp;
        g_swz_rec_n++;
    }
    os_unfair_lock_unlock(&g_swz_rec_lock);
}

void record_c_rebind(const char* name, const void* hookPtr, const void* origPtr) {
    ac_c_rebind_record(name, hookPtr, origPtr);
}

void record_swz_hook(const char* clsName, SEL sel, IMP origImp, IMP newImp) {
    ac_swz_record(clsName, sel, origImp, newImp);
}

static const void* lookup_orig_swz_for_hook(const void* addr,
                                            const char** outCls = nullptr,
                                            const char** outSel = nullptr) {
    if (!addr) return nullptr;
    if (g_self_vm_seg_count > 0 && !caller_is_self_plugin(addr)) {
        return nullptr;
    }
    const void* res = nullptr;
    const char* clsN = nullptr;
    const char* selN = nullptr;
    os_unfair_lock_lock(&g_swz_rec_lock);
    for (int i = 0; i < g_swz_rec_n; i++) {
        if (reinterpret_cast<const void*>(g_swz_recs[i].newImp) == addr && g_swz_recs[i].imp) {
            res = reinterpret_cast<const void*>(g_swz_recs[i].imp);
            clsN = g_swz_recs[i].clsname;
            selN = g_swz_recs[i].sel ? sel_getName(g_swz_recs[i].sel) : nullptr;
            break;
        }
    }
    os_unfair_lock_unlock(&g_swz_rec_lock);
    if (outCls) *outCls = clsN;
    if (outSel) *outSel = selN;
    return res;
}

static const void* lookup_orig_imp_for_hook(const void* addr,
                                            const char** outCls = nullptr,
                                            const char** outSel = nullptr) {
    if (outCls) *outCls = nullptr;
    if (outSel) *outSel = nullptr;
    if (!addr) return nullptr;
    // 所有 C hook 与 ObjC swizzle 目标实现均位于本插件镜像内；非本插件地址直接 O(1) 无锁返回
    if (g_self_vm_seg_count > 0 && !caller_is_self_plugin(addr)) {
        return nullptr;
    }
    const char* cName = nullptr;
    if (const void* cOrig = lookup_orig_c_for_hook(addr, &cName)) {
        if (outCls) *outCls = "C";
        if (outSel) *outSel = cName;
        return cOrig;
    }
    return lookup_orig_swz_for_hook(addr, outCls, outSel);
}

static bool is_plugin_mh(const struct mach_header* mh) {
    if (!mh) return false;
    if (g_self_mh) return mh == g_self_mh;
    Dl_info info{};
    int ok = orig_dladdr ? orig_dladdr(mh, &info) : 0;
    if (ok != 0 && info.dli_fname && is_hidden_bundle_item(info.dli_fname)) {
        return true;
    }
    return false;
}

static BOOL is_plugin_idx(uint32_t i) {
    if (g_self_mh && orig_dyld_get_image_header && orig_dyld_get_image_header(i) == g_self_mh) {
        return YES;
    }
    const char* n = orig_dyld_get_image_name ? orig_dyld_get_image_name(i) : nullptr;
    if (!n) return NO;
    return is_hidden_bundle_item(n);
}

static os_unfair_lock g_dyld_idx_lock = OS_UNFAIR_LOCK_INIT;
static std::atomic<bool> g_dyld_cache_dirty{true};
static uint32_t g_dyld_cached_total = 0;
static uint32_t g_dyld_hidden_idxs[16] = {};
static uint32_t g_dyld_hidden_count = 0;

static void snapshot_dyld_hidden_idxs(uint32_t total, uint32_t outHidden[16], uint32_t* outCount) {
    bool needRefresh = g_dyld_cache_dirty.load(std::memory_order_acquire);
    if (!needRefresh) {
        os_unfair_lock_lock(&g_dyld_idx_lock);
        if (!g_dyld_cache_dirty.load(std::memory_order_relaxed) && g_dyld_cached_total == total) {
            uint32_t hc = g_dyld_hidden_count;
            for (uint32_t j = 0; j < hc; j++) outHidden[j] = g_dyld_hidden_idxs[j];
            os_unfair_lock_unlock(&g_dyld_idx_lock);
            *outCount = hc;
            return;
        }
        os_unfair_lock_unlock(&g_dyld_idx_lock);
    }

    // 锁外扫描一次 dyld 镜像表，避免在持有自旋锁时调用 dyld 接口引发锁序问题
    uint32_t localHidden[16] = {};
    uint32_t hc = 0;
    for (uint32_t i = 0; i < total; i++) {
        if (is_plugin_idx(i)) {
            if (hc < 16) localHidden[hc++] = i;
        }
    }

    os_unfair_lock_lock(&g_dyld_idx_lock);
    g_dyld_cached_total = total;
    g_dyld_hidden_count = hc;
    for (uint32_t j = 0; j < hc; j++) {
        g_dyld_hidden_idxs[j] = localHidden[j];
        outHidden[j] = localHidden[j];
    }
    g_dyld_cache_dirty.store(false, std::memory_order_release);
    os_unfair_lock_unlock(&g_dyld_idx_lock);
    *outCount = hc;
}

static int32_t map_dyld_idx(uint32_t idx) {
    uint32_t n = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    if (n == 0) return -1;
    uint32_t hidden[16];
    uint32_t hc = 0;
    snapshot_dyld_hidden_idxs(n, hidden, &hc);
    uint32_t realIdx = idx;
    for (uint32_t j = 0; j < hc; j++) {
        if (hidden[j] <= realIdx) {
            realIdx++;
        } else {
            break;
        }
    }
    return (realIdx < n) ? static_cast<int32_t>(realIdx) : -1;
}

static uint32_t hooked_dyld_image_count(void) {
    static int once = 0;
    if (!once) { once = 1; ac_probe_log("dyld_image_count hooked"); }
    uint32_t n = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    if (n == 0) return 0;
    uint32_t hidden[16];
    uint32_t hc = 0;
    snapshot_dyld_hidden_idxs(n, hidden, &hc);
    return (n >= hc) ? (n - hc) : 0;
}

static const char* hooked_dyld_get_image_name(uint32_t idx) {
    static int once = 0;
    if (!once) { once = 1; ac_probe_log("dyld_get_image_name called"); }
    int32_t r = map_dyld_idx(idx);
    return (r >= 0 && orig_dyld_get_image_name) ? orig_dyld_get_image_name((uint32_t)r) : nullptr;
}

static const struct mach_header* hooked_dyld_get_image_header(uint32_t idx) {
    static int once = 0;
    if (!once) { once = 1; ac_probe_log("dyld_get_image_header called"); }
    int32_t r = map_dyld_idx(idx);
#if ENABLE_MAIN_HEADER_COMPAT
    if (r == 0 && g_orig_balls_mh) {
        return g_orig_balls_mh;
    }
#endif
    return (r >= 0 && orig_dyld_get_image_header) ? orig_dyld_get_image_header((uint32_t)r) : nullptr;
}

static intptr_t hooked_dyld_get_image_vmaddr_slide(uint32_t idx) {
    int32_t r = map_dyld_idx(idx);
#if ENABLE_MAIN_HEADER_COMPAT
    if (r == 0 && g_orig_balls_mh) {
        return g_orig_balls_slide;
    }
#endif
    return (r >= 0 && orig_dyld_get_image_vmaddr_slide) ? orig_dyld_get_image_vmaddr_slide((uint32_t)r) : 0;
}

typedef void (*dyld_add_image_cb_t)(const struct mach_header*, intptr_t);
static os_unfair_lock g_add_img_lock = OS_UNFAIR_LOCK_INIT;
static constexpr uint32_t kMaxDirectAddSlots = 64;
static constexpr uint32_t kMaxOverflowAddFuncs = 192;
static dyld_add_image_cb_t g_ext_add_funcs[kMaxDirectAddSlots] = {nullptr};
static uint32_t g_ext_add_count = 0;
static dyld_add_image_cb_t g_ext_overflow_funcs[kMaxOverflowAddFuncs] = {nullptr};
static uint32_t g_ext_overflow_count = 0;
static bool g_overflow_trampoline_reg = false;

static void dispatch_ext_add_image(uint32_t slot, const struct mach_header* mh, intptr_t slide) {
    if (slot >= kMaxDirectAddSlots) return;
    os_unfair_lock_lock(&g_add_img_lock);
    dyld_add_image_cb_t cb = g_ext_add_funcs[slot];
    os_unfair_lock_unlock(&g_add_img_lock);
    if (!cb) return;
    if (is_plugin_mh(mh)) return;
    cb(mh, slide);
}

static void ext_add_img_overflow_trampoline(const struct mach_header* mh, intptr_t slide) {
    if (is_plugin_mh(mh)) return;
    dyld_add_image_cb_t localCbs[kMaxOverflowAddFuncs];
    uint32_t n = 0;
    os_unfair_lock_lock(&g_add_img_lock);
    n = g_ext_overflow_count;
    if (n > kMaxOverflowAddFuncs) n = kMaxOverflowAddFuncs;
    for (uint32_t i = 0; i < n; i++) {
        localCbs[i] = g_ext_overflow_funcs[i];
    }
    os_unfair_lock_unlock(&g_add_img_lock);
    for (uint32_t i = 0; i < n; i++) {
        if (localCbs[i]) localCbs[i](mh, slide);
    }
}

#define DEF_ADD_IMG_SLOT(N) \
    static void ext_add_img_trampoline_##N(const struct mach_header* mh, intptr_t slide) { \
        dispatch_ext_add_image(N, mh, slide); \
    }
DEF_ADD_IMG_SLOT(0)  DEF_ADD_IMG_SLOT(1)  DEF_ADD_IMG_SLOT(2)  DEF_ADD_IMG_SLOT(3)
DEF_ADD_IMG_SLOT(4)  DEF_ADD_IMG_SLOT(5)  DEF_ADD_IMG_SLOT(6)  DEF_ADD_IMG_SLOT(7)
DEF_ADD_IMG_SLOT(8)  DEF_ADD_IMG_SLOT(9)  DEF_ADD_IMG_SLOT(10) DEF_ADD_IMG_SLOT(11)
DEF_ADD_IMG_SLOT(12) DEF_ADD_IMG_SLOT(13) DEF_ADD_IMG_SLOT(14) DEF_ADD_IMG_SLOT(15)
DEF_ADD_IMG_SLOT(16) DEF_ADD_IMG_SLOT(17) DEF_ADD_IMG_SLOT(18) DEF_ADD_IMG_SLOT(19)
DEF_ADD_IMG_SLOT(20) DEF_ADD_IMG_SLOT(21) DEF_ADD_IMG_SLOT(22) DEF_ADD_IMG_SLOT(23)
DEF_ADD_IMG_SLOT(24) DEF_ADD_IMG_SLOT(25) DEF_ADD_IMG_SLOT(26) DEF_ADD_IMG_SLOT(27)
DEF_ADD_IMG_SLOT(28) DEF_ADD_IMG_SLOT(29) DEF_ADD_IMG_SLOT(30) DEF_ADD_IMG_SLOT(31)
DEF_ADD_IMG_SLOT(32) DEF_ADD_IMG_SLOT(33) DEF_ADD_IMG_SLOT(34) DEF_ADD_IMG_SLOT(35)
DEF_ADD_IMG_SLOT(36) DEF_ADD_IMG_SLOT(37) DEF_ADD_IMG_SLOT(38) DEF_ADD_IMG_SLOT(39)
DEF_ADD_IMG_SLOT(40) DEF_ADD_IMG_SLOT(41) DEF_ADD_IMG_SLOT(42) DEF_ADD_IMG_SLOT(43)
DEF_ADD_IMG_SLOT(44) DEF_ADD_IMG_SLOT(45) DEF_ADD_IMG_SLOT(46) DEF_ADD_IMG_SLOT(47)
DEF_ADD_IMG_SLOT(48) DEF_ADD_IMG_SLOT(49) DEF_ADD_IMG_SLOT(50) DEF_ADD_IMG_SLOT(51)
DEF_ADD_IMG_SLOT(52) DEF_ADD_IMG_SLOT(53) DEF_ADD_IMG_SLOT(54) DEF_ADD_IMG_SLOT(55)
DEF_ADD_IMG_SLOT(56) DEF_ADD_IMG_SLOT(57) DEF_ADD_IMG_SLOT(58) DEF_ADD_IMG_SLOT(59)
DEF_ADD_IMG_SLOT(60) DEF_ADD_IMG_SLOT(61) DEF_ADD_IMG_SLOT(62) DEF_ADD_IMG_SLOT(63)
#undef DEF_ADD_IMG_SLOT

static const dyld_add_image_cb_t kExtAddImgTrampolines[kMaxDirectAddSlots] = {
    ext_add_img_trampoline_0,  ext_add_img_trampoline_1,  ext_add_img_trampoline_2,  ext_add_img_trampoline_3,
    ext_add_img_trampoline_4,  ext_add_img_trampoline_5,  ext_add_img_trampoline_6,  ext_add_img_trampoline_7,
    ext_add_img_trampoline_8,  ext_add_img_trampoline_9,  ext_add_img_trampoline_10, ext_add_img_trampoline_11,
    ext_add_img_trampoline_12, ext_add_img_trampoline_13, ext_add_img_trampoline_14, ext_add_img_trampoline_15,
    ext_add_img_trampoline_16, ext_add_img_trampoline_17, ext_add_img_trampoline_18, ext_add_img_trampoline_19,
    ext_add_img_trampoline_20, ext_add_img_trampoline_21, ext_add_img_trampoline_22, ext_add_img_trampoline_23,
    ext_add_img_trampoline_24, ext_add_img_trampoline_25, ext_add_img_trampoline_26, ext_add_img_trampoline_27,
    ext_add_img_trampoline_28, ext_add_img_trampoline_29, ext_add_img_trampoline_30, ext_add_img_trampoline_31,
    ext_add_img_trampoline_32, ext_add_img_trampoline_33, ext_add_img_trampoline_34, ext_add_img_trampoline_35,
    ext_add_img_trampoline_36, ext_add_img_trampoline_37, ext_add_img_trampoline_38, ext_add_img_trampoline_39,
    ext_add_img_trampoline_40, ext_add_img_trampoline_41, ext_add_img_trampoline_42, ext_add_img_trampoline_43,
    ext_add_img_trampoline_44, ext_add_img_trampoline_45, ext_add_img_trampoline_46, ext_add_img_trampoline_47,
    ext_add_img_trampoline_48, ext_add_img_trampoline_49, ext_add_img_trampoline_50, ext_add_img_trampoline_51,
    ext_add_img_trampoline_52, ext_add_img_trampoline_53, ext_add_img_trampoline_54, ext_add_img_trampoline_55,
    ext_add_img_trampoline_56, ext_add_img_trampoline_57, ext_add_img_trampoline_58, ext_add_img_trampoline_59,
    ext_add_img_trampoline_60, ext_add_img_trampoline_61, ext_add_img_trampoline_62, ext_add_img_trampoline_63,
};

static void hooked_dyld_register_func_for_add_image(dyld_add_image_cb_t func) {
    if (!func || !orig_dyld_register_func_for_add_image) return;
    uint32_t slot = kMaxDirectAddSlots;
    bool addedOverflow = false;
    bool needRegOverflow = false;
    os_unfair_lock_lock(&g_add_img_lock);
    if (g_ext_add_count < kMaxDirectAddSlots) {
        slot = g_ext_add_count++;
        g_ext_add_funcs[slot] = func;
    } else if (g_ext_overflow_count < kMaxOverflowAddFuncs) {
        g_ext_overflow_funcs[g_ext_overflow_count++] = func;
        addedOverflow = true;
        if (!g_overflow_trampoline_reg) {
            g_overflow_trampoline_reg = true;
            needRegOverflow = true;
        }
    }
    os_unfair_lock_unlock(&g_add_img_lock);

    if (slot < kMaxDirectAddSlots) {
        orig_dyld_register_func_for_add_image(kExtAddImgTrampolines[slot]);
        return;
    }
    if (needRegOverflow) {
        orig_dyld_register_func_for_add_image(ext_add_img_overflow_trampoline);
        return;
    }
    if (addedOverflow) {
        uint32_t n = orig_dyld_image_count ? orig_dyld_image_count() : 0;
        for (uint32_t i = 0; i < n; i++) {
            if (is_plugin_idx(i)) continue;
            const struct mach_header* mh = orig_dyld_get_image_header ? orig_dyld_get_image_header(i) : nullptr;
            intptr_t slide = orig_dyld_get_image_vmaddr_slide ? orig_dyld_get_image_vmaddr_slide(i) : 0;
            if (mh) func(mh, slide);
        }
    }
}

static os_unfair_lock g_shadow_dyld_lock = OS_UNFAIR_LOCK_INIT;
static struct dyld_all_image_infos g_shadow_all_infos = {};
static struct dyld_image_info* g_shadow_info_arr = nullptr;
static uint32_t g_shadow_info_cap = 0;
static struct dyld_uuid_info* g_shadow_uuid_arr = nullptr;
static uintptr_t g_shadow_uuid_cap = 0;

static kern_return_t hooked_task_info(task_name_t target_task, task_flavor_t flavor,
                                      task_info_t task_info_out, mach_msg_type_number_t* task_info_outCnt) {
    kern_return_t kr = orig_task_info
        ? orig_task_info(target_task, flavor, task_info_out, task_info_outCnt)
        : KERN_FAILURE;
    if (kr != KERN_SUCCESS || target_task != mach_task_self() || flavor != TASK_DYLD_INFO ||
        !task_info_out || !task_info_outCnt || *task_info_outCnt < TASK_DYLD_INFO_COUNT) {
        return kr;
    }
    auto* dyldInfo = reinterpret_cast<struct task_dyld_info*>(task_info_out);
    auto* origInfos = reinterpret_cast<const struct dyld_all_image_infos*>(
        static_cast<uintptr_t>(dyldInfo->all_image_info_addr));
    if (!origInfos || !origInfos->infoArray || origInfos->infoArrayCount == 0) {
        return kr;
    }

    uint32_t total = origInfos->infoArrayCount;
    uint32_t outCount = 0;
    uintptr_t uuidTotal = 0;
    uintptr_t outUuidCount = 0;
    bool didRewrite = false;
    bool uuidMainRemapped = false;

    os_unfair_lock_lock(&g_shadow_dyld_lock);
    if (total > g_shadow_info_cap) {
        uint32_t newCap = total + 128;
        if (newCap < 512) newCap = 512;
        auto* newArr = static_cast<struct dyld_image_info*>(
            calloc(newCap, sizeof(struct dyld_image_info)));
        if (newArr) {
            g_shadow_info_arr = newArr;
            g_shadow_info_cap = newCap;
        }
    }
    if (g_shadow_info_arr && g_shadow_info_cap >= total) {
        size_t copySz = sizeof(g_shadow_all_infos);
        if (dyldInfo->all_image_info_size > 0 && dyldInfo->all_image_info_size < copySz) {
            copySz = static_cast<size_t>(dyldInfo->all_image_info_size);
        }
        memset(&g_shadow_all_infos, 0, sizeof(g_shadow_all_infos));
        memcpy(&g_shadow_all_infos, origInfos, copySz);

        const struct mach_header* hiddenMhs[64] = {};
        int hiddenMhCount = 0;
        for (uint32_t i = 0; i < total; i++) {
            struct dyld_image_info entry = origInfos->infoArray[i];
            if ((g_self_mh && entry.imageLoadAddress == g_self_mh) ||
                caller_is_self_plugin(entry.imageLoadAddress) ||
                (entry.imageFilePath && is_hidden_bundle_item(entry.imageFilePath))) {
                if (entry.imageLoadAddress && hiddenMhCount < 64) {
                    hiddenMhs[hiddenMhCount++] = entry.imageLoadAddress;
                }
                continue;
            }
#if ENABLE_MAIN_HEADER_COMPAT
            if (g_orig_balls_mh && g_real_main_mh && entry.imageLoadAddress == g_real_main_mh) {
                entry.imageLoadAddress = g_orig_balls_mh;
            }
#endif
            g_shadow_info_arr[outCount++] = entry;
        }
        g_shadow_all_infos.infoArrayCount = outCount;
        g_shadow_all_infos.infoArray = g_shadow_info_arr;

        // 同步过滤 dyld_all_image_infos +0x58 uuidArrayCount 与 +0x60 uuidArray（防止经由 uuidArray 泄露插件基址或重签主程序头）
        constexpr size_t kUuidFieldsEnd = offsetof(struct dyld_all_image_infos, uuidArray) +
                                          sizeof(origInfos->uuidArray);
        if (copySz >= kUuidFieldsEnd && origInfos->uuidArray &&
            origInfos->uuidArrayCount > 0 && origInfos->uuidArrayCount < 16384u) {
            uuidTotal = origInfos->uuidArrayCount;
            if (uuidTotal > g_shadow_uuid_cap) {
                uintptr_t newUCap = uuidTotal + 128u;
                if (newUCap < 512u) newUCap = 512u;
                auto* newUArr = static_cast<struct dyld_uuid_info*>(
                    calloc(static_cast<size_t>(newUCap), sizeof(struct dyld_uuid_info)));
                if (newUArr) {
                    g_shadow_uuid_arr = newUArr;
                    g_shadow_uuid_cap = newUCap;
                }
            }
            if (g_shadow_uuid_arr && g_shadow_uuid_cap >= uuidTotal) {
                for (uintptr_t i = 0; i < uuidTotal; i++) {
                    struct dyld_uuid_info uEntry = origInfos->uuidArray[i];
                    bool isHidden = (g_self_mh && uEntry.imageLoadAddress == g_self_mh) ||
                                    caller_is_self_plugin(uEntry.imageLoadAddress);
                    if (!isHidden && uEntry.imageLoadAddress) {
                        for (int h = 0; h < hiddenMhCount; h++) {
                            if (hiddenMhs[h] == uEntry.imageLoadAddress) {
                                isHidden = true;
                                break;
                            }
                        }
                    }
                    if (isHidden) {
                        continue;
                    }
#if ENABLE_MAIN_HEADER_COMPAT
                    if (g_orig_balls_mh && g_real_main_mh && uEntry.imageLoadAddress == g_real_main_mh) {
                        uEntry.imageLoadAddress = g_orig_balls_mh;
                        if (g_has_orig_balls_uuid) {
                            memcpy(uEntry.imageUUID, g_orig_balls_uuid, sizeof(uEntry.imageUUID));
                        }
                        uuidMainRemapped = true;
                    }
#endif
                    g_shadow_uuid_arr[outUuidCount++] = uEntry;
                }
                g_shadow_all_infos.uuidArrayCount = outUuidCount;
                g_shadow_all_infos.uuidArray = g_shadow_uuid_arr;
            }
        }

        dyldInfo->all_image_info_addr = static_cast<mach_vm_address_t>(
            reinterpret_cast<uintptr_t>(&g_shadow_all_infos));
        dyldInfo->all_image_info_size = static_cast<mach_vm_size_t>(copySz);
        didRewrite = true;
    }
    os_unfair_lock_unlock(&g_shadow_dyld_lock);

    if (didRewrite) {
        ac_probe_log("task_info dyld info=%u->%u uuid=%lu->%lu",
                     total, outCount, (unsigned long)uuidTotal, (unsigned long)outUuidCount);
#if ENABLE_SDK_DIAG
        int se = errno;
        static std::atomic<uint32_t> s_task_dyld_hits{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_task_dyld_hits, &h)) {
            compat_guard::sdk_diag_logf("hook_task_info",
                                         "hit=%u info=%u->%u uuid=%lu->%lu uuid_main_remap=%d",
                                         h, total, outCount,
                                         (unsigned long)uuidTotal, (unsigned long)outUuidCount,
                                         uuidMainRemapped ? 1 : 0);
        }
        errno = se;
#else
        (void)uuidMainRemapped;
#endif
    }
    return kr;
}

static int hooked_dladdr(const void* addr, Dl_info* info) {
    const char* remapCls = nullptr;
    const char* remapSel = nullptr;
    const void* lookupAddr = lookup_orig_imp_for_hook(addr, &remapCls, &remapSel);
    bool remappedImp = (lookupAddr != nullptr);
    if (!lookupAddr) lookupAddr = addr;
#if ENABLE_MAIN_HEADER_COMPAT
    if (g_orig_balls_mh && g_real_main_mh && lookupAddr) {
        uintptr_t a = (uintptr_t)lookupAddr;
        uintptr_t base = (uintptr_t)g_orig_balls_mh;
        size_t origLen = g_orig_balls_map_len ? g_orig_balls_map_len : kOrigBallsBin_len;
        if (a >= base && a < base + origLen) {
            int r = orig_dladdr ? orig_dladdr(g_real_main_mh, info) : 0;
            if (r != 0 && info) {
                info->dli_fbase = (void*)g_orig_balls_mh;
            }
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_dl_origmh{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_dl_origmh, &h)) {
                int se = errno;
                compat_guard::sdk_diag_logf("hook_dladdr", "case=orig_mh hit=%u ret=%d remap=%d fname=%s",
                                             h, r, remappedImp ? 1 : 0,
                                             (r && info && info->dli_fname) ? compat_guard::sdk_diag_basename(info->dli_fname) : "-");
                errno = se;
            }
#endif
            return r;
        }
    }
#endif
    int r = orig_dladdr ? orig_dladdr(lookupAddr, info) : 0;
    if (r == 0) {
        if (info) memset(info, 0, sizeof(*info));
    } else if (info) {
        if ((g_self_mh && info->dli_fbase == g_self_mh) ||
            (info->dli_fname && is_hidden_bundle_item(info->dli_fname))) {
            memset(info, 0, sizeof(*info));
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_dl_hide{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_dl_hide, &h)) {
                int se = errno;
                compat_guard::sdk_diag_logf("hook_dladdr", "case=hide_self hit=%u addr=%p ret=0", h, addr);
                errno = se;
            }
#endif
            return 0;
        }
#if ENABLE_MAIN_HEADER_COMPAT
        if (g_orig_balls_mh && g_real_main_mh && lookupAddr &&
            info->dli_fbase == g_real_main_mh) {
            uintptr_t a = reinterpret_cast<uintptr_t>(lookupAddr);
            uintptr_t realBase = reinterpret_cast<uintptr_t>(g_real_main_mh);
            uintptr_t realEnd = (g_real_main_img_end > realBase) ? g_real_main_img_end
                              : ((g_real_main_text_end > realBase) ? g_real_main_text_end : (realBase + 1));
            if (a >= realBase && a < realEnd) {
                info->dli_fbase = (void*)g_orig_balls_mh;
                size_t origLen = g_orig_balls_map_len ? g_orig_balls_map_len : kOrigBallsBin_len;
                uintptr_t saddr = reinterpret_cast<uintptr_t>(info->dli_saddr);
                if (saddr >= realBase && saddr < realEnd && (saddr - realBase) < origLen) {
                    info->dli_saddr = reinterpret_cast<void*>(
                        reinterpret_cast<uintptr_t>(g_orig_balls_mh) + (saddr - realBase));
                }
            }
        }
#endif
    }
#if ENABLE_SDK_DIAG
    if (remappedImp) {
        static std::atomic<uint32_t> s_dl_remap{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_dl_remap, &h)) {
            int se = errno;
            compat_guard::sdk_diag_logf("hook_dladdr", "case=remap hit=%u ret=%d cls=%s sel=%s fname=%s",
                                         h, r,
                                         remapCls ? remapCls : "-",
                                         remapSel ? remapSel : "-",
                                         (r && info && info->dli_fname) ? compat_guard::sdk_diag_basename(info->dli_fname) : "-");
            errno = se;
        }
    } else {
        static std::atomic<uint32_t> s_dl_pass{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_dl_pass, &h)) {
            int se = errno;
            compat_guard::sdk_diag_logf("hook_dladdr", "case=pass hit=%u ret=%d fname=%s",
                                         h, r, (r && info && info->dli_fname) ? compat_guard::sdk_diag_basename(info->dli_fname) : "-");
            errno = se;
        }
    }
#endif
    return r;
}

static bool is_hidden_dlsym_symbol(const char* sym) {
    if (!sym || !sym[0]) return false;
    static const char* const kBlocked[] = {
        "libbob_plugin", "bob_compat", "MSHookFunction", "MSFindSymbol",
        "MSGetImageByName", "SubGetImageByName", "DobbyHook",
        "frida_", "cycript", "ellekit", "substitute_", nullptr
    };
    for (int i = 0; kBlocked[i]; i++) {
        if (strcasestr(sym, kBlocked[i]) != nullptr) return true;
    }
    return false;
}

static void* hooked_dlsym(void* handle, const char* symbol) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    if (guard.first && symbol && is_hidden_dlsym_symbol(symbol)) {
        ac_probe_log("dlsym hide %s", symbol);
#if ENABLE_SDK_DIAG
        static std::atomic<uint32_t> s_ds_blk{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_ds_blk, &h)) {
            int se = errno;
            compat_guard::sdk_diag_logf("hook_dlsym", "case=blocked hit=%u sym=%s ret=NULL", h, symbol);
            errno = se;
        }
#endif
        return nullptr;
    }
    void* res = orig_dlsym ? orig_dlsym(handle, symbol) : nullptr;
    if (res && guard.first) {
        if (const void* orig = lookup_orig_imp_for_hook(res)) {
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_ds_remap{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_ds_remap, &h)) {
                int se = errno;
                compat_guard::sdk_diag_logf("hook_dlsym", "case=remap hit=%u sym=%s ret=%p", h, symbol ? symbol : "?", orig);
                errno = se;
            }
#endif
            return const_cast<void*>(orig);
        }
        if (caller_is_self_plugin(res)) {
            ac_probe_log("dlsym hide self %s", symbol ? symbol : "?");
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_ds_self{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_ds_self, &h)) {
                int se = errno;
                compat_guard::sdk_diag_logf("hook_dlsym", "case=hide_self hit=%u sym=%s ret=NULL", h, symbol ? symbol : "?");
                errno = se;
            }
#endif
            return nullptr;
        }
    }
#if ENABLE_SDK_DIAG
    if (guard.first && symbol) {
        static std::atomic<uint32_t> s_ds_pass{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_ds_pass, &h)) {
            int se = errno;
            compat_guard::sdk_diag_logf("hook_dlsym", "case=pass hit=%u sym=%s nonnull=%d", h, symbol, res ? 1 : 0);
            errno = se;
        }
    }
#endif
    return res;
}

#if ENABLE_VM_REGION_HOOK
static kern_return_t (*orig_vm_region_64)(vm_map_t, vm_address_t*, vm_size_t*, vm_region_flavor_t,
                                          vm_region_info_t, mach_msg_type_number_t*, mach_port_t*) = nullptr;
static kern_return_t (*orig_vm_region_recurse_64)(vm_map_t, vm_address_t*, vm_size_t*, uint32_t*,
                                                  vm_region_recurse_info_t, mach_msg_type_number_t*) = nullptr;
static kern_return_t (*orig_mach_vm_region)(vm_map_t, mach_vm_address_t*, mach_vm_size_t*, vm_region_flavor_t,
                                            vm_region_info_t, mach_msg_type_number_t*, mach_port_t*) = nullptr;
static kern_return_t (*orig_mach_vm_region_recurse)(vm_map_t, mach_vm_address_t*, mach_vm_size_t*, uint32_t*,
                                                    vm_region_recurse_info_t, mach_msg_type_number_t*) = nullptr;

static kern_return_t hooked_vm_region_64(vm_map_t target_task, vm_address_t* address, vm_size_t* size,
                                         vm_region_flavor_t flavor, vm_region_info_t info,
                                         mach_msg_type_number_t* infoCnt, mach_port_t* object_name) {
    if (!orig_vm_region_64) return KERN_FAILURE;
    static thread_local uint64_t t_last_vm64_next = 0;
    mach_msg_type_number_t origCnt = infoCnt ? *infoCnt : 0;
    uint64_t inAddr = address ? static_cast<uint64_t>(*address) : 0;
    const void* retAddr = __builtin_return_address(0);
    if (target_task == mach_task_self() && address && size && g_self_vm_seg_count > 0 &&
        addr_in_self_vm(inAddr)) {
        bool isSeqCont = (t_last_vm64_next != 0 && inAddr == t_last_vm64_next &&
                          !is_uf_vm_probe_caller(retAddr));
        if (!isSeqCont && (is_uf_vm_probe_caller(retAddr) || flavor == VM_REGION_BASIC_INFO_64)) {
            *size = 0;
            if (info && infoCnt && *infoCnt > 0) {
                mach_msg_type_number_t zc = (*infoCnt < 64u) ? *infoCnt : 64u;
                memset(info, 0, static_cast<size_t>(zc) * sizeof(int));
            }
            if (object_name) *object_name = MACH_PORT_NULL;
            t_last_vm64_next = 0;
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_vm64_deny{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_vm64_deny, &h)) {
                int se = errno;
                uintptr_t ufBase = cached_uf_base();
                uintptr_t ra = reinterpret_cast<uintptr_t>(retAddr);
                bool inUf = (ufBase != 0 && ra >= ufBase && (ra - ufBase) < 0x10000000ULL);
                uint64_t callerOff = inUf ? static_cast<uint64_t>(ra - ufBase) : static_cast<uint64_t>(ra);
                compat_guard::sdk_diag_logf("hook_vm64", "case=probe_deny hit=%u flavor=%d in=0x%llx caller=0x%llx uf=%d",
                                             h, (int)flavor, (unsigned long long)inAddr,
                                             (unsigned long long)callerOff, inUf ? 1 : 0);
                errno = se;
            }
#endif
            return KERN_INVALID_ADDRESS;
        }
    }
    int skipped = 0;
    for (int hop = 0; hop < 16; hop++) {
        if (infoCnt) *infoCnt = origCnt;
        kern_return_t kr = orig_vm_region_64(target_task, address, size, flavor, info, infoCnt, object_name);
        if (kr != KERN_SUCCESS || target_task != mach_task_self() || !address || !size || g_self_vm_seg_count <= 0) {
            if (kr == KERN_SUCCESS && target_task == mach_task_self() && address && size) {
                t_last_vm64_next = static_cast<uint64_t>(*address) + static_cast<uint64_t>(*size);
            } else {
                t_last_vm64_next = 0;
            }
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_vm64_hits{0};
            static std::atomic<uint32_t> s_vm64_skip_hits{0};
            uint32_t h = 0;
            bool doLog = false;
            if (skipped > 0) {
                doLog = compat_guard::sdk_diag_should_sample(s_vm64_skip_hits, &h);
            } else {
                doLog = compat_guard::sdk_diag_should_sample(s_vm64_hits, &h);
            }
            if (doLog) {
                int se = errno;
                if (skipped > 0 && h <= 5u) {
                    uintptr_t ufBase = cached_uf_base();
                    uintptr_t ra = reinterpret_cast<uintptr_t>(retAddr);
                    bool inUf = (ufBase != 0 && ra >= ufBase && (ra - ufBase) < 0x10000000ULL);
                    uint64_t callerOff = inUf ? static_cast<uint64_t>(ra - ufBase) : static_cast<uint64_t>(ra);
                    uint64_t outAddr = address ? static_cast<uint64_t>(*address) : 0;
                    compat_guard::sdk_diag_logf("hook_vm64", "hit=%u kr=%d flavor=%d skipped=%d in=0x%llx out=0x%llx caller=0x%llx uf=%d",
                                                 h, (int)kr, (int)flavor, skipped,
                                                 (unsigned long long)inAddr, (unsigned long long)outAddr,
                                                 (unsigned long long)callerOff, inUf ? 1 : 0);
                } else {
                    compat_guard::sdk_diag_logf("hook_vm64", "hit=%u kr=%d flavor=%d skipped=%d",
                                                 h, (int)kr, (int)flavor, skipped);
                }
                errno = se;
            }
#endif
            return kr;
        }
        uint64_t nextAddr = 0;
        if (!range_overlaps_self_vm(static_cast<uint64_t>(*address), static_cast<uint64_t>(*size), &nextAddr)) {
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_vm64_ok{0};
            static std::atomic<uint32_t> s_vm64_skip_ok{0};
            uint32_t h = 0;
            bool doLog = false;
            if (skipped > 0) {
                doLog = compat_guard::sdk_diag_should_sample(s_vm64_skip_ok, &h);
            } else {
                doLog = compat_guard::sdk_diag_should_sample(s_vm64_ok, &h);
            }
            if (doLog) {
                int se = errno;
                if (skipped > 0 && h <= 5u) {
                    uintptr_t ufBase = cached_uf_base();
                    uintptr_t ra = reinterpret_cast<uintptr_t>(retAddr);
                    bool inUf = (ufBase != 0 && ra >= ufBase && (ra - ufBase) < 0x10000000ULL);
                    uint64_t callerOff = inUf ? static_cast<uint64_t>(ra - ufBase) : static_cast<uint64_t>(ra);
                    uint64_t outAddr = address ? static_cast<uint64_t>(*address) : 0;
                    compat_guard::sdk_diag_logf("hook_vm64", "hit=%u kr=0 flavor=%d skipped=%d in=0x%llx out=0x%llx caller=0x%llx uf=%d",
                                                 h, (int)flavor, skipped,
                                                 (unsigned long long)inAddr, (unsigned long long)outAddr,
                                                 (unsigned long long)callerOff, inUf ? 1 : 0);
                } else {
                    compat_guard::sdk_diag_logf("hook_vm64", "hit=%u kr=0 flavor=%d skipped=%d",
                                                 h, (int)flavor, skipped);
                }
                errno = se;
            }
#endif
            t_last_vm64_next = static_cast<uint64_t>(*address) + static_cast<uint64_t>(*size);
            return kr;
        }
        skipped++;
        if (object_name && *object_name != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), *object_name);
            *object_name = MACH_PORT_NULL;
        }
        uint64_t curAddr = static_cast<uint64_t>(*address);
        uint64_t curSize = static_cast<uint64_t>(*size);
        if (nextAddr <= curAddr) {
            uint64_t fallback = curAddr + curSize;
            if (fallback <= curAddr) {
                t_last_vm64_next = 0;
                return KERN_INVALID_ADDRESS;
            }
            nextAddr = fallback;
        }
        *address = static_cast<vm_address_t>(nextAddr);
    }
    if (infoCnt) *infoCnt = origCnt;
    kern_return_t kr = orig_vm_region_64(target_task, address, size, flavor, info, infoCnt, object_name);
    if (kr == KERN_SUCCESS && target_task == mach_task_self() && address && size && g_self_vm_seg_count > 0) {
        uint64_t nextAddr = 0;
        if (range_overlaps_self_vm(static_cast<uint64_t>(*address), static_cast<uint64_t>(*size), &nextAddr)) {
            if (object_name && *object_name != MACH_PORT_NULL) {
                mach_port_deallocate(mach_task_self(), *object_name);
                *object_name = MACH_PORT_NULL;
            }
            uint64_t curAddr = static_cast<uint64_t>(*address);
            uint64_t curSize = static_cast<uint64_t>(*size);
            if (nextAddr <= curAddr) {
                uint64_t fallback = curAddr + curSize;
                if (fallback <= curAddr) {
                    t_last_vm64_next = 0;
                    return KERN_INVALID_ADDRESS;
                }
                nextAddr = fallback;
            }
            *address = static_cast<vm_address_t>(nextAddr);
            *size = 0;
            t_last_vm64_next = 0;
            return KERN_INVALID_ADDRESS;
        }
    }
    if (kr == KERN_SUCCESS && target_task == mach_task_self() && address && size) {
        t_last_vm64_next = static_cast<uint64_t>(*address) + static_cast<uint64_t>(*size);
    } else {
        t_last_vm64_next = 0;
    }
    return kr;
}

static kern_return_t hooked_vm_region_recurse_64(vm_map_t target_task, vm_address_t* address, vm_size_t* size,
                                                 uint32_t* depth, vm_region_recurse_info_t info,
                                                 mach_msg_type_number_t* infoCnt) {
    if (!orig_vm_region_recurse_64) return KERN_FAILURE;
    mach_msg_type_number_t origCnt = infoCnt ? *infoCnt : 0;
    uint32_t origDepth = depth ? *depth : 0;
    int skipped = 0;
    for (int hop = 0; hop < 16; hop++) {
        if (infoCnt) *infoCnt = origCnt;
        if (depth) *depth = origDepth;
        kern_return_t kr = orig_vm_region_recurse_64(target_task, address, size, depth, info, infoCnt);
        if (kr != KERN_SUCCESS || target_task != mach_task_self() || !address || !size || g_self_vm_seg_count <= 0) {
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_vmr64_hits{0};
            uint32_t h = 0;
            if (skipped > 0 || compat_guard::sdk_diag_should_sample(s_vmr64_hits, &h)) {
                int se = errno;
                compat_guard::sdk_diag_logf("hook_vmrec64", "hit=%u kr=%d depth=%u skipped=%d",
                                             h ? h : s_vmr64_hits.load(std::memory_order_relaxed), (int)kr,
                                             depth ? *depth : 0u, skipped);
                errno = se;
            }
#endif
            return kr;
        }
        uint64_t nextAddr = 0;
        if (!range_overlaps_self_vm(static_cast<uint64_t>(*address), static_cast<uint64_t>(*size), &nextAddr)) {
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_vmr64_ok{0};
            uint32_t h = 0;
            if (skipped > 0 || compat_guard::sdk_diag_should_sample(s_vmr64_ok, &h)) {
                int se = errno;
                compat_guard::sdk_diag_logf("hook_vmrec64", "hit=%u kr=0 depth=%u skipped=%d",
                                             h ? h : s_vmr64_ok.load(std::memory_order_relaxed),
                                             depth ? *depth : 0u, skipped);
                errno = se;
            }
#endif
            return kr;
        }
        skipped++;
        uint64_t curAddr = static_cast<uint64_t>(*address);
        uint64_t curSize = static_cast<uint64_t>(*size);
        if (nextAddr <= curAddr) {
            uint64_t fallback = curAddr + curSize;
            if (fallback <= curAddr) return KERN_INVALID_ADDRESS;
            nextAddr = fallback;
        }
        *address = static_cast<vm_address_t>(nextAddr);
    }
    if (infoCnt) *infoCnt = origCnt;
    if (depth) *depth = origDepth;
    kern_return_t kr = orig_vm_region_recurse_64(target_task, address, size, depth, info, infoCnt);
    if (kr == KERN_SUCCESS && target_task == mach_task_self() && address && size && g_self_vm_seg_count > 0) {
        uint64_t nextAddr = 0;
        if (range_overlaps_self_vm(static_cast<uint64_t>(*address), static_cast<uint64_t>(*size), &nextAddr)) {
            uint64_t curAddr = static_cast<uint64_t>(*address);
            uint64_t curSize = static_cast<uint64_t>(*size);
            if (nextAddr <= curAddr) {
                uint64_t fallback = curAddr + curSize;
                if (fallback <= curAddr) return KERN_INVALID_ADDRESS;
                nextAddr = fallback;
            }
            *address = static_cast<vm_address_t>(nextAddr);
            *size = 0;
        }
    }
    return kr;
}

static kern_return_t hooked_mach_vm_region(vm_map_t target_task, mach_vm_address_t* address, mach_vm_size_t* size,
                                           vm_region_flavor_t flavor, vm_region_info_t info,
                                           mach_msg_type_number_t* infoCnt, mach_port_t* object_name) {
    if (!orig_mach_vm_region) return KERN_FAILURE;
    mach_msg_type_number_t origCnt = infoCnt ? *infoCnt : 0;
    for (int hop = 0; hop < 16; hop++) {
        if (infoCnt) *infoCnt = origCnt;
        kern_return_t kr = orig_mach_vm_region(target_task, address, size, flavor, info, infoCnt, object_name);
        if (kr != KERN_SUCCESS || target_task != mach_task_self() || !address || !size || g_self_vm_seg_count <= 0) {
            return kr;
        }
        uint64_t nextAddr = 0;
        if (!range_overlaps_self_vm(static_cast<uint64_t>(*address), static_cast<uint64_t>(*size), &nextAddr)) {
            return kr;
        }
        if (object_name && *object_name != MACH_PORT_NULL) {
            mach_port_deallocate(mach_task_self(), *object_name);
            *object_name = MACH_PORT_NULL;
        }
        uint64_t curAddr = static_cast<uint64_t>(*address);
        uint64_t curSize = static_cast<uint64_t>(*size);
        if (nextAddr <= curAddr) {
            uint64_t fallback = curAddr + curSize;
            if (fallback <= curAddr) return KERN_INVALID_ADDRESS;
            nextAddr = fallback;
        }
        *address = static_cast<mach_vm_address_t>(nextAddr);
    }
    if (infoCnt) *infoCnt = origCnt;
    kern_return_t kr = orig_mach_vm_region(target_task, address, size, flavor, info, infoCnt, object_name);
    if (kr == KERN_SUCCESS && target_task == mach_task_self() && address && size && g_self_vm_seg_count > 0) {
        uint64_t nextAddr = 0;
        if (range_overlaps_self_vm(static_cast<uint64_t>(*address), static_cast<uint64_t>(*size), &nextAddr)) {
            if (object_name && *object_name != MACH_PORT_NULL) {
                mach_port_deallocate(mach_task_self(), *object_name);
                *object_name = MACH_PORT_NULL;
            }
            uint64_t curAddr = static_cast<uint64_t>(*address);
            uint64_t curSize = static_cast<uint64_t>(*size);
            if (nextAddr <= curAddr) {
                uint64_t fallback = curAddr + curSize;
                if (fallback <= curAddr) return KERN_INVALID_ADDRESS;
                nextAddr = fallback;
            }
            *address = static_cast<mach_vm_address_t>(nextAddr);
            *size = 0;
        }
    }
    return kr;
}

static kern_return_t hooked_mach_vm_region_recurse(vm_map_t target_task, mach_vm_address_t* address, mach_vm_size_t* size,
                                                   uint32_t* depth, vm_region_recurse_info_t info,
                                                   mach_msg_type_number_t* infoCnt) {
    if (!orig_mach_vm_region_recurse) return KERN_FAILURE;
    mach_msg_type_number_t origCnt = infoCnt ? *infoCnt : 0;
    uint32_t origDepth = depth ? *depth : 0;
    for (int hop = 0; hop < 16; hop++) {
        if (infoCnt) *infoCnt = origCnt;
        if (depth) *depth = origDepth;
        kern_return_t kr = orig_mach_vm_region_recurse(target_task, address, size, depth, info, infoCnt);
        if (kr != KERN_SUCCESS || target_task != mach_task_self() || !address || !size || g_self_vm_seg_count <= 0) {
            return kr;
        }
        uint64_t nextAddr = 0;
        if (!range_overlaps_self_vm(static_cast<uint64_t>(*address), static_cast<uint64_t>(*size), &nextAddr)) {
            return kr;
        }
        uint64_t curAddr = static_cast<uint64_t>(*address);
        uint64_t curSize = static_cast<uint64_t>(*size);
        if (nextAddr <= curAddr) {
            uint64_t fallback = curAddr + curSize;
            if (fallback <= curAddr) return KERN_INVALID_ADDRESS;
            nextAddr = fallback;
        }
        *address = static_cast<mach_vm_address_t>(nextAddr);
    }
    if (infoCnt) *infoCnt = origCnt;
    if (depth) *depth = origDepth;
    kern_return_t kr = orig_mach_vm_region_recurse(target_task, address, size, depth, info, infoCnt);
    if (kr == KERN_SUCCESS && target_task == mach_task_self() && address && size && g_self_vm_seg_count > 0) {
        uint64_t nextAddr = 0;
        if (range_overlaps_self_vm(static_cast<uint64_t>(*address), static_cast<uint64_t>(*size), &nextAddr)) {
            uint64_t curAddr = static_cast<uint64_t>(*address);
            uint64_t curSize = static_cast<uint64_t>(*size);
            if (nextAddr <= curAddr) {
                uint64_t fallback = curAddr + curSize;
                if (fallback <= curAddr) return KERN_INVALID_ADDRESS;
                nextAddr = fallback;
            }
            *address = static_cast<mach_vm_address_t>(nextAddr);
            *size = 0;
        }
    }
    return kr;
}
#endif // ENABLE_VM_REGION_HOOK

#if ENABLE_SIG_ENT_COMPAT
static constexpr uint32_t kCsMagicSuperBlob           = 0xfade0cc0u;
static constexpr uint32_t kCsMagicCodeDirectory       = 0xfade0c02u;
static constexpr uint32_t kCsMagicEmbeddedEnt         = 0xfade7171u;
static constexpr uint32_t kCsMagicBlobWrapper         = 0xfade0b01u;
static constexpr uint32_t kCsSlotCodeDirectory        = 0u;
static constexpr uint32_t kCsSlotAltCodeDirectory     = 0x1000u;
static constexpr uint32_t kCsSlotEntitlements         = 5u;
static constexpr uint8_t  kCsHashTypeSHA1             = 1u;
static constexpr uint8_t  kCsHashTypeSHA256           = 2u;
static constexpr uint8_t  kCsHashTypeSHA256Truncated  = 3u;

static constexpr unsigned int kCsOpsStatus            = 0u;
static constexpr unsigned int kCsOpsCdHash            = 5u;
static constexpr unsigned int kCsOpsEntitlementsBlob  = 7u;
static constexpr unsigned int kCsOpsIdentity          = 11u;
static constexpr unsigned int kCsOpsTeamId            = 14u;

static constexpr uint32_t kCsValid                    = 0x00000001u;
static constexpr uint32_t kCsAdhoc                    = 0x00000002u;
static constexpr uint32_t kCsGetTaskAllow             = 0x00000004u;
static constexpr uint32_t kCsDebugged                 = 0x10000000u;

static NSDictionary* g_orig_ent_dict = nil;
static uint8_t g_orig_cdhash[20] = {0};
static bool g_has_orig_cdhash = false;
static const uint8_t* g_orig_ent_blob = nullptr;
static size_t g_orig_ent_blob_len = 0;

static uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
}

static void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xffu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xffu);
    p[2] = static_cast<uint8_t>((v >> 8)  & 0xffu);
    p[3] = static_cast<uint8_t>(v & 0xffu);
}

static void init_sig_ent_compat(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSData* entData = [NSData dataWithBytes:kOrigEntPayload length:kOrigEntPayload_len];
        if (entData.length > 0) {
            id obj = [NSPropertyListSerialization propertyListWithData:entData
                                                               options:NSPropertyListImmutable
                                                                format:nullptr
                                                                 error:nil];
            if ([obj isKindOfClass:[NSDictionary class]]) {
                g_orig_ent_dict = (NSDictionary*)obj;
            }
        }

        if (kOrigBallsBin_len < sizeof(struct mach_header_64)) return;
        auto* mh = reinterpret_cast<const struct mach_header_64*>(kOrigBallsBin);
        if (mh->magic != MH_MAGIC_64) return;
        size_t cur = sizeof(struct mach_header_64);
        size_t end = cur + mh->sizeofcmds;
        if (end > kOrigBallsBin_len) end = kOrigBallsBin_len;
        uint32_t sigOff = 0, sigSize = 0;
        for (uint32_t i = 0; i < mh->ncmds && cur + sizeof(struct load_command) <= end; i++) {
            auto* lc = reinterpret_cast<const struct load_command*>(kOrigBallsBin + cur);
            if (lc->cmdsize == 0 || cur + lc->cmdsize > end) break;
            if (lc->cmd == LC_CODE_SIGNATURE && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
                auto* ldc = reinterpret_cast<const struct linkedit_data_command*>(kOrigBallsBin + cur);
                sigOff = ldc->dataoff;
                sigSize = ldc->datasize;
                break;
            }
            cur += lc->cmdsize;
        }
        if (sigOff == 0 || sigSize < 12 || static_cast<size_t>(sigOff) + sigSize > kOrigBallsBin_len) {
            return;
        }
        const uint8_t* sb = kOrigBallsBin + sigOff;
        if (read_be32(sb) != kCsMagicSuperBlob) return;
        uint32_t sbLen = read_be32(sb + 4);
        uint32_t count = read_be32(sb + 8);
        if (sbLen > sigSize) sbLen = sigSize;
        const uint8_t* primaryCd = nullptr;
        uint32_t primaryCdLen = 0;
        const uint8_t* altCd = nullptr;
        uint32_t altCdLen = 0;
        for (uint32_t i = 0; i < count && 12u + (i + 1u) * 8u <= sbLen; i++) {
            uint32_t slotType = read_be32(sb + 12u + i * 8u);
            uint32_t blobOff  = read_be32(sb + 12u + i * 8u + 4u);
            if (blobOff + 8u > sbLen) continue;
            const uint8_t* blob = sb + blobOff;
            uint32_t magic = read_be32(blob);
            uint32_t blen  = read_be32(blob + 4);
            if (blen < 8u || blobOff + blen > sbLen) continue;
            if (magic == kCsMagicCodeDirectory) {
                if (slotType == kCsSlotAltCodeDirectory && !altCd) {
                    altCd = blob;
                    altCdLen = blen;
                } else if (slotType == kCsSlotCodeDirectory && !primaryCd) {
                    primaryCd = blob;
                    primaryCdLen = blen;
                }
            } else if (slotType == kCsSlotEntitlements && magic == kCsMagicEmbeddedEnt) {
                g_orig_ent_blob = blob;
                g_orig_ent_blob_len = blen;
            }
        }
        const uint8_t* cdBlob = altCd ? altCd : primaryCd;
        uint32_t cdLen = altCd ? altCdLen : primaryCdLen;
        if (cdBlob && cdLen >= 38u) {
            uint8_t hashType = cdBlob[37];
            if (hashType == kCsHashTypeSHA256 || hashType == kCsHashTypeSHA256Truncated) {
                uint8_t digest[CC_SHA256_DIGEST_LENGTH];
                CC_SHA256(cdBlob, static_cast<CC_LONG>(cdLen), digest);
                memcpy(g_orig_cdhash, digest, sizeof(g_orig_cdhash));
                g_has_orig_cdhash = true;
            } else if (hashType == kCsHashTypeSHA1) {
                uint8_t digest[CC_SHA1_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                CC_SHA1(cdBlob, static_cast<CC_LONG>(cdLen), digest);
#pragma clang diagnostic pop
                memcpy(g_orig_cdhash, digest, sizeof(g_orig_cdhash));
                g_has_orig_cdhash = true;
            }
        }
    });
}

static CFTypeRef (*orig_SecTaskCopyValueForEntitlement)(void*, CFStringRef, CFErrorRef*) = nullptr;
static CFDictionaryRef (*orig_SecTaskCopyValuesForEntitlements)(void*, CFArrayRef, CFErrorRef*) = nullptr;
static CFStringRef (*orig_SecTaskCopySigningIdentifier)(void*, CFErrorRef*) = nullptr;
static int (*orig_csops)(pid_t, unsigned int, void*, size_t) = nullptr;
static int (*orig_csops_audittoken)(pid_t, unsigned int, void*, size_t, void*) = nullptr;

static CFTypeRef hooked_SecTaskCopyValueForEntitlement(void* task, CFStringRef entitlement, CFErrorRef* error) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
#if ENABLE_SDK_DIAG
    static std::atomic<uint32_t> s_st_val_hits{0};
    auto logSecTaskVal = [&](const char* mode, int found, id retObj) {
        uint32_t h = 0;
        if (!compat_guard::sdk_diag_should_sample_5_50(s_st_val_hits, &h)) return;
        int se = errno;
        char kbuf[96] = {0};
        char vbuf[96] = {0};
        if (entitlement) {
            NSString* ks = (__bridge NSString*)entitlement;
            if ([ks isKindOfClass:[NSString class]]) {
                compat_guard::sdk_diag_copy_nsstring_utf8(ks, 80, kbuf, sizeof(kbuf));
            } else {
                strlcpy(kbuf, "(non-str)", sizeof(kbuf));
            }
        } else {
            strlcpy(kbuf, "(null)", sizeof(kbuf));
        }
        compat_guard::sdk_diag_format_compact_val(retObj, vbuf, sizeof(vbuf));
        compat_guard::sdk_diag_logf("hook_sectask_val", "hit=%u mode=%s key=%s found=%d ret=%s",
                                     h, mode, kbuf[0] ? kbuf : "?", found, vbuf[0] ? vbuf : "nil");
        errno = se;
    };
#endif
    if (guard.first && g_orig_ent_dict) {
        if (error) *error = nullptr;
        if (!entitlement) {
#if ENABLE_SDK_DIAG
            logSecTaskVal("whitelist_null", 0, nil);
#endif
            return nullptr;
        }
        NSString* key = (__bridge NSString*)entitlement;
        id val = g_orig_ent_dict[key];
#if ENABLE_SDK_DIAG
        logSecTaskVal("whitelist", val ? 1 : 0, val);
#endif
        return val ? CFRetain((__bridge CFTypeRef)val) : nullptr;
    }
    if (guard.first && entitlement) {
        NSString* key = (__bridge NSString*)entitlement;
        if ([key isEqualToString:@"get-task-allow"] ||
            [key isEqualToString:@"com.apple.security.get-task-allow"]) {
            if (error) *error = nullptr;
#if ENABLE_SDK_DIAG
            logSecTaskVal("strip_gta", 0, nil);
#endif
            return nullptr;
        }
    }
    CFTypeRef res = orig_SecTaskCopyValueForEntitlement
        ? orig_SecTaskCopyValueForEntitlement(task, entitlement, error)
        : nullptr;
#if ENABLE_SDK_DIAG
    if (guard.first) {
        logSecTaskVal("pass", res ? 1 : 0, res ? (__bridge id)res : nil);
    }
#endif
    return res;
}

static CFDictionaryRef hooked_SecTaskCopyValuesForEntitlements(void* task, CFArrayRef entitlements, CFErrorRef* error) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
#if ENABLE_SDK_DIAG
    static std::atomic<uint32_t> s_st_vals_hits{0};
    auto logSecTaskVals = [&](const char* mode, unsigned long reqCnt, NSDictionary* outDict) {
        uint32_t h = 0;
        if (!compat_guard::sdk_diag_should_sample_5_50(s_st_vals_hits, &h)) return;
        int se = errno;
        char reqBuf[192] = {0};
        char retBuf[256] = {0};
        if (!entitlements) {
            strlcpy(reqBuf, "(all)", sizeof(reqBuf));
        } else {
            NSArray* reqKeys = (__bridge NSArray*)entitlements;
            size_t rpos = 0;
            NSUInteger shown = 0;
            for (id k in reqKeys) {
                if (shown >= 8 || rpos + 16 >= sizeof(reqBuf)) {
                    if (reqKeys.count > shown) {
                        compat_guard::sdk_diag_append_raw(reqBuf, sizeof(reqBuf), &rpos, ",...");
                    }
                    break;
                }
                if (shown > 0) compat_guard::sdk_diag_append_raw(reqBuf, sizeof(reqBuf), &rpos, ",");
                char ktmp[64] = {0};
                if ([k isKindOfClass:[NSString class]]) {
                    compat_guard::sdk_diag_copy_nsstring_utf8((NSString*)k, 48, ktmp, sizeof(ktmp));
                } else {
                    strlcpy(ktmp, "(non-str)", sizeof(ktmp));
                }
                compat_guard::sdk_diag_append_raw(reqBuf, sizeof(reqBuf), &rpos, ktmp);
                ++shown;
            }
        }
        if (outDict && outDict.count > 0) {
            size_t opos = 0;
            NSUInteger shown = 0;
            for (id k in outDict) {
                if (shown >= 6 || opos + 24 >= sizeof(retBuf)) {
                    if (outDict.count > shown) {
                        compat_guard::sdk_diag_append_raw(retBuf, sizeof(retBuf), &opos, ",...");
                    }
                    break;
                }
                if (shown > 0) compat_guard::sdk_diag_append_raw(retBuf, sizeof(retBuf), &opos, ",");
                char ktmp[64] = {0};
                char vtmp[64] = {0};
                if ([k isKindOfClass:[NSString class]]) {
                    compat_guard::sdk_diag_copy_nsstring_utf8((NSString*)k, 48, ktmp, sizeof(ktmp));
                } else {
                    strlcpy(ktmp, "?", sizeof(ktmp));
                }
                compat_guard::sdk_diag_format_compact_val([outDict objectForKey:k], vtmp, sizeof(vtmp));
                compat_guard::sdk_diag_append_raw(retBuf, sizeof(retBuf), &opos, ktmp);
                compat_guard::sdk_diag_append_raw(retBuf, sizeof(retBuf), &opos, "=");
                compat_guard::sdk_diag_append_raw(retBuf, sizeof(retBuf), &opos, vtmp);
                ++shown;
            }
        }
        compat_guard::sdk_diag_logf("hook_sectask_vals",
                                     "hit=%u mode=%s req=%lu keys=[%s] ret=%lu vals={%s}",
                                     h, mode, reqCnt, reqBuf,
                                     (unsigned long)(outDict ? outDict.count : 0), retBuf);
        errno = se;
    };
#endif
    if (guard.first && g_orig_ent_dict) {
        if (error) *error = nullptr;
        NSMutableDictionary* md = [NSMutableDictionary dictionary];
        unsigned long reqCnt = 0;
        if (entitlements) {
            NSArray* reqKeys = (__bridge NSArray*)entitlements;
            reqCnt = (unsigned long)reqKeys.count;
            for (id k in reqKeys) {
                if ([k isKindOfClass:[NSString class]]) {
                    id val = g_orig_ent_dict[k];
                    if (val) md[k] = val;
                }
            }
        } else {
            [md addEntriesFromDictionary:g_orig_ent_dict];
        }
#if ENABLE_SDK_DIAG
        logSecTaskVals("whitelist", reqCnt, md);
#else
        (void)reqCnt;
#endif
        return (CFDictionaryRef)CFBridgingRetain([md copy]);
    }
    CFDictionaryRef orig = orig_SecTaskCopyValuesForEntitlements
        ? orig_SecTaskCopyValuesForEntitlements(task, entitlements, error)
        : nullptr;
    if (!guard.first) return orig;
    NSMutableDictionary* md = orig
        ? [(__bridge_transfer NSDictionary*)orig mutableCopy]
        : [NSMutableDictionary dictionary];
    [md removeObjectForKey:@"get-task-allow"];
    [md removeObjectForKey:@"com.apple.security.get-task-allow"];
#if ENABLE_SDK_DIAG
    unsigned long reqCntPass = entitlements ? (unsigned long)((__bridge NSArray*)entitlements).count : 0UL;
    logSecTaskVals("pass_strip", reqCntPass, md);
#endif
    return (CFDictionaryRef)CFBridgingRetain([md copy]);
}

static CFStringRef hooked_SecTaskCopySigningIdentifier(void* task, CFErrorRef* error) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    if (guard.first && g_orig_bundle_id.length > 0) {
        if (error) *error = nullptr;
#if ENABLE_SDK_DIAG
        static std::atomic<uint32_t> s_st_sid{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_st_sid, &h)) {
            int se = errno;
            compat_guard::sdk_diag_logf("hook_sectask_id", "hit=%u mode=spoof id=%s",
                                         h, g_orig_bundle_id.UTF8String ? g_orig_bundle_id.UTF8String : "?");
            errno = se;
        }
#endif
        return (CFStringRef)CFBridgingRetain([g_orig_bundle_id copy]);
    }
    CFStringRef res = orig_SecTaskCopySigningIdentifier
        ? orig_SecTaskCopySigningIdentifier(task, error)
        : nullptr;
#if ENABLE_SDK_DIAG
    if (guard.first) {
        static std::atomic<uint32_t> s_st_sid_p{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_st_sid_p, &h)) {
            int se = errno;
            compat_guard::sdk_diag_logf("hook_sectask_id", "hit=%u mode=pass nonnull=%d", h, res ? 1 : 0);
            errno = se;
        }
    }
#endif
    return res;
}

static int csops_write_string_blob(uint32_t magic, const char* str, void* useraddr, size_t usersize) {
    if (!useraddr || usersize < 8) { errno = EINVAL; return -1; }
    size_t slen = strlen(str);
    size_t total = 8 + slen + 1;
    uint8_t* out = static_cast<uint8_t*>(useraddr);
    write_be32(out, magic);
    write_be32(out + 4, static_cast<uint32_t>(total));
    if (usersize < total) {
        errno = ERANGE;
        return -1;
    }
    memcpy(out + 8, str, slen + 1);
    return 0;
}

static int handle_csops_common(bool isSelf, unsigned int ops, void* useraddr, size_t usersize,
                               int origRet, bool* outHandled) {
    if (outHandled) *outHandled = false;
    if (!isSelf || !useraddr) return origRet;
    if (ops == kCsOpsStatus) {
        if (origRet == 0 && usersize >= sizeof(uint32_t)) {
            uint32_t flags = 0;
            memcpy(&flags, useraddr, sizeof(flags));
            flags &= ~(kCsGetTaskAllow | kCsDebugged | kCsAdhoc);
            flags |= kCsValid;
            memcpy(useraddr, &flags, sizeof(flags));
        }
        return origRet;
    }
    if (ops == kCsOpsCdHash && g_has_orig_cdhash) {
        if (outHandled) *outHandled = true;
        if (usersize < sizeof(g_orig_cdhash)) { errno = ERANGE; return -1; }
        memcpy(useraddr, g_orig_cdhash, sizeof(g_orig_cdhash));
        return 0;
    }
    if (ops == kCsOpsEntitlementsBlob && g_orig_ent_blob && g_orig_ent_blob_len >= 8) {
        if (outHandled) *outHandled = true;
        if (usersize < 8) { errno = EINVAL; return -1; }
        if (usersize < g_orig_ent_blob_len) {
            memcpy(useraddr, g_orig_ent_blob, 8);
            errno = ERANGE;
            return -1;
        }
        memcpy(useraddr, g_orig_ent_blob, g_orig_ent_blob_len);
        return 0;
    }
    if (ops == kCsOpsIdentity) {
        if (outHandled) *outHandled = true;
        const char* ident = g_orig_bundle_id.length > 0 ? g_orig_bundle_id.UTF8String : "com.juzi.balls";
        return csops_write_string_blob(kCsMagicBlobWrapper, ident, useraddr, usersize);
    }
    if (ops == kCsOpsTeamId) {
        if (outHandled) *outHandled = true;
        NSString* tid = [g_orig_ent_dict[@"com.apple.developer.team-identifier"] isKindOfClass:[NSString class]]
            ? (NSString*)g_orig_ent_dict[@"com.apple.developer.team-identifier"]
            : @"C3YZRVKWU5";
        return csops_write_string_blob(kCsMagicBlobWrapper, tid.UTF8String, useraddr, usersize);
    }
    return origRet;
}

static int hooked_csops(pid_t pid, unsigned int ops, void* useraddr, size_t usersize) {
    bool isSelf = (pid == 0 || pid == getpid());
#if ENABLE_SDK_DIAG
    static std::atomic<uint32_t> s_csops_hits{0};
    auto logCsops = [&](int handledFlag, int retVal, int errVal) {
        uint32_t h = 0;
        if (!compat_guard::sdk_diag_should_sample_5_50(s_csops_hits, &h)) return;
        char extra[32] = {0};
        if (ops == kCsOpsStatus && retVal == 0 && useraddr && usersize >= sizeof(uint32_t)) {
            uint32_t flags = 0;
            memcpy(&flags, useraddr, sizeof(flags));
            snprintf(extra, sizeof(extra), " flags=0x%x", flags);
        }
        compat_guard::sdk_diag_logf("hook_csops",
                                     "fn=csops hit=%u pid=%d op=%u(0x%x) handled=%d self=%d sz=%zu ret=%d errno=%d%s",
                                     h, (int)pid, ops, ops, handledFlag, isSelf ? 1 : 0, usersize, retVal, errVal, extra);
    };
#endif
    if (isSelf && (ops == kCsOpsCdHash || ops == kCsOpsEntitlementsBlob ||
                   ops == kCsOpsIdentity || ops == kCsOpsTeamId)) {
        int savedErrno = errno;
        errno = 0;
        bool handled = false;
        int ret = handle_csops_common(true, ops, useraddr, usersize, -1, &handled);
        if (handled) {
#if ENABLE_SDK_DIAG
            int outErrno = errno;
            logCsops(1, ret, outErrno);
            errno = outErrno;
#endif
            return ret;
        }
        errno = savedErrno;
    }
    int r = orig_csops ? orig_csops(pid, ops, useraddr, usersize) : -1;
    int res = handle_csops_common(isSelf, ops, useraddr, usersize, r, nullptr);
#if ENABLE_SDK_DIAG
    {
        int outErrno = errno;
        logCsops(0, res, outErrno);
        errno = outErrno;
    }
#endif
    return res;
}

static int hooked_csops_audittoken(pid_t pid, unsigned int ops, void* useraddr, size_t usersize, void* token) {
    bool isSelf = (pid == 0 || pid == getpid());
#if ENABLE_SDK_DIAG
    static std::atomic<uint32_t> s_csops_at_hits{0};
    auto logCsopsAt = [&](int handledFlag, int retVal, int errVal) {
        uint32_t h = 0;
        if (!compat_guard::sdk_diag_should_sample_5_50(s_csops_at_hits, &h)) return;
        char extra[32] = {0};
        if (ops == kCsOpsStatus && retVal == 0 && useraddr && usersize >= sizeof(uint32_t)) {
            uint32_t flags = 0;
            memcpy(&flags, useraddr, sizeof(flags));
            snprintf(extra, sizeof(extra), " flags=0x%x", flags);
        }
        compat_guard::sdk_diag_logf("hook_csops",
                                     "fn=csops_audittoken hit=%u pid=%d op=%u(0x%x) handled=%d self=%d sz=%zu ret=%d errno=%d%s",
                                     h, (int)pid, ops, ops, handledFlag, isSelf ? 1 : 0, usersize, retVal, errVal, extra);
    };
#endif
    if (isSelf && (ops == kCsOpsCdHash || ops == kCsOpsEntitlementsBlob ||
                   ops == kCsOpsIdentity || ops == kCsOpsTeamId)) {
        int savedErrno = errno;
        errno = 0;
        bool handled = false;
        int ret = handle_csops_common(true, ops, useraddr, usersize, -1, &handled);
        if (handled) {
#if ENABLE_SDK_DIAG
            int outErrno = errno;
            logCsopsAt(1, ret, outErrno);
            errno = outErrno;
#endif
            return ret;
        }
        errno = savedErrno;
    }
    int r = orig_csops_audittoken ? orig_csops_audittoken(pid, ops, useraddr, usersize, token) : -1;
    int res = handle_csops_common(isSelf, ops, useraddr, usersize, r, nullptr);
#if ENABLE_SDK_DIAG
    {
        int outErrno = errno;
        logCsopsAt(0, res, outErrno);
        errno = outErrno;
    }
#endif
    return res;
}
#endif // ENABLE_SIG_ENT_COMPAT

static int (*orig_sysctl)(int*, u_int, void*, size_t*, void*, size_t) = nullptr;
static int hooked_sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
#if ENABLE_SDK_DIAG
    compat_guard::g_diag_sysctl_total.fetch_add(1, std::memory_order_relaxed);
#endif
    int ret = orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
    // 对齐 Apple ARM64 kinfo_proc.kp_proc.p_flag（oldp + 0x20）清 P_TRACED (0x800)
    if (ret == 0 && name && namelen >= 3 && name[0] == CTL_KERN && name[1] == KERN_PROC &&
        oldp && oldlenp && *oldlenp >= 0x24) {
#if ENABLE_SDK_DIAG
        compat_guard::g_diag_sysctl_ptraced.fetch_add(1, std::memory_order_relaxed);
#endif
        uint32_t* p_flag = (uint32_t*)((uint8_t*)oldp + 0x20);
        *p_flag &= ~0x800u;
    }
    return ret;
}

static int (*orig_isatty)(int) = nullptr;
static int hooked_isatty(int fd) {
    if (fd == 1) return 0;
    return orig_isatty ? orig_isatty(fd) : 0;
}

static pid_t (*orig_getppid)(void) = nullptr;
static pid_t hooked_getppid(void) {
    return 1;
}

static int (*orig_ioctl)(int, unsigned long, ...) = nullptr;
static int hooked_ioctl(int fd, unsigned long req, ...) {
    va_list ap;
    va_start(ap, req);
    void* argp = va_arg(ap, void*);
    va_end(ap);

    if (fd == 1 && req == 0x40087468UL) {
        errno = ENOTTY;
        return -1;
    }
    return orig_ioctl ? orig_ioctl(fd, req, argp) : -1;
}

static char g_main_exec_path[PATH_MAX] = {0};
static char g_balls_shadow[PATH_MAX] = {0};
static char g_info_plist_path[PATH_MAX] = {0};
static char g_info_shadow[PATH_MAX] = {0};
static char g_code_res_path[PATH_MAX] = {0};
static char g_cr_shadow[PATH_MAX] = {0};
static char g_uf_path[PATH_MAX] = {0};

static struct stat g_real_main_stat = {};
static bool g_has_real_main_stat = false;
static struct stat g_real_info_stat = {};
static bool g_has_real_info_stat = false;
static struct stat g_real_cr_stat = {};
static bool g_has_real_cr_stat = false;

static char g_bundle_cache_dir[PATH_MAX] = {0};
static NSData* g_raw_info_plist_data = nil;
static NSMutableArray<NSData*>* g_info_data_keepalive = nil;
static NSData* g_sanitized_info_data = nil;
static const uint8_t* g_sanitized_info_bytes = nullptr;
static size_t g_sanitized_info_len = 0;

static os_unfair_lock g_cr_cache_lock = OS_UNFAIR_LOCK_INIT;
static NSData* g_raw_cr_plist_data = nil;
static NSMutableArray<NSData*>* g_cr_data_keepalive = nil;
static NSData* g_sanitized_cr_data = nil;
static const uint8_t* g_sanitized_cr_bytes = nullptr;
static size_t g_sanitized_cr_len = 0;
static uint8_t g_cr_last_info_sha256[CC_SHA256_DIGEST_LENGTH] = {0};
static bool g_cr_has_info_sha256 = false;

static uint64_t g_uf_cryptid_off = 0;
static bool g_uf_patch_cryptid = false;

enum FakeFdKind {
    FAKE_NONE = 0,
    FAKE_BALLS,
    FAKE_INFO_PLIST,
    FAKE_CODE_RESOURCES,
    FAKE_UNITY_FW,
};

static void fake_fd_register_existing(int fd, FakeFdKind kind, bool backedByShadow);

static int (*orig_stat)(const char*, struct stat*) = nullptr;
static int (*orig_lstat)(const char*, struct stat*) = nullptr;
static int (*orig_open)(const char*, int, ...) = nullptr;
static int (*orig_openat)(int, const char*, int, ...) = nullptr;
static ssize_t (*orig_read)(int, void*, size_t) = nullptr;
static ssize_t (*orig_pread)(int, void*, size_t, off_t) = nullptr;
static off_t (*orig_lseek)(int, off_t, int) = nullptr;
static int (*orig_fstat)(int, struct stat*) = nullptr;
static int (*orig_fcntl)(int, int, ...) = nullptr;
static int (*orig_close)(int) = nullptr;
static void* (*orig_mmap)(void*, size_t, int, int, int, off_t) = nullptr;
static FILE* (*orig_fopen)(const char*, const char*) = nullptr;
static int (*orig_fclose)(FILE*) = nullptr;
static IMP g_orig_dataWithFile = nullptr;

static bool path_has_suffix(const char* path, const char* suffix) {
    if (!path || !suffix) return false;
    size_t plen = strlen(path);
    size_t slen = strlen(suffix);
    return plen >= slen && strcmp(path + (plen - slen), suffix) == 0;
}

static bool is_main_balls_binary(const char* path) {
    if (!path) return false;
    if (g_main_exec_path[0] && strcmp(path, g_main_exec_path) == 0) {
        return true;
    }
    return path_has_suffix(path, "/balls.app/balls");
}

static FakeFdKind match_mapped_bundle_kind(const char* path) {
    if (!path || !path[0]) return FAKE_NONE;
    if (is_main_balls_binary(path)) return FAKE_BALLS;
    if ((g_info_plist_path[0] && strcmp(path, g_info_plist_path) == 0) ||
        path_has_suffix(path, "/balls.app/Info.plist")) {
        return FAKE_INFO_PLIST;
    }
    if ((g_code_res_path[0] && strcmp(path, g_code_res_path) == 0) ||
        path_has_suffix(path, "/balls.app/_CodeSignature/CodeResources")) {
        return FAKE_CODE_RESOURCES;
    }
    if ((g_uf_path[0] && strcmp(path, g_uf_path) == 0) ||
        path_has_suffix(path, "/balls.app/Frameworks/UnityFramework.framework/UnityFramework")) {
        return FAKE_UNITY_FW;
    }
    return FAKE_NONE;
}

static NSData* read_raw_file_orig(const char* path, size_t maxBytes) {
    if (!path || !path[0] || !orig_open || !orig_read || !orig_close) return nil;
    int fd = orig_open(path, O_RDONLY);
    if (fd < 0) return nil;
    NSMutableData* buf = [NSMutableData data];
    uint8_t tmp[4096];
    while (buf.length < maxBytes) {
        ssize_t n = orig_read(fd, tmp, sizeof(tmp));
        if (n <= 0) break;
        [buf appendBytes:tmp length:static_cast<NSUInteger>(n)];
    }
    orig_close(fd);
    return buf.length > 0 ? buf : nil;
}

static void rebuild_sanitized_info_plist_cache(void) {
    char infoPath[PATH_MAX] = {0};
    char cacheDirBuf[PATH_MAX] = {0};
    os_unfair_lock_lock(&g_info_cache_lock);
    strlcpy(infoPath, g_info_plist_path, sizeof(infoPath));
    strlcpy(cacheDirBuf, g_bundle_cache_dir, sizeof(cacheDirBuf));
    NSData* rawInfo = g_raw_info_plist_data;
    NSString* bid = [g_orig_bundle_id copy];
    BOOL blk = g_block_update;
    NSString* ver = [g_spoof_version copy];
    os_unfair_lock_unlock(&g_info_cache_lock);

    if (!infoPath[0]) return;
    NSString* cacheDir = cacheDirBuf[0]
        ? [NSString stringWithUTF8String:cacheDirBuf]
        : NSTemporaryDirectory();

    if (!rawInfo.length) {
        NSData* raw = read_raw_file_orig(infoPath, 512 * 1024);
        if (!raw.length) {
            NSString* pathStr = [NSString stringWithUTF8String:infoPath];
            if (pathStr.length > 0) {
                if (g_orig_dataWithFile) {
                    raw = ((id (*)(id, SEL, NSString*))g_orig_dataWithFile)(
                        [NSData class], @selector(dataWithContentsOfFile:), pathStr);
                } else {
                    raw = [NSData dataWithContentsOfFile:pathStr];
                }
            }
        }
        if (raw.length > 0) {
            os_unfair_lock_lock(&g_info_cache_lock);
            if (!g_raw_info_plist_data) {
                g_raw_info_plist_data = raw;
            }
            rawInfo = g_raw_info_plist_data;
            os_unfair_lock_unlock(&g_info_cache_lock);
        }
    }

    if (!rawInfo.length) return;
    NSPropertyListFormat fmt = NSPropertyListBinaryFormat_v1_0;
    id plist = [NSPropertyListSerialization propertyListWithData:rawInfo
                                                         options:NSPropertyListMutableContainersAndLeaves
                                                          format:&fmt
                                                           error:nil];
    if (![plist isKindOfClass:[NSMutableDictionary class]]) return;
    NSMutableDictionary* md = (NSMutableDictionary*)plist;
    if (bid.length > 0) md[@"CFBundleIdentifier"] = bid;
    [md removeObjectForKey:@"SignerIdentity"];
    if (blk && ver.length > 0) {
        md[@"CFBundleShortVersionString"] = ver;
        md[@"CFBundleVersion"] = ver;
    }
    NSData* ser = [NSPropertyListSerialization dataWithPropertyList:md
                                                           format:NSPropertyListBinaryFormat_v1_0
                                                          options:0
                                                            error:nil];
    if (!ser.length) return;

    NSString* infoShadow = [cacheDir stringByAppendingPathComponent:@".com.apple.balls.info.cache"];
    BOOL wrote = [ser writeToFile:infoShadow atomically:YES];
    if (wrote && infoShadow.length < sizeof(g_info_shadow)) {
        chmod(infoShadow.UTF8String, 0444);
    }

    os_unfair_lock_lock(&g_info_cache_lock);
    if (!g_info_data_keepalive) {
        g_info_data_keepalive = [NSMutableArray array];
    }
    if (g_info_data_keepalive.count >= 8) {
        [g_info_data_keepalive removeObjectAtIndex:0];
    }
    [g_info_data_keepalive addObject:ser];
    g_sanitized_info_data = ser;
    g_sanitized_info_bytes = static_cast<const uint8_t*>(ser.bytes);
    g_sanitized_info_len = ser.length;
    if (wrote && infoShadow.length < sizeof(g_info_shadow)) {
        strlcpy(g_info_shadow, infoShadow.UTF8String, sizeof(g_info_shadow));
    }
    os_unfair_lock_unlock(&g_info_cache_lock);

    rebuild_sanitized_code_resources_cache();
}

static void rebuild_sanitized_code_resources_cache(void) {
    char crPath[PATH_MAX] = {0};
    char cacheDirBuf[PATH_MAX] = {0};
    os_unfair_lock_lock(&g_cr_cache_lock);
    strlcpy(crPath, g_code_res_path, sizeof(crPath));
    strlcpy(cacheDirBuf, g_bundle_cache_dir, sizeof(cacheDirBuf));
    NSData* rawCr = g_raw_cr_plist_data;
    os_unfair_lock_unlock(&g_cr_cache_lock);

    if (!crPath[0]) return;
    NSString* cacheDir = cacheDirBuf[0]
        ? [NSString stringWithUTF8String:cacheDirBuf]
        : NSTemporaryDirectory();

    if (!rawCr.length) {
        NSData* loaded = read_raw_file_orig(crPath, 2 * 1024 * 1024);
        if (!loaded.length) {
            NSString* pathStr = [NSString stringWithUTF8String:crPath];
            if (pathStr.length > 0) {
                if (g_orig_dataWithFile) {
                    loaded = ((id (*)(id, SEL, NSString*))g_orig_dataWithFile)(
                        [NSData class], @selector(dataWithContentsOfFile:), pathStr);
                } else {
                    loaded = [NSData dataWithContentsOfFile:pathStr];
                }
            }
        }
        if (loaded.length > 0) {
            os_unfair_lock_lock(&g_cr_cache_lock);
            if (!g_raw_cr_plist_data) {
                g_raw_cr_plist_data = loaded;
            }
            rawCr = g_raw_cr_plist_data;
            os_unfair_lock_unlock(&g_cr_cache_lock);
        }
    }
    if (!rawCr.length) return;

    NSData* curInfo = nil;
    os_unfair_lock_lock(&g_info_cache_lock);
    curInfo = g_sanitized_info_data;
    os_unfair_lock_unlock(&g_info_cache_lock);

    NSData* infoSha1Data = nil;
    NSData* infoSha256Data = nil;
    uint8_t curSha256[CC_SHA256_DIGEST_LENGTH] = {0};
    bool hasCurSha256 = false;
    if (curInfo.length > 0) {
        uint8_t d1[CC_SHA1_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_SHA1(curInfo.bytes, static_cast<CC_LONG>(curInfo.length), d1);
#pragma clang diagnostic pop
        CC_SHA256(curInfo.bytes, static_cast<CC_LONG>(curInfo.length), curSha256);
        hasCurSha256 = true;
        infoSha1Data = [NSData dataWithBytes:d1 length:sizeof(d1)];
        infoSha256Data = [NSData dataWithBytes:curSha256 length:sizeof(curSha256)];
    }

    // 若 Info.plist 摘要未变化且已生成过 CodeResources 缓存，跳过重解析大体积 XML plist
    os_unfair_lock_lock(&g_cr_cache_lock);
    bool alreadyUpToDate = (g_sanitized_cr_len > 0) &&
                           ((hasCurSha256 && g_cr_has_info_sha256 &&
                             memcmp(g_cr_last_info_sha256, curSha256, sizeof(curSha256)) == 0) ||
                            (!hasCurSha256 && !g_cr_has_info_sha256));
    os_unfair_lock_unlock(&g_cr_cache_lock);
    if (alreadyUpToDate) return;

    NSPropertyListFormat crFmt = NSPropertyListXMLFormat_v1_0;
    id crObj = [NSPropertyListSerialization propertyListWithData:rawCr
                                                         options:NSPropertyListMutableContainers
                                                          format:&crFmt
                                                           error:nil];
    if (![crObj isKindOfClass:[NSMutableDictionary class]]) return;
    NSMutableDictionary* md = (NSMutableDictionary*)crObj;
    NSArray<NSString*>* dictKeys = @[@"files", @"files2"];
    for (NSString* dk in dictKeys) {
        id sub = md[dk];
        if (![sub isKindOfClass:[NSMutableDictionary class]]) continue;
        NSMutableDictionary* subDict = (NSMutableDictionary*)sub;
        NSMutableArray<NSString*>* toRemove = [NSMutableArray array];
        for (id k in subDict) {
            if ([k isKindOfClass:[NSString class]] &&
                is_hidden_bundle_item(((NSString*)k).UTF8String)) {
                [toRemove addObject:(NSString*)k];
            }
        }
        if (toRemove.count > 0) {
            [subDict removeObjectsForKeys:toRemove];
        }
        // 对齐 Info.plist 摘要与当前对外提供的净化版 Info.plist 字节流，消除交叉哈希错位
        if (infoSha1Data && infoSha256Data) {
            id entry = subDict[@"Info.plist"];
            if ([entry isKindOfClass:[NSData class]]) {
                subDict[@"Info.plist"] = [dk isEqualToString:@"files"] ? infoSha1Data : infoSha256Data;
            } else if ([entry isKindOfClass:[NSMutableDictionary class]]) {
                NSMutableDictionary* em = (NSMutableDictionary*)entry;
                if (em[@"hash"]) em[@"hash"] = infoSha1Data;
                if (em[@"hash2"]) em[@"hash2"] = infoSha256Data;
            }
        }
    }
    NSData* serCr = [NSPropertyListSerialization dataWithPropertyList:md
                                                               format:crFmt
                                                              options:0
                                                                error:nil];
    if (!serCr.length) return;

    NSString* crShadow = [cacheDir stringByAppendingPathComponent:@".com.apple.balls.cr.cache"];
    BOOL wrote = [serCr writeToFile:crShadow atomically:YES];
    if (wrote && crShadow.length < sizeof(g_cr_shadow)) {
        chmod(crShadow.UTF8String, 0444);
    }

    os_unfair_lock_lock(&g_cr_cache_lock);
    if (!g_cr_data_keepalive) {
        g_cr_data_keepalive = [NSMutableArray array];
    }
    if (g_cr_data_keepalive.count >= 8) {
        [g_cr_data_keepalive removeObjectAtIndex:0];
    }
    [g_cr_data_keepalive addObject:serCr];
    g_sanitized_cr_data = serCr;
    g_sanitized_cr_bytes = static_cast<const uint8_t*>(serCr.bytes);
    g_sanitized_cr_len = serCr.length;
    if (hasCurSha256) {
        memcpy(g_cr_last_info_sha256, curSha256, sizeof(curSha256));
        g_cr_has_info_sha256 = true;
    }
    if (wrote && crShadow.length < sizeof(g_cr_shadow)) {
        strlcpy(g_cr_shadow, crShadow.UTF8String, sizeof(g_cr_shadow));
    }
    os_unfair_lock_unlock(&g_cr_cache_lock);
}

static void init_bundle_compat_assets(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSBundle* mb = [NSBundle mainBundle];
        NSString* execPath = [mb executablePath];
        NSString* bundlePath = [mb bundlePath];
        if (execPath.length > 0 && execPath.length < sizeof(g_main_exec_path)) {
            strlcpy(g_main_exec_path, execPath.UTF8String, sizeof(g_main_exec_path));
        }
        if (bundlePath.length > 0) {
            NSString* ip = [bundlePath stringByAppendingPathComponent:@"Info.plist"];
            NSString* cr = [bundlePath stringByAppendingPathComponent:@"_CodeSignature/CodeResources"];
            NSString* uf = [bundlePath stringByAppendingPathComponent:@"Frameworks/UnityFramework.framework/UnityFramework"];
            if (ip.length < sizeof(g_info_plist_path)) strlcpy(g_info_plist_path, ip.UTF8String, sizeof(g_info_plist_path));
            if (cr.length < sizeof(g_code_res_path)) strlcpy(g_code_res_path, cr.UTF8String, sizeof(g_code_res_path));
            if (uf.length < sizeof(g_uf_path)) strlcpy(g_uf_path, uf.UTF8String, sizeof(g_uf_path));
        }

        if (orig_stat) {
            if (g_main_exec_path[0] && orig_stat(g_main_exec_path, &g_real_main_stat) == 0) {
                g_has_real_main_stat = true;
            }
            if (g_info_plist_path[0] && orig_stat(g_info_plist_path, &g_real_info_stat) == 0) {
                g_has_real_info_stat = true;
            }
            if (g_code_res_path[0] && orig_stat(g_code_res_path, &g_real_cr_stat) == 0) {
                g_has_real_cr_stat = true;
            }
        }

        NSString* cacheDir = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject;
        if (!cacheDir.length) cacheDir = NSTemporaryDirectory();
        if (cacheDir.length > 0 && cacheDir.length < sizeof(g_bundle_cache_dir)) {
            strlcpy(g_bundle_cache_dir, cacheDir.UTF8String, sizeof(g_bundle_cache_dir));
        }

        // 为 hooked_open / hooked_fopen / SmAppCollector 准备只读原版 balls 影子副本
        {
            NSString* sh = [NSTemporaryDirectory() stringByAppendingPathComponent:@"balls_shadow.bin"];
            NSData* shData = [NSData dataWithBytes:kOrigBallsBin length:kOrigBallsBin_len];
            BOOL wrote = (shData != nil && [shData writeToFile:sh atomically:YES]);
            if (!wrote && cacheDir.length > 0) {
                sh = [cacheDir stringByAppendingPathComponent:@"balls_shadow.bin"];
                wrote = (shData != nil && [shData writeToFile:sh atomically:YES]);
            }
            if (wrote && sh.length < sizeof(g_balls_shadow)) {
                strlcpy(g_balls_shadow, sh.UTF8String, sizeof(g_balls_shadow));
                chmod(g_balls_shadow, 0444);
            }
        }

        // 动态生成净化版 Info.plist（并联动同步 _CodeSignature/CodeResources 中 Info.plist 的 SHA1/SHA256 摘要）
        rebuild_sanitized_info_plist_cache();
        if (!g_sanitized_cr_len) {
            rebuild_sanitized_code_resources_cache();
        }

        // 定位 UnityFramework 的 LC_ENCRYPTION_INFO_64.cryptid 偏移，只读时按 4 字节覆盖为 1（零 104MB 拷贝）
        if (g_uf_path[0] && orig_open && orig_read && orig_close) {
            int ufd = orig_open(g_uf_path, O_RDONLY);
            if (ufd >= 0) {
                uint8_t hdrBuf[65536];
                ssize_t nr = orig_read(ufd, hdrBuf, sizeof(hdrBuf));
                orig_close(ufd);
                if (nr >= (ssize_t)sizeof(struct mach_header_64)) {
                    auto* mh = reinterpret_cast<const struct mach_header_64*>(hdrBuf);
                    if (mh->magic == MH_MAGIC_64) {
                        size_t cur = sizeof(struct mach_header_64);
                        size_t end = cur + mh->sizeofcmds;
                        if (end > (size_t)nr) end = (size_t)nr;
                        for (uint32_t i = 0; i < mh->ncmds && cur + sizeof(struct load_command) <= end; i++) {
                            auto* lc = reinterpret_cast<const struct load_command*>(hdrBuf + cur);
                            if (lc->cmdsize == 0 || cur + lc->cmdsize > end) break;
                            if (lc->cmd == LC_ENCRYPTION_INFO_64 &&
                                lc->cmdsize >= sizeof(struct encryption_info_command_64)) {
                                auto* enc = reinterpret_cast<const struct encryption_info_command_64*>(hdrBuf + cur);
                                g_uf_cryptid_off = static_cast<uint64_t>(cur + offsetof(struct encryption_info_command_64, cryptid));
                                g_uf_patch_cryptid = (enc->cryptid == 0);
                                break;
                            }
                            cur += lc->cmdsize;
                        }
                    }
                }
            }
        }
    });
}

static bool get_virtual_buf_for_kind(FakeFdKind kind, const uint8_t** outBuf, size_t* outLen) {
    if (kind == FAKE_BALLS) {
        if (outBuf) *outBuf = kOrigBallsBin;
        if (outLen) *outLen = kOrigBallsBin_len;
        return true;
    }
    if (kind == FAKE_INFO_PLIST) {
        os_unfair_lock_lock(&g_info_cache_lock);
        const uint8_t* ptr = g_sanitized_info_bytes;
        size_t len = g_sanitized_info_len;
        os_unfair_lock_unlock(&g_info_cache_lock);
        if (ptr && len > 0) {
            if (outBuf) *outBuf = ptr;
            if (outLen) *outLen = len;
            return true;
        }
    }
    if (kind == FAKE_CODE_RESOURCES) {
        os_unfair_lock_lock(&g_cr_cache_lock);
        const uint8_t* ptr = g_sanitized_cr_bytes;
        size_t len = g_sanitized_cr_len;
        os_unfair_lock_unlock(&g_cr_cache_lock);
        if (ptr && len > 0) {
            if (outBuf) *outBuf = ptr;
            if (outLen) *outLen = len;
            return true;
        }
    }
    return false;
}

static void overlay_uf_cryptid(void* buf, size_t len, uint64_t filePos) {
    if (!g_uf_patch_cryptid || g_uf_cryptid_off == 0 || !buf || len == 0) return;
    uint64_t patchStart = g_uf_cryptid_off;
    uint64_t patchEnd = patchStart + 4;
    uint64_t bufEnd = filePos + len;
    if (bufEnd <= patchStart || filePos >= patchEnd) return;
    uint32_t cryptidOne = 1;
    const uint8_t* src = reinterpret_cast<const uint8_t*>(&cryptidOne);
    uint8_t* dst = static_cast<uint8_t*>(buf);
    uint64_t ovStart = (filePos > patchStart) ? filePos : patchStart;
    uint64_t ovEnd = (bufEnd < patchEnd) ? bufEnd : patchEnd;
    for (uint64_t p = ovStart; p < ovEnd; p++) {
        dst[p - filePos] = src[p - patchStart];
    }
}

static void apply_consistent_stat_for_kind(FakeFdKind kind, struct stat* st) {
    if (!st) return;
    const struct stat* realSt = nullptr;
    size_t vlen = 0;
    mode_t mode = S_IFREG | 0644;
    if (kind == FAKE_BALLS) {
        realSt = g_has_real_main_stat ? &g_real_main_stat : nullptr;
        vlen = kOrigBallsBin_len;
        mode = S_IFREG | 0755;
    } else if (kind == FAKE_INFO_PLIST) {
        os_unfair_lock_lock(&g_info_cache_lock);
        size_t ilen = g_sanitized_info_len;
        os_unfair_lock_unlock(&g_info_cache_lock);
        if (ilen == 0) return;
        realSt = g_has_real_info_stat ? &g_real_info_stat : nullptr;
        vlen = ilen;
    } else if (kind == FAKE_CODE_RESOURCES) {
        os_unfair_lock_lock(&g_cr_cache_lock);
        size_t crlen = g_sanitized_cr_len;
        os_unfair_lock_unlock(&g_cr_cache_lock);
        if (crlen == 0) return;
        realSt = g_has_real_cr_stat ? &g_real_cr_stat : nullptr;
        vlen = crlen;
    } else if (kind == FAKE_UNITY_FW) {
        st->st_rdev = 0;
        return;
    } else {
        return;
    }
    if (realSt) {
        st->st_dev = realSt->st_dev;
        st->st_ino = realSt->st_ino;
        st->st_uid = realSt->st_uid;
        st->st_gid = realSt->st_gid;
        st->st_atimespec = realSt->st_atimespec;
        st->st_mtimespec = realSt->st_mtimespec;
        st->st_ctimespec = realSt->st_ctimespec;
        st->st_birthtimespec = realSt->st_birthtimespec;
        st->st_blksize = realSt->st_blksize > 0 ? realSt->st_blksize : 4096;
        st->st_flags = realSt->st_flags;
    } else if (st->st_blksize <= 0) {
        st->st_blksize = 4096;
    }
    st->st_mode = mode;
    st->st_nlink = 1;
    st->st_rdev = 0;
    st->st_size = static_cast<off_t>(vlen);
    st->st_blocks = static_cast<blkcnt_t>((vlen + 511) / 512);
}

struct OrigMemStream {
    const uint8_t* data;
    size_t len;
    size_t pos;
};

static int orig_mem_read(void* cookie, char* buf, int n) {
    if (!cookie || !buf || n <= 0) return 0;
    auto* ctx = static_cast<OrigMemStream*>(cookie);
    if (ctx->pos >= ctx->len) return 0;
    size_t avail = ctx->len - ctx->pos;
    size_t take = (size_t)n < avail ? (size_t)n : avail;
    memcpy(buf, ctx->data + ctx->pos, take);
    ctx->pos += take;
    return (int)take;
}

static fpos_t orig_mem_seek(void* cookie, fpos_t offset, int whence) {
    if (!cookie) { errno = EINVAL; return -1; }
    auto* ctx = static_cast<OrigMemStream*>(cookie);
    int64_t base = 0;
    if (whence == SEEK_SET) base = 0;
    else if (whence == SEEK_CUR) base = (int64_t)ctx->pos;
    else if (whence == SEEK_END) base = (int64_t)ctx->len;
    else { errno = EINVAL; return -1; }
    int64_t next = base + (int64_t)offset;
    if (next < 0) { errno = EINVAL; return -1; }
    if ((uint64_t)next > (uint64_t)ctx->len) next = (int64_t)ctx->len;
    ctx->pos = (size_t)next;
    return (fpos_t)ctx->pos;
}

static int orig_mem_close(void* cookie) {
    free(cookie);
    return 0;
}

static FILE* open_memfile_buf(const uint8_t* data, size_t len) {
    if (!data) return nullptr;
    auto* ctx = static_cast<OrigMemStream*>(malloc(sizeof(OrigMemStream)));
    if (!ctx) return nullptr;
    ctx->data = data;
    ctx->len  = len;
    ctx->pos  = 0;
    FILE* fp = funopen(ctx, orig_mem_read, nullptr, orig_mem_seek, orig_mem_close);
    if (!fp) {
        free(ctx);
        return nullptr;
    }
    return fp;
}

struct UfProxyStream {
    FILE* realFp;
};

static int uf_proxy_read(void* cookie, char* buf, int n) {
    if (!cookie || !buf || n <= 0) return 0;
    auto* ctx = static_cast<UfProxyStream*>(cookie);
    off_t curPos = ftello(ctx->realFp);
    size_t got = fread(buf, 1, static_cast<size_t>(n), ctx->realFp);
    if (got > 0 && curPos >= 0) {
        overlay_uf_cryptid(buf, got, static_cast<uint64_t>(curPos));
    }
    return static_cast<int>(got);
}

static fpos_t uf_proxy_seek(void* cookie, fpos_t offset, int whence) {
    if (!cookie) { errno = EINVAL; return -1; }
    auto* ctx = static_cast<UfProxyStream*>(cookie);
    if (fseeko(ctx->realFp, static_cast<off_t>(offset), whence) != 0) return -1;
    return static_cast<fpos_t>(ftello(ctx->realFp));
}

static int uf_proxy_close(void* cookie) {
    if (!cookie) return 0;
    auto* ctx = static_cast<UfProxyStream*>(cookie);
    int r = ctx->realFp ? (orig_fclose ? orig_fclose(ctx->realFp) : fclose(ctx->realFp)) : 0;
    free(ctx);
    return r;
}

#if ENABLE_SDK_DIAG
static const char* sdk_diag_fake_kind_name(FakeFdKind k) {
    switch (k) {
        case FAKE_BALLS:          return "balls";
        case FAKE_INFO_PLIST:     return "Info.plist";
        case FAKE_CODE_RESOURCES: return "CodeResources";
        case FAKE_UNITY_FW:       return "UnityFramework";
        default:                  return "none";
    }
}
#endif

static int hooked_stat(const char* p, struct stat* st) {
    if (is_jb_cpath(p)) {
        if (st) memset(st, 0, sizeof(*st));
        errno = ENOENT;
        return -1;
    }
    int r = orig_stat ? orig_stat(p, st) : -1;
    if (r == 0 && st) {
        FakeFdKind kind = match_mapped_bundle_kind(p);
        if (kind != FAKE_NONE) {
            apply_consistent_stat_for_kind(kind, st);
        }
    }
    return r;
}

static int hooked_lstat(const char* p, struct stat* st) {
    const void* ra = __builtin_return_address(0);
    bool fromDirWalk = is_uf_dir_walk_caller(ra);
    if (is_jb_cpath(p)) {
        bool markDirForWalk = false;
        if (st) {
            memset(st, 0, sizeof(*st));
            if (p && strstr(p, ".app/") != nullptr && is_hidden_bundle_item(p)) {
                st->st_mode = S_IFDIR | 0555;
                markDirForWalk = true;
            }
        }
#if ENABLE_SDK_DIAG
        static std::atomic<uint32_t> s_lstat_hide{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_lstat_hide, &h)) {
            compat_guard::sdk_diag_logf("hook_lstat", "case=hide hit=%u base=%s walk=%d dir_guard=%d ret=-1 errno=ENOENT",
                                         h ? h : s_lstat_hide.load(std::memory_order_relaxed),
                                         compat_guard::sdk_diag_basename(p), fromDirWalk ? 1 : 0, markDirForWalk ? 1 : 0);
        }
#else
        (void)fromDirWalk;
        (void)markDirForWalk;
#endif
        errno = ENOENT;
        return -1;
    }
    int r = orig_lstat ? orig_lstat(p, st) : -1;
    if (r == 0 && st) {
        FakeFdKind kind = match_mapped_bundle_kind(p);
        if (kind != FAKE_NONE) {
            apply_consistent_stat_for_kind(kind, st);
#if ENABLE_SDK_DIAG
            int se = errno;
            static std::atomic<uint32_t> s_lstat_virt{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_lstat_virt, &h)) {
                compat_guard::sdk_diag_logf("hook_lstat", "case=virt hit=%u kind=%s sz=%lld walk=%d",
                                             h, sdk_diag_fake_kind_name(kind), (long long)st->st_size, fromDirWalk ? 1 : 0);
            }
            errno = se;
#endif
        }
    }
#if ENABLE_SDK_DIAG
    if (fromDirWalk) {
        int se = errno;
        static std::atomic<uint32_t> s_walk_hits{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_walk_hits, &h)) {
            compat_guard::sdk_diag_logf("rpc_dir_walk", "lstat_hit=%u base=%s ret=%d mode=0%o",
                                         h, compat_guard::sdk_diag_basename(p), r,
                                         (r == 0 && st) ? (unsigned)(st->st_mode & S_IFMT) : 0u);
        }
        errno = se;
    }
#endif
    return r;
}

static int (*orig_access)(const char*, int) = nullptr;
static int hooked_access(const char* p, int mode) {
    if (is_jb_cpath(p)) { errno = ENOENT; return -1; }
    return orig_access ? orig_access(p, mode) : -1;
}

static FILE* hooked_fopen(const char* p, const char* mode) {
    if (is_jb_cpath(p)) {
#if ENABLE_SDK_DIAG
        if (p && strcasestr(p, "mobileprovision") != nullptr) {
            static std::atomic<uint32_t> s_fp_mp{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_fp_mp, &h)) {
                compat_guard::sdk_diag_logf("virt_mobileprov", "api=fopen hit=%u base=%s ret=NULL", h, compat_guard::sdk_diag_basename(p));
            }
        }
#endif
        errno = ENOENT;
        return nullptr;
    }
    FakeFdKind kind = (mode && mode[0] == 'r') ? match_mapped_bundle_kind(p) : FAKE_NONE;
#if ENABLE_SDK_DIAG
    if (kind != FAKE_NONE) {
        int se = errno;
        static std::atomic<uint32_t> s_fp_virt{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_fp_virt, &h)) {
            compat_guard::sdk_diag_logf("virt_fopen", "hit=%u kind=%s mode=%s", h, sdk_diag_fake_kind_name(kind), mode ? mode : "?");
        }
        errno = se;
    }
#endif
    if (kind == FAKE_BALLS) {
        ac_probe_log("fopen main-balls -> orig_balls");
        if (g_balls_shadow[0] && orig_fopen) {
            FILE* fp = orig_fopen(g_balls_shadow, mode);
            if (fp) {
                fake_fd_register_existing(fileno(fp), FAKE_BALLS, true);
                return fp;
            }
        }
        FILE* mfp = open_memfile_buf(kOrigBallsBin, kOrigBallsBin_len);
        if (mfp) return mfp;
    } else if (kind == FAKE_INFO_PLIST) {
        char infoShadowPath[PATH_MAX] = {0};
        os_unfair_lock_lock(&g_info_cache_lock);
        if (g_info_shadow[0]) {
            strlcpy(infoShadowPath, g_info_shadow, sizeof(infoShadowPath));
        }
        os_unfair_lock_unlock(&g_info_cache_lock);
        if (infoShadowPath[0] && orig_fopen) {
            FILE* fp = orig_fopen(infoShadowPath, mode);
            if (fp) {
                fake_fd_register_existing(fileno(fp), FAKE_INFO_PLIST, true);
                return fp;
            }
        }
        const uint8_t* vbuf = nullptr;
        size_t vlen = 0;
        if (get_virtual_buf_for_kind(FAKE_INFO_PLIST, &vbuf, &vlen)) {
            FILE* mfp = open_memfile_buf(vbuf, vlen);
            if (mfp) return mfp;
        }
    } else if (kind == FAKE_CODE_RESOURCES) {
        char crShadowPath[PATH_MAX] = {0};
        os_unfair_lock_lock(&g_cr_cache_lock);
        if (g_cr_shadow[0]) {
            strlcpy(crShadowPath, g_cr_shadow, sizeof(crShadowPath));
        }
        os_unfair_lock_unlock(&g_cr_cache_lock);
        if (crShadowPath[0] && orig_fopen) {
            FILE* fp = orig_fopen(crShadowPath, mode);
            if (fp) {
                fake_fd_register_existing(fileno(fp), FAKE_CODE_RESOURCES, true);
                return fp;
            }
        }
        const uint8_t* vbuf = nullptr;
        size_t vlen = 0;
        if (get_virtual_buf_for_kind(FAKE_CODE_RESOURCES, &vbuf, &vlen)) {
            FILE* mfp = open_memfile_buf(vbuf, vlen);
            if (mfp) return mfp;
        }
    } else if (kind == FAKE_UNITY_FW && g_uf_patch_cryptid && orig_fopen) {
        FILE* rfp = orig_fopen(p, mode);
        if (rfp) {
            auto* ctx = static_cast<UfProxyStream*>(malloc(sizeof(UfProxyStream)));
            if (ctx) {
                ctx->realFp = rfp;
                FILE* pfp = funopen(ctx, uf_proxy_read, nullptr, uf_proxy_seek, uf_proxy_close);
                if (pfp) return pfp;
                free(ctx);
            }
            return rfp;
        }
    }
    return orig_fopen ? orig_fopen(p, mode) : nullptr;
}

static DIR* (*orig_opendir)(const char*) = nullptr;
static DIR* hooked_opendir(const char* p) {
    if (is_jb_cpath(p)) { errno = ENOENT; return nullptr; }
    return orig_opendir ? orig_opendir(p) : nullptr;
}

// ---- v3.8 Pro 补：剩余 libc/系统口 ----
static int (*orig_sysctlbyname)(const char*, void*, size_t*, void*, size_t) = nullptr;
static int hooked_sysctlbyname(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
#if ENABLE_SDK_DIAG
    compat_guard::g_diag_sysctlbyname_total.fetch_add(1, std::memory_order_relaxed);
#endif
    ac_probe_log("sysctlbyname(%s)", name ? name : "?");
    int r = orig_sysctlbyname ? orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : -1;
    if (r == 0 && oldp && name && strstr(name, "kern.proc") && oldlenp && *oldlenp >= 0x28) {
#if ENABLE_SDK_DIAG
        compat_guard::g_diag_sysctlbyname_ptraced.fetch_add(1, std::memory_order_relaxed);
#endif
        uint32_t* pflag = (uint32_t*)((uint8_t*)oldp + 0x20);
        *pflag &= ~0x800u;
    }
    return r;
}

static char* (*orig_getenv)(const char*) = nullptr;
static char* hooked_getenv(const char* name) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    if (guard.first && name) {
        if (strncmp(name, "DYLD_", 5) == 0) { ac_probe_log("getenv block %s", name); return nullptr; }
        static const char* bad[] = {"FRIDA", "CYCRIPT", "SUBSTRATE", "SSLKILL", "TweakInject", nullptr};
        for (int i = 0; bad[i]; i++) if (strcasestr(name, bad[i])) { ac_probe_log("getenv block %s", name); return nullptr; }
    }
    return orig_getenv ? orig_getenv(name) : nullptr;
}

static ssize_t (*orig_readlink)(const char*, char*, size_t) = nullptr;
static ssize_t hooked_readlink(const char* path, char* buf, size_t bufsiz) {
    if (is_jb_cpath(path)) { ac_probe_log("readlink block %s", path ? path : "?"); errno = ENOENT; return -1; }
    return orig_readlink ? orig_readlink(path, buf, bufsiz) : -1;
}

static int (*orig_statfs)(const char*, struct statfs*) = nullptr;
static int hooked_statfs(const char* path, struct statfs* buf) {
    if (is_jb_cpath(path)) { ac_probe_log("statfs block %s", path ? path : "?"); errno = ENOENT; return -1; }
    return orig_statfs ? orig_statfs(path, buf) : -1;
}

static struct dirent* (*orig_readdir)(DIR*) = nullptr;
static struct dirent* hooked_readdir(DIR* dirp) {
    struct dirent* e = nullptr;
    while ((e = orig_readdir ? orig_readdir(dirp) : nullptr)) {
#if ENABLE_SDK_DIAG
        compat_guard::g_diag_readdir_total.fetch_add(1, std::memory_order_relaxed);
#endif
        const char* n = e->d_name;
        if (n && is_hidden_bundle_item(n)) {
#if ENABLE_SDK_DIAG
            compat_guard::g_diag_readdir_hidden.fetch_add(1, std::memory_order_relaxed);
#endif
            continue;
        }
        return e;
    }
    return nullptr;
}

static void* (*orig_dlopen)(const char*, int) = nullptr;
static void* hooked_dlopen(const char* path, int mode) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    ac_probe_log("dlopen(%s)", path ? path : "NULL");
    if (is_jb_cpath(path)) { errno = ENOENT; return nullptr; }
    void* h = orig_dlopen ? orig_dlopen(path, mode) : nullptr;
    if (guard.first && h && !compat_guard::is_sdk_guards_installed()) {
        compat_guard::install_sdk_guards();
    }
    return h;
}

static int (*orig_getifaddrs)(struct ifaddrs**) = nullptr;
static int hooked_getifaddrs(struct ifaddrs** ifap) {
    int r = orig_getifaddrs ? orig_getifaddrs(ifap) : -1;
    if (r == 0 && ifap && *ifap) {
        for (struct ifaddrs* i = *ifap; i; i = i->ifa_next) {
            if (i->ifa_name && strncmp(i->ifa_name, "utun", 4) == 0 && strlen(i->ifa_name) >= 4) {
                memcpy(i->ifa_name, "lo0", 4);   // 原地改名，不动链表（防 freeifaddrs 崩）
            }
        }
    }
    return r;
}

static CFDictionaryRef (*orig_copyProxySettings)(void) = nullptr;
static CFDictionaryRef hooked_copyProxySettings(void) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    if (guard.first) {
        ac_probe_log("copyProxySettings -> {}");
    }
    return CFDictionaryCreate(kCFAllocatorDefault, nullptr, nullptr, 0,
                              &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

static IMP (*orig_class_getMethodImplementation)(Class, SEL) = nullptr;
static IMP (*orig_method_getImplementation)(Method) = nullptr;

static inline IMP raw_method_get_imp(Method m) {
    if (!m) return nullptr;
    return orig_method_getImplementation ? orig_method_getImplementation(m) : method_getImplementation(m);
}

static IMP hooked_class_getMethodImplementation(Class cls, SEL sel) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    IMP cur = orig_class_getMethodImplementation ? orig_class_getMethodImplementation(cls, sel) : nullptr;
    if (!guard.first || !cur || g_self_vm_seg_count <= 0) return cur;
    const void* retAddr = __builtin_return_address(0);
    if (caller_is_self_plugin(retAddr)) return cur;
    if (caller_is_self_plugin(reinterpret_cast<const void*>(cur))) {
        const char* clsN = nullptr;
        const char* selN = nullptr;
        if (const void* orig = lookup_orig_swz_for_hook(reinterpret_cast<const void*>(cur), &clsN, &selN)) {
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_cls_imp_hits{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_cls_imp_hits, &h)) {
                int se = errno;
                compat_guard::sdk_diag_logf("hook_imp", "api=cls hit=%u cls=%s sel=%s",
                                             h, clsN ? clsN : "?", selN ? selN : "?");
                errno = se;
            }
#endif
            return reinterpret_cast<IMP>(const_cast<void*>(orig));
        }
    }
    return cur;
}

static IMP hooked_method_getImplementation(Method m) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    IMP cur = orig_method_getImplementation ? orig_method_getImplementation(m) : nullptr;
    if (!guard.first || !cur || g_self_vm_seg_count <= 0) return cur;
    const void* retAddr = __builtin_return_address(0);
    if (caller_is_self_plugin(retAddr)) return cur;
    if (caller_is_self_plugin(reinterpret_cast<const void*>(cur))) {
        const char* clsN = nullptr;
        const char* selN = nullptr;
        if (const void* orig = lookup_orig_swz_for_hook(reinterpret_cast<const void*>(cur), &clsN, &selN)) {
#if ENABLE_SDK_DIAG
            static std::atomic<uint32_t> s_meth_imp_hits{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_meth_imp_hits, &h)) {
                int se = errno;
                compat_guard::sdk_diag_logf("hook_imp", "api=meth hit=%u cls=%s sel=%s",
                                             h, clsN ? clsN : "?", selN ? selN : "?");
                errno = se;
            }
#endif
            return reinterpret_cast<IMP>(const_cast<void*>(orig));
        }
    }
    return cur;
}

// 通过 open / openat -> read / pread / lseek / fstat / fcntl(F_GETPATH) / mmap 读取
// 主二进制 balls、Info.plist、_CodeSignature/CodeResources、UnityFramework：
// - balls / Info.plist / CodeResources 返回只读 shadow 副本 fd（无 shadow 时兜底 /dev/null），
//   fstat 补全 st_dev/st_ino/st_rdev=0/st_blocks/时间戳，fcntl(F_GETPATH) 返回真实 bundle 路径；
// - UnityFramework 保持真实 fd，仅在读/mmap 覆盖 LC_ENCRYPTION_INFO_64.cryptid 时按 4 字节叠加为 1。
static os_unfair_lock g_fake_fd_lock = OS_UNFAIR_LOCK_INIT;
struct FakeFdEntry {
    int fd;
    FakeFdKind kind;
    size_t pos;
    bool backedByShadow;
    dev_t dev;
    ino_t ino;
    bool hasDevIno;
};
static FakeFdEntry g_fake_fds[64] = {};
static int g_fake_fd_count = 0;
static std::atomic<int> g_fake_fd_active{0};

static const char* real_bundle_path_for_kind(FakeFdKind kind) {
    if (kind == FAKE_BALLS && g_main_exec_path[0]) return g_main_exec_path;
    if (kind == FAKE_INFO_PLIST && g_info_plist_path[0]) return g_info_plist_path;
    if (kind == FAKE_CODE_RESOURCES && g_code_res_path[0]) return g_code_res_path;
    if (kind == FAKE_UNITY_FW && g_uf_path[0]) return g_uf_path;
    return nullptr;
}

static void fake_fd_remove(int fd) {
    if (fd < 0 || g_fake_fd_active.load(std::memory_order_acquire) == 0) return;
    os_unfair_lock_lock(&g_fake_fd_lock);
    for (int i = 0; i < g_fake_fd_count; i++) {
        if (g_fake_fds[i].fd == fd) {
            g_fake_fds[i] = g_fake_fds[--g_fake_fd_count];
            g_fake_fd_active.store(g_fake_fd_count, std::memory_order_release);
            break;
        }
    }
    os_unfair_lock_unlock(&g_fake_fd_lock);
}

static void fake_fd_prune_stale(void) {
    if (!orig_fstat) return;
    FakeFdEntry snap[64];
    os_unfair_lock_lock(&g_fake_fd_lock);
    int n = g_fake_fd_count < 64 ? g_fake_fd_count : 64;
    for (int i = 0; i < n; i++) snap[i] = g_fake_fds[i];
    os_unfair_lock_unlock(&g_fake_fd_lock);

    for (int i = 0; i < n; i++) {
        struct stat st{};
        bool alive = (orig_fstat(snap[i].fd, &st) == 0);
        if (alive && snap[i].hasDevIno &&
            (st.st_dev != snap[i].dev || st.st_ino != snap[i].ino)) {
            alive = false;
        }
        if (!alive) fake_fd_remove(snap[i].fd);
    }
}

static void fake_fd_register_existing(int fd, FakeFdKind kind, bool backedByShadow) {
    if (fd < 0 || kind == FAKE_NONE) return;
    if (g_fake_fd_active.load(std::memory_order_acquire) >= 64) {
        fake_fd_prune_stale();
    }
    dev_t dev = 0;
    ino_t ino = 0;
    bool hasDevIno = false;
    if (orig_fstat) {
        struct stat st{};
        if (orig_fstat(fd, &st) == 0) {
            dev = st.st_dev;
            ino = st.st_ino;
            hasDevIno = true;
        }
    }
    os_unfair_lock_lock(&g_fake_fd_lock);
    for (int i = 0; i < g_fake_fd_count; i++) {
        if (g_fake_fds[i].fd == fd) {
            g_fake_fds[i] = {fd, kind, 0, backedByShadow, dev, ino, hasDevIno};
            os_unfair_lock_unlock(&g_fake_fd_lock);
            return;
        }
    }
    if (g_fake_fd_count < 64) {
        g_fake_fds[g_fake_fd_count++] = {fd, kind, 0, backedByShadow, dev, ino, hasDevIno};
        g_fake_fd_active.store(g_fake_fd_count, std::memory_order_release);
    }
    os_unfair_lock_unlock(&g_fake_fd_lock);
}

static bool fake_fd_lookup(int fd, FakeFdEntry* outEntry) {
    if (fd < 0 || g_fake_fd_active.load(std::memory_order_acquire) == 0) return false;
    FakeFdEntry local{};
    bool found = false;
    os_unfair_lock_lock(&g_fake_fd_lock);
    for (int i = 0; i < g_fake_fd_count; i++) {
        if (g_fake_fds[i].fd == fd) {
            local = g_fake_fds[i];
            found = true;
            break;
        }
    }
    os_unfair_lock_unlock(&g_fake_fd_lock);
    if (!found) return false;

    // 校验底层 (st_dev, st_ino)：若外部绕过 hooked_close 关闭并复用了同一 fd 号，立刻摘除防误截
    if (local.hasDevIno && orig_fstat) {
        struct stat st{};
        if (orig_fstat(fd, &st) != 0 || st.st_dev != local.dev || st.st_ino != local.ino) {
            fake_fd_remove(fd);
            return false;
        }
    }
    if (outEntry) *outEntry = local;
    return true;
}

static int open_mapped_bundle_fd(FakeFdKind kind, const char* origPath, int oflag) {
    if (!orig_open || kind == FAKE_NONE) return -1;
#if ENABLE_SDK_DIAG
    {
        int se = errno;
        static std::atomic<uint32_t> s_open_virt{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_open_virt, &h)) {
            compat_guard::sdk_diag_logf("virt_open", "hit=%u kind=%s oflag=0x%x", h, sdk_diag_fake_kind_name(kind), oflag);
        }
        errno = se;
    }
#endif
    int roFlags = O_RDONLY | (oflag & O_CLOEXEC);
    if (kind == FAKE_BALLS) {
        int fd = -1;
        bool shadow = false;
        if (g_balls_shadow[0]) {
            fd = orig_open(g_balls_shadow, roFlags);
            if (fd >= 0) shadow = true;
        }
        if (fd < 0) {
            fd = orig_open("/dev/null", roFlags);
        }
        if (fd >= 0) {
            fake_fd_register_existing(fd, FAKE_BALLS, shadow);
        }
        return fd;
    }
    if (kind == FAKE_INFO_PLIST) {
        const uint8_t* vbuf = nullptr;
        size_t vlen = 0;
        if (get_virtual_buf_for_kind(FAKE_INFO_PLIST, &vbuf, &vlen) && vlen > 0) {
            char infoShadowPath[PATH_MAX] = {0};
            os_unfair_lock_lock(&g_info_cache_lock);
            if (g_info_shadow[0]) {
                strlcpy(infoShadowPath, g_info_shadow, sizeof(infoShadowPath));
            }
            os_unfair_lock_unlock(&g_info_cache_lock);
            int fd = -1;
            bool shadow = false;
            if (infoShadowPath[0]) {
                fd = orig_open(infoShadowPath, roFlags);
                if (fd >= 0) shadow = true;
            }
            if (fd < 0) {
                fd = orig_open("/dev/null", roFlags);
            }
            if (fd >= 0) {
                fake_fd_register_existing(fd, FAKE_INFO_PLIST, shadow);
            }
            return fd;
        }
    }
    if (kind == FAKE_CODE_RESOURCES) {
        const uint8_t* vbuf = nullptr;
        size_t vlen = 0;
        if (get_virtual_buf_for_kind(FAKE_CODE_RESOURCES, &vbuf, &vlen) && vlen > 0) {
            char crShadowPath[PATH_MAX] = {0};
            os_unfair_lock_lock(&g_cr_cache_lock);
            if (g_cr_shadow[0]) {
                strlcpy(crShadowPath, g_cr_shadow, sizeof(crShadowPath));
            }
            os_unfair_lock_unlock(&g_cr_cache_lock);
            int fd = -1;
            bool shadow = false;
            if (crShadowPath[0]) {
                fd = orig_open(crShadowPath, roFlags);
                if (fd >= 0) shadow = true;
            }
            if (fd < 0) {
                fd = orig_open("/dev/null", roFlags);
            }
            if (fd >= 0) {
                fake_fd_register_existing(fd, FAKE_CODE_RESOURCES, shadow);
            }
            return fd;
        }
    }
    if (kind == FAKE_UNITY_FW && g_uf_patch_cryptid && origPath && origPath[0]) {
        int fd = orig_open(origPath, oflag);
        if (fd >= 0) {
            fake_fd_register_existing(fd, FAKE_UNITY_FW, true);
        }
        return fd;
    }
    return -1;
}

static int hooked_open(const char* path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    if (is_jb_cpath(path)) {
        errno = ENOENT;
        return -1;
    }

    if ((oflag & O_ACCMODE) == O_RDONLY && orig_open) {
        FakeFdKind kind = match_mapped_bundle_kind(path);
        if (kind != FAKE_NONE) {
            int fd = open_mapped_bundle_fd(kind, path, oflag);
            if (fd >= 0) return fd;
        }
    }

    if (!orig_open) { errno = ENOSYS; return -1; }
    int fd = (oflag & O_CREAT) ? orig_open(path, oflag, mode) : orig_open(path, oflag);
    if (fd >= 0 && g_fake_fd_active.load(std::memory_order_acquire) > 0) {
        fake_fd_remove(fd);
    }
    return fd;
}

static int hooked_openat(int dirfd, const char* path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }

    char resolved[PATH_MAX];
    const char* checkPath = path;
    if (path && path[0] != '/' && dirfd != AT_FDCWD) {
        int gr = orig_fcntl ? orig_fcntl(dirfd, F_GETPATH, resolved) : fcntl(dirfd, F_GETPATH, resolved);
        if (gr == 0) {
            strlcat(resolved, "/", sizeof(resolved));
            strlcat(resolved, path, sizeof(resolved));
            checkPath = resolved;
        }
    }

    if (is_jb_cpath(checkPath)) {
        errno = ENOENT;
        return -1;
    }

    if ((oflag & O_ACCMODE) == O_RDONLY && orig_open) {
        FakeFdKind kind = match_mapped_bundle_kind(checkPath);
        if (kind != FAKE_NONE) {
            int fd = open_mapped_bundle_fd(kind, checkPath, oflag);
            if (fd >= 0) return fd;
        }
    }

    if (!orig_openat) { errno = ENOSYS; return -1; }
    int fd = (oflag & O_CREAT) ? orig_openat(dirfd, path, oflag, mode) : orig_openat(dirfd, path, oflag);
    if (fd >= 0 && g_fake_fd_active.load(std::memory_order_acquire) > 0) {
        fake_fd_remove(fd);
    }
    return fd;
}

static ssize_t hooked_read(int fd, void* buf, size_t nbyte) {
    FakeFdEntry entry{};
    if (fake_fd_lookup(fd, &entry)) {
        if (entry.kind == FAKE_UNITY_FW) {
            off_t curPos = orig_lseek ? orig_lseek(fd, 0, SEEK_CUR) : -1;
            ssize_t got = orig_read ? orig_read(fd, buf, nbyte) : -1;
            if (got > 0 && curPos >= 0) {
                overlay_uf_cryptid(buf, static_cast<size_t>(got), static_cast<uint64_t>(curPos));
            }
            return got;
        }
        if (entry.backedByShadow) {
            return orig_read ? orig_read(fd, buf, nbyte) : -1;
        }
        const uint8_t* vbuf = nullptr;
        size_t vlen = 0;
        if (get_virtual_buf_for_kind(entry.kind, &vbuf, &vlen)) {
            bool found = false;
            size_t startPos = 0;
            size_t take = 0;
            os_unfair_lock_lock(&g_fake_fd_lock);
            for (int i = 0; i < g_fake_fd_count; i++) {
                if (g_fake_fds[i].fd == fd) {
                    found = true;
                    startPos = g_fake_fds[i].pos;
                    size_t avail = (startPos < vlen) ? (vlen - startPos) : 0;
                    take = nbyte < avail ? nbyte : avail;
                    g_fake_fds[i].pos = startPos + take;
                    break;
                }
            }
            os_unfair_lock_unlock(&g_fake_fd_lock);
            if (found) {
                if (!buf && nbyte > 0) { errno = EFAULT; return -1; }
                if (take > 0) memcpy(buf, vbuf + startPos, take);
                return static_cast<ssize_t>(take);
            }
        }
    }
    return orig_read ? orig_read(fd, buf, nbyte) : -1;
}

static ssize_t hooked_pread(int fd, void* buf, size_t nbyte, off_t offset) {
    FakeFdEntry entry{};
    if (fake_fd_lookup(fd, &entry)) {
        if (entry.kind == FAKE_UNITY_FW) {
            ssize_t got = orig_pread ? orig_pread(fd, buf, nbyte, offset) : -1;
            if (got > 0 && offset >= 0) {
                overlay_uf_cryptid(buf, static_cast<size_t>(got), static_cast<uint64_t>(offset));
            }
            return got;
        }
        if (entry.backedByShadow) {
            return orig_pread ? orig_pread(fd, buf, nbyte, offset) : -1;
        }
        const uint8_t* vbuf = nullptr;
        size_t vlen = 0;
        if (get_virtual_buf_for_kind(entry.kind, &vbuf, &vlen)) {
            if (offset < 0) { errno = EINVAL; return -1; }
            if (!buf && nbyte > 0) { errno = EFAULT; return -1; }
            if (static_cast<size_t>(offset) >= vlen) return 0;
            size_t avail = vlen - static_cast<size_t>(offset);
            size_t take = nbyte < avail ? nbyte : avail;
            if (take > 0) memcpy(buf, vbuf + static_cast<size_t>(offset), take);
            return static_cast<ssize_t>(take);
        }
    }
    return orig_pread ? orig_pread(fd, buf, nbyte, offset) : -1;
}

static off_t hooked_lseek(int fd, off_t offset, int whence) {
    FakeFdEntry entry{};
    if (fake_fd_lookup(fd, &entry)) {
        if (entry.kind == FAKE_UNITY_FW || entry.backedByShadow) {
            return orig_lseek ? orig_lseek(fd, offset, whence) : -1;
        }
        const uint8_t* vbuf = nullptr;
        size_t vlen = 0;
        if (get_virtual_buf_for_kind(entry.kind, &vbuf, &vlen)) {
            bool found = false;
            int err = 0;
            off_t nextPos = -1;
            os_unfair_lock_lock(&g_fake_fd_lock);
            for (int i = 0; i < g_fake_fd_count; i++) {
                if (g_fake_fds[i].fd == fd) {
                    found = true;
                    int64_t base = 0;
                    if (whence == SEEK_SET) base = 0;
                    else if (whence == SEEK_CUR) base = static_cast<int64_t>(g_fake_fds[i].pos);
                    else if (whence == SEEK_END) base = static_cast<int64_t>(vlen);
                    else err = EINVAL;
                    if (err == 0) {
                        int64_t next = base + static_cast<int64_t>(offset);
                        if (next < 0) {
                            err = EINVAL;
                        } else {
                            g_fake_fds[i].pos = static_cast<size_t>(next);
                            nextPos = static_cast<off_t>(next);
                        }
                    }
                    break;
                }
            }
            os_unfair_lock_unlock(&g_fake_fd_lock);
            if (found) {
                if (err != 0) { errno = err; return -1; }
                return nextPos;
            }
        }
    }
    return orig_lseek ? orig_lseek(fd, offset, whence) : -1;
}

static int hooked_fstat(int fd, struct stat* st) {
    FakeFdEntry entry{};
    if (st && fake_fd_lookup(fd, &entry)) {
        int r = orig_fstat ? orig_fstat(fd, st) : 0;
        if (r == 0) {
            apply_consistent_stat_for_kind(entry.kind, st);
        }
        return r;
    }
    return orig_fstat ? orig_fstat(fd, st) : -1;
}

static int hooked_fcntl(int fd, int cmd, ...) {
    if (!orig_fcntl) { errno = ENOSYS; return -1; }

    if (cmd == F_GETPATH
#ifdef F_GETPATH_NOFIRMLINK
        || cmd == F_GETPATH_NOFIRMLINK
#endif
    ) {
        va_list ap;
        va_start(ap, cmd);
        char* outPath = va_arg(ap, char*);
        va_end(ap);

        FakeFdEntry entry{};
        if (outPath && fake_fd_lookup(fd, &entry)) {
            const char* realPath = real_bundle_path_for_kind(entry.kind);
            if (realPath) {
                strlcpy(outPath, realPath, MAXPATHLEN);
                return 0;
            }
        }
        return orig_fcntl(fd, cmd, outPath);
    }

    if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) {
        va_list ap;
        va_start(ap, cmd);
        int minFd = va_arg(ap, int);
        va_end(ap);

        int newFd = orig_fcntl(fd, cmd, minFd);
        if (newFd >= 0) {
            FakeFdEntry entry{};
            if (fake_fd_lookup(fd, &entry)) {
                fake_fd_register_existing(newFd, entry.kind, entry.backedByShadow);
            } else if (g_fake_fd_active.load(std::memory_order_acquire) > 0) {
                fake_fd_remove(newFd);
            }
        }
        return newFd;
    }

    switch (cmd) {
        case F_GETFD:
        case F_GETFL:
        case F_GETOWN:
#ifdef F_FULLFSYNC
        case F_FULLFSYNC:
#endif
#ifdef F_BARRIERFSYNC
        case F_BARRIERFSYNC:
#endif
#ifdef F_GETPROTECTIONCLASS
        case F_GETPROTECTIONCLASS:
#endif
#ifdef F_GETCONFINED
        case F_GETCONFINED:
#endif
            return orig_fcntl(fd, cmd);
        default: {
            va_list ap;
            va_start(ap, cmd);
            void* arg = va_arg(ap, void*);
            va_end(ap);
            return orig_fcntl(fd, cmd, arg);
        }
    }
}

static void* hooked_mmap(void* addr, size_t len, int prot, int flags, int fd, off_t offset) {
    FakeFdEntry entry{};
    if (orig_mmap && fake_fd_lookup(fd, &entry)) {
        if (entry.kind == FAKE_UNITY_FW) {
            bool wantOverlay = g_uf_patch_cryptid && g_uf_cryptid_off > 0 &&
                               offset >= 0 && (prot & PROT_EXEC) == 0 && len > 0 &&
                               static_cast<uint64_t>(offset) < g_uf_cryptid_off + 4 &&
                               static_cast<uint64_t>(offset) + static_cast<uint64_t>(len) > g_uf_cryptid_off;
            int effFlags = flags;
            if (wantOverlay && (flags & MAP_SHARED) && (prot & PROT_WRITE) == 0) {
                effFlags = (flags & ~MAP_SHARED) | MAP_PRIVATE;
            }
            void* mem = orig_mmap(addr, len, prot, effFlags, fd, offset);
            if (mem == MAP_FAILED && effFlags != flags) {
                mem = orig_mmap(addr, len, prot, flags, fd, offset);
                effFlags = flags;
            }
            bool patched = false;
            if (mem != MAP_FAILED && wantOverlay && (effFlags & MAP_PRIVATE)) {
                uint64_t mapStart = static_cast<uint64_t>(offset);
                uint64_t relOff = (g_uf_cryptid_off > mapStart) ? (g_uf_cryptid_off - mapStart) : 0;
                uintptr_t targetAddr = reinterpret_cast<uintptr_t>(mem) + static_cast<uintptr_t>(relOff);
                uintptr_t page = targetAddr & ~static_cast<uintptr_t>(0x3FFF);
                uintptr_t pageEnd = ((targetAddr + 3u) & ~static_cast<uintptr_t>(0x3FFF)) + 0x4000u;
                size_t pageLen = static_cast<size_t>(pageEnd - page);
                if (mprotect(reinterpret_cast<void*>(page), pageLen, PROT_READ | PROT_WRITE) == 0) {
                    overlay_uf_cryptid(mem, len, mapStart);
                    mprotect(reinterpret_cast<void*>(page), pageLen, prot);
                    patched = true;
                }
            }
#if ENABLE_SDK_DIAG
            {
                int se = errno;
                static std::atomic<uint32_t> s_mm_uf{0};
                uint32_t h = 0;
                if (compat_guard::sdk_diag_should_sample(s_mm_uf, &h)) {
                    compat_guard::sdk_diag_logf("hook_mmap", "hit=%u kind=UnityFramework off=%lld len=%zu prot=0x%x flags=0x%x->0x%x patched=%d ok=%d",
                                                 h, (long long)offset, len, prot, flags, effFlags, patched ? 1 : 0, (mem != MAP_FAILED) ? 1 : 0);
                }
                errno = se;
            }
#else
            (void)patched;
#endif
            return mem;
        }
        if (entry.backedByShadow) {
            void* mem = orig_mmap(addr, len, prot, flags, fd, offset);
#if ENABLE_SDK_DIAG
            {
                int se = errno;
                static std::atomic<uint32_t> s_mm_sh{0};
                uint32_t h = 0;
                if (compat_guard::sdk_diag_should_sample(s_mm_sh, &h)) {
                    compat_guard::sdk_diag_logf("hook_mmap", "hit=%u kind=%s shadow=1 off=%lld len=%zu ok=%d",
                                                 h, sdk_diag_fake_kind_name(entry.kind), (long long)offset, len, (mem != MAP_FAILED) ? 1 : 0);
                }
                errno = se;
            }
#endif
            return mem;
        }
        const uint8_t* vbuf = nullptr;
        size_t vlen = 0;
        if (get_virtual_buf_for_kind(entry.kind, &vbuf, &vlen)) {
            void* mem = orig_mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (mem != MAP_FAILED) {
                if (offset >= 0 && static_cast<size_t>(offset) < vlen) {
                    size_t avail = vlen - static_cast<size_t>(offset);
                    size_t to_copy = len < avail ? len : avail;
                    memcpy(mem, vbuf + static_cast<size_t>(offset), to_copy);
                }
                if ((prot & PROT_WRITE) == 0) {
                    mprotect(mem, len, prot);
                }
            }
#if ENABLE_SDK_DIAG
            {
                int se = errno;
                static std::atomic<uint32_t> s_mm_an{0};
                uint32_t h = 0;
                if (compat_guard::sdk_diag_should_sample(s_mm_an, &h)) {
                    compat_guard::sdk_diag_logf("hook_mmap", "hit=%u kind=%s anon=1 off=%lld len=%zu vlen=%zu ok=%d",
                                                 h, sdk_diag_fake_kind_name(entry.kind), (long long)offset, len, vlen, (mem != MAP_FAILED) ? 1 : 0);
                }
                errno = se;
            }
#endif
            return mem;
        }
    }
    return orig_mmap ? orig_mmap(addr, len, prot, flags, fd, offset) : MAP_FAILED;
}

static int hooked_close(int fd) {
    fake_fd_remove(fd);
    return orig_close ? orig_close(fd) : -1;
}

static int hooked_fclose(FILE* fp) {
    if (fp && g_fake_fd_active.load(std::memory_order_acquire) > 0) {
        int fd = fileno(fp);
        if (fd >= 0) {
            fake_fd_remove(fd);
        }
    }
    return orig_fclose ? orig_fclose(fp) : EOF;
}

static id make_compat_nsdata_for_path(id self, const char* p) {
    FakeFdKind kind = match_mapped_bundle_kind(p);
    const uint8_t* vbuf = nullptr;
    size_t vlen = 0;
    if (get_virtual_buf_for_kind(kind, &vbuf, &vlen)) {
#if ENABLE_SDK_DIAG
        {
            int se = errno;
            static std::atomic<uint32_t> s_nsd_virt{0};
            uint32_t h = 0;
            if (compat_guard::sdk_diag_should_sample(s_nsd_virt, &h)) {
                compat_guard::sdk_diag_logf("virt_nsdata", "hit=%u kind=%s len=%zu", h, sdk_diag_fake_kind_name(kind), vlen);
            }
            errno = se;
        }
#endif
        return [self isSubclassOfClass:[NSMutableData class]]
            ? [NSMutableData dataWithBytes:vbuf length:vlen]
            : [NSData dataWithBytes:vbuf length:vlen];
    }
    return nil;
}

static id patch_uf_nsdata_cryptid(id res) {
    if (!res || !g_uf_patch_cryptid || ![res isKindOfClass:[NSData class]]) return res;
    NSData* d = (NSData*)res;
    if (d.length < g_uf_cryptid_off + 4) return res;
    const uint8_t* bytes = static_cast<const uint8_t*>(d.bytes);
    if (!bytes) return res;
    uint32_t cur = 0;
    memcpy(&cur, bytes + g_uf_cryptid_off, sizeof(cur));
    if (cur != 0) return res;
    NSMutableData* md = [d mutableCopy];
    overlay_uf_cryptid(md.mutableBytes, md.length, 0);
#if ENABLE_SDK_DIAG
    {
        int se = errno;
        static std::atomic<uint32_t> s_nsd_uf{0};
        uint32_t h = 0;
        if (compat_guard::sdk_diag_should_sample(s_nsd_uf, &h)) {
            compat_guard::sdk_diag_logf("virt_nsdata", "hit=%u kind=UnityFramework patched_cryptid=1 len=%lu",
                                         h, (unsigned long)md.length);
        }
        errno = se;
    }
#endif
    return md;
}

static id hooked_dataWithFile(id self, SEL _cmd, NSString* path) {
    if (path) {
        const char* p = path.UTF8String;
        if (!caller_is_self_plugin(__builtin_return_address(0)) && is_jb_cpath(p)) return nil;
        if (id mapped = make_compat_nsdata_for_path(self, p)) return mapped;
    }
    id res = g_orig_dataWithFile ? ((id (*)(id, SEL, NSString*))g_orig_dataWithFile)(self, _cmd, path) : nil;
    if (res && path && g_uf_patch_cryptid && match_mapped_bundle_kind(path.UTF8String) == FAKE_UNITY_FW) {
        return patch_uf_nsdata_cryptid(res);
    }
    return res;
}

static IMP g_orig_dataWithFileOptsErr = nullptr;
static id hooked_dataWithFileOptsErr(id self, SEL _cmd, NSString* path, NSDataReadingOptions opts, NSError** err) {
    if (path) {
        const char* p = path.UTF8String;
        if (!caller_is_self_plugin(__builtin_return_address(0)) && is_jb_cpath(p)) {
            if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoSuchFileError userInfo:nil];
            return nil;
        }
        if (id mapped = make_compat_nsdata_for_path(self, p)) return mapped;
    }
    id res = g_orig_dataWithFileOptsErr
        ? ((id (*)(id, SEL, NSString*, NSDataReadingOptions, NSError**))g_orig_dataWithFileOptsErr)(self, _cmd, path, opts, err)
        : nil;
    if (res && path && g_uf_patch_cryptid && match_mapped_bundle_kind(path.UTF8String) == FAKE_UNITY_FW) {
        return patch_uf_nsdata_cryptid(res);
    }
    return res;
}

static IMP g_orig_dataWithURL = nullptr;
static id hooked_dataWithURL(id self, SEL _cmd, NSURL* url) {
    if (url && url.isFileURL) {
        const char* p = url.path.UTF8String;
        if (!caller_is_self_plugin(__builtin_return_address(0)) && is_jb_cpath(p)) return nil;
        if (id mapped = make_compat_nsdata_for_path(self, p)) return mapped;
    }
    id res = g_orig_dataWithURL ? ((id (*)(id, SEL, NSURL*))g_orig_dataWithURL)(self, _cmd, url) : nil;
    if (res && url && url.isFileURL && g_uf_patch_cryptid &&
        match_mapped_bundle_kind(url.path.UTF8String) == FAKE_UNITY_FW) {
        return patch_uf_nsdata_cryptid(res);
    }
    return res;
}

static IMP g_orig_dataWithURLOptsErr = nullptr;
static id hooked_dataWithURLOptsErr(id self, SEL _cmd, NSURL* url, NSDataReadingOptions opts, NSError** err) {
    if (url && url.isFileURL) {
        const char* p = url.path.UTF8String;
        if (!caller_is_self_plugin(__builtin_return_address(0)) && is_jb_cpath(p)) {
            if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoSuchFileError userInfo:nil];
            return nil;
        }
        if (id mapped = make_compat_nsdata_for_path(self, p)) return mapped;
    }
    id res = g_orig_dataWithURLOptsErr
        ? ((id (*)(id, SEL, NSURL*, NSDataReadingOptions, NSError**))g_orig_dataWithURLOptsErr)(self, _cmd, url, opts, err)
        : nil;
    if (res && url && url.isFileURL && g_uf_patch_cryptid &&
        match_mapped_bundle_kind(url.path.UTF8String) == FAKE_UNITY_FW) {
        return patch_uf_nsdata_cryptid(res);
    }
    return res;
}

static IMP g_orig_stringWithFileEncErr = nullptr;
static id hooked_stringWithFileEncErr(id self, SEL _cmd, NSString* path, NSStringEncoding enc, NSError** err) {
    if (path) {
        const char* p = path.UTF8String;
        if (!caller_is_self_plugin(__builtin_return_address(0)) && is_jb_cpath(p)) {
            if (err) *err = [NSError errorWithDomain:NSCocoaErrorDomain code:NSFileReadNoSuchFileError userInfo:nil];
            return nil;
        }
        const uint8_t* vbuf = nullptr;
        size_t vlen = 0;
        if (match_mapped_bundle_kind(p) == FAKE_CODE_RESOURCES &&
            get_virtual_buf_for_kind(FAKE_CODE_RESOURCES, &vbuf, &vlen)) {
            NSString* s = [[NSString alloc] initWithBytes:vbuf length:vlen encoding:enc];
            if (s) {
                return [self isSubclassOfClass:[NSMutableString class]] ? [s mutableCopy] : s;
            }
        }
    }
    return g_orig_stringWithFileEncErr
        ? ((id (*)(id, SEL, NSString*, NSStringEncoding, NSError**))g_orig_stringWithFileEncErr)(self, _cmd, path, enc, err)
        : nil;
}

static os_unfair_lock g_hidden_win_lock = OS_UNFAIR_LOCK_INIT;
static const void* g_hidden_win_ptrs[8] = {nullptr};
static int g_hidden_win_count = 0;
static std::atomic<int> g_hidden_win_active{0};

void register_hidden_window(id window) {
    if (!window) return;
    const void* p = (__bridge const void*)window;
    os_unfair_lock_lock(&g_hidden_win_lock);
    bool exists = false;
    for (int i = 0; i < g_hidden_win_count; i++) {
        if (g_hidden_win_ptrs[i] == p) { exists = true; break; }
    }
    if (!exists && g_hidden_win_count < 8) {
        g_hidden_win_ptrs[g_hidden_win_count++] = p;
        g_hidden_win_active.store(g_hidden_win_count, std::memory_order_release);
    }
    os_unfair_lock_unlock(&g_hidden_win_lock);
}

bool is_hidden_window(id window) {
    if (!window) return false;
    const void* p = (__bridge const void*)window;
    bool found = false;
    os_unfair_lock_lock(&g_hidden_win_lock);
    for (int i = 0; i < g_hidden_win_count; i++) {
        if (g_hidden_win_ptrs[i] == p) { found = true; break; }
    }
    os_unfair_lock_unlock(&g_hidden_win_lock);
    if (found) return true;
    const char* cls = class_getName([window class]);
    return cls && strcmp(cls, "BobPassThroughWindow") == 0;
}

#if ENABLE_WINDOW_HIDE
static uintptr_t g_uikit_text_start = 0;
static uintptr_t g_uikit_text_end = 0;

static void init_uikit_text_range(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        uint32_t n = orig_dyld_image_count ? orig_dyld_image_count() : _dyld_image_count();
        for (uint32_t i = 0; i < n; i++) {
            const char* name = orig_dyld_get_image_name ? orig_dyld_get_image_name(i) : _dyld_get_image_name(i);
            if (!name) continue;
            if (!strstr(name, "UIKitCore") && !strstr(name, "UIKit.framework/UIKit")) continue;
            const struct mach_header* mh = orig_dyld_get_image_header ? orig_dyld_get_image_header(i) : _dyld_get_image_header(i);
            intptr_t slide = orig_dyld_get_image_vmaddr_slide ? orig_dyld_get_image_vmaddr_slide(i) : _dyld_get_image_vmaddr_slide(i);
            if (!mh || mh->magic != MH_MAGIC_64) continue;
            auto* hdr = reinterpret_cast<const struct mach_header_64*>(mh);
            uintptr_t cur = reinterpret_cast<uintptr_t>(hdr) + sizeof(struct mach_header_64);
            uintptr_t end = cur + hdr->sizeofcmds;
            for (uint32_t c = 0; c < hdr->ncmds && cur + sizeof(struct load_command) <= end; c++) {
                auto* lc = reinterpret_cast<const struct load_command*>(cur);
                if (lc->cmdsize == 0 || cur + lc->cmdsize > end) break;
                if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                    auto* seg = reinterpret_cast<const struct segment_command_64*>(cur);
                    if (strcmp(seg->segname, SEG_TEXT) == 0) {
                        g_uikit_text_start = static_cast<uintptr_t>(seg->vmaddr) + static_cast<uintptr_t>(slide);
                        g_uikit_text_end = g_uikit_text_start + static_cast<uintptr_t>(seg->vmsize);
                        return;
                    }
                }
                cur += lc->cmdsize;
            }
        }
    });
}

static bool caller_is_uikit(const void* retAddr) {
    if (!retAddr) return false;
    uintptr_t a = reinterpret_cast<uintptr_t>(retAddr);
    if (g_uikit_text_start && a >= g_uikit_text_start && a < g_uikit_text_end) {
        return true;
    }
    Dl_info info{};
    int ok = orig_dladdr ? orig_dladdr(retAddr, &info) : dladdr(retAddr, &info);
    if (ok != 0 && info.dli_fname) {
        // 排除 Foundation(KVC) / CoreFoundation(__invoking___/NSInvocation) / libobjc(performSelector:)
        if (strstr(info.dli_fname, "Foundation.framework") != nullptr ||
            strstr(info.dli_fname, "CoreFoundation.framework") != nullptr ||
            strstr(info.dli_fname, "libobjc.") != nullptr) {
            return false;
        }
        // 仅放行真实 UIKit/窗口合成系统框架
        if (strstr(info.dli_fname, "UIKitCore") != nullptr ||
            strstr(info.dli_fname, "UIKit.framework") != nullptr ||
            strstr(info.dli_fname, "UIKitServices") != nullptr ||
            strstr(info.dli_fname, "QuartzCore") != nullptr ||
            strstr(info.dli_fname, "FrontBoardServices") != nullptr ||
            strstr(info.dli_fname, "BoardServices") != nullptr ||
            strstr(info.dli_fname, "BackBoardServices") != nullptr ||
            strstr(info.dli_fname, "SpringBoardServices") != nullptr ||
            strstr(info.dli_fname, "TextInputUI") != nullptr) {
            return true;
        }
    }
    return false;
}

static NSArray<UIWindow*>* filter_hidden_windows(NSArray<UIWindow*>* wins) {
    if (!wins || wins.count == 0) return wins;
    bool hasHidden = false;
    for (id w in wins) {
        if ([w isKindOfClass:[UIWindow class]] && is_hidden_window(w)) { hasHidden = true; break; }
    }
    if (!hasHidden) return wins;
    NSMutableArray<UIWindow*>* res = [NSMutableArray arrayWithCapacity:wins.count];
    for (id w in wins) {
        if (!([w isKindOfClass:[UIWindow class]] && is_hidden_window(w))) {
            [res addObject:w];
        }
    }
    return res;
}

static id filter_hidden_windows_recursive(id val, int depth) {
    if (!val || depth > 3) return val;
    if ([val isKindOfClass:[NSArray class]]) {
        NSArray* arr = (NSArray*)val;
        bool changed = false;
        NSMutableArray* out = [NSMutableArray arrayWithCapacity:arr.count];
        for (id item in arr) {
            if ([item isKindOfClass:[UIWindow class]] && is_hidden_window(item)) {
                changed = true;
                continue;
            }
            id sub = filter_hidden_windows_recursive(item, depth + 1);
            if (sub != item) changed = true;
            if (sub) [out addObject:sub];
        }
        return changed ? out : val;
    }
    if ([val isKindOfClass:[NSSet class]]) {
        NSSet* set = (NSSet*)val;
        bool changed = false;
        NSMutableSet* out = [NSMutableSet setWithCapacity:set.count];
        for (id item in set) {
            if ([item isKindOfClass:[UIWindow class]] && is_hidden_window(item)) {
                changed = true;
                continue;
            }
            id sub = filter_hidden_windows_recursive(item, depth + 1);
            if (sub != item) changed = true;
            if (sub) [out addObject:sub];
        }
        return changed ? out : val;
    }
    return val;
}

static IMP g_orig_app_windows = nullptr;
static NSArray<UIWindow*>* hooked_app_windows(id self, SEL _cmd) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    NSArray<UIWindow*>* orig = g_orig_app_windows
        ? ((NSArray<UIWindow*>* (*)(id, SEL))g_orig_app_windows)(self, _cmd)
        : nil;
    if (!guard.first || !orig || g_hidden_win_active.load(std::memory_order_acquire) == 0 ||
        caller_is_uikit(__builtin_return_address(0))) return orig;
    return filter_hidden_windows(orig);
}

static IMP g_orig_scene_windows = nullptr;
static NSArray<UIWindow*>* hooked_scene_windows(id self, SEL _cmd) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    NSArray<UIWindow*>* orig = g_orig_scene_windows
        ? ((NSArray<UIWindow*>* (*)(id, SEL))g_orig_scene_windows)(self, _cmd)
        : nil;
    if (!guard.first || !orig || g_hidden_win_active.load(std::memory_order_acquire) == 0 ||
        caller_is_uikit(__builtin_return_address(0))) return orig;
    return filter_hidden_windows(orig);
}

static UIWindow* pick_visible_non_hidden_window(NSArray<UIWindow*>* wins) {
    if (!wins) return nil;
    UIWindow* fallback = nil;
    for (UIWindow* w in wins) {
        if (is_hidden_window(w)) continue;
        if (!fallback) fallback = w;
        if (!w.hidden) return w;
    }
    return fallback;
}

static IMP g_orig_app_keyWindow = nullptr;
static UIWindow* hooked_app_keyWindow(id self, SEL _cmd) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    UIWindow* kw = g_orig_app_keyWindow
        ? ((UIWindow* (*)(id, SEL))g_orig_app_keyWindow)(self, _cmd)
        : nil;
    if (!guard.first || !kw || g_hidden_win_active.load(std::memory_order_acquire) == 0 ||
        !is_hidden_window(kw) || caller_is_uikit(__builtin_return_address(0))) return kw;
    NSArray<UIWindow*>* wins = g_orig_app_windows
        ? ((NSArray<UIWindow*>* (*)(id, SEL))g_orig_app_windows)(self, @selector(windows))
        : nil;
    return pick_visible_non_hidden_window(wins);
}

static IMP g_orig_scene_keyWindow = nullptr;
static UIWindow* hooked_scene_keyWindow(id self, SEL _cmd) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    UIWindow* kw = g_orig_scene_keyWindow
        ? ((UIWindow* (*)(id, SEL))g_orig_scene_keyWindow)(self, _cmd)
        : nil;
    if (!guard.first || !kw || g_hidden_win_active.load(std::memory_order_acquire) == 0 ||
        !is_hidden_window(kw) || caller_is_uikit(__builtin_return_address(0))) return kw;
    NSArray<UIWindow*>* wins = g_orig_scene_windows
        ? ((NSArray<UIWindow*>* (*)(id, SEL))g_orig_scene_windows)(self, @selector(windows))
        : nil;
    return pick_visible_non_hidden_window(wins);
}

static id filter_kvc_window_result(id self, NSString* key, id res, bool isScene) {
    if (!res || !key || g_hidden_win_active.load(std::memory_order_acquire) == 0) return res;
    if ([key isEqualToString:@"windows"] || [key containsString:@"windows"]) {
        return filter_hidden_windows_recursive(res, 0);
    }
    if (([key isEqualToString:@"keyWindow"] || [key hasSuffix:@".keyWindow"]) &&
        [res isKindOfClass:[UIWindow class]] && is_hidden_window(res)) {
        NSArray<UIWindow*>* wins = nullptr;
        if (isScene) {
            wins = g_orig_scene_windows
                ? ((NSArray<UIWindow*>* (*)(id, SEL))g_orig_scene_windows)(self, @selector(windows))
                : nil;
        } else {
            wins = g_orig_app_windows
                ? ((NSArray<UIWindow*>* (*)(id, SEL))g_orig_app_windows)(self, @selector(windows))
                : nil;
        }
        return pick_visible_non_hidden_window(wins);
    }
    return res;
}

static IMP g_orig_app_valueForKey = nullptr;
static id hooked_app_valueForKey(id self, SEL _cmd, NSString* key) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    id res = g_orig_app_valueForKey
        ? ((id (*)(id, SEL, NSString*))g_orig_app_valueForKey)(self, _cmd, key)
        : nil;
    if (!guard.first || caller_is_uikit(__builtin_return_address(0))) return res;
    return filter_kvc_window_result(self, key, res, false);
}

static IMP g_orig_app_valueForKeyPath = nullptr;
static id hooked_app_valueForKeyPath(id self, SEL _cmd, NSString* keyPath) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    id res = g_orig_app_valueForKeyPath
        ? ((id (*)(id, SEL, NSString*))g_orig_app_valueForKeyPath)(self, _cmd, keyPath)
        : nil;
    if (!guard.first || caller_is_uikit(__builtin_return_address(0))) return res;
    return filter_kvc_window_result(self, keyPath, res, false);
}

static IMP g_orig_scene_valueForKey = nullptr;
static id hooked_scene_valueForKey(id self, SEL _cmd, NSString* key) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    id res = g_orig_scene_valueForKey
        ? ((id (*)(id, SEL, NSString*))g_orig_scene_valueForKey)(self, _cmd, key)
        : nil;
    if (!guard.first || caller_is_uikit(__builtin_return_address(0))) return res;
    return filter_kvc_window_result(self, key, res, true);
}

static IMP g_orig_scene_valueForKeyPath = nullptr;
static id hooked_scene_valueForKeyPath(id self, SEL _cmd, NSString* keyPath) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    id res = g_orig_scene_valueForKeyPath
        ? ((id (*)(id, SEL, NSString*))g_orig_scene_valueForKeyPath)(self, _cmd, keyPath)
        : nil;
    if (!guard.first || caller_is_uikit(__builtin_return_address(0))) return res;
    return filter_kvc_window_result(self, keyPath, res, true);
}

static IMP g_orig_window_allWindows = nullptr;
static NSArray<UIWindow*>* hooked_window_allWindows(id self, SEL _cmd, BOOL allWindows, BOOL onlyVisible) {
    static thread_local int t_depth = 0;
    ReentryGuard guard(t_depth);
    NSArray<UIWindow*>* orig = g_orig_window_allWindows
        ? ((NSArray<UIWindow*>* (*)(id, SEL, BOOL, BOOL))g_orig_window_allWindows)(self, _cmd, allWindows, onlyVisible)
        : nil;
    if (!guard.first || !orig || g_hidden_win_active.load(std::memory_order_acquire) == 0 ||
        caller_is_uikit(__builtin_return_address(0))) return orig;
    return filter_hidden_windows(orig);
}
#endif // ENABLE_WINDOW_HIDE

static NSString* upper_md5_hex(const void* data, CC_LONG len) {
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CC_MD5(data, len, digest);
#pragma clang diagnostic pop
    NSMutableString* s = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) {
        [s appendFormat:@"%02X", digest[i]];
    }
    return s;
}

static dispatch_semaphore_t get_sdk_wake_sem(void) {
    static dispatch_semaphore_t s_sem = nullptr;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        s_sem = dispatch_semaphore_create(0);
    });
    return s_sem;
}

static std::atomic<bool> g_sdk_sem_pending{false};

static void signal_sdk_guard_watcher(void) {
    bool expected = false;
    if (g_sdk_sem_pending.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        dispatch_semaphore_signal(get_sdk_wake_sem());
    }
}

static std::atomic<bool> g_sdk_watcher_running{false};
static std::atomic<bool> g_sdk_async_pending{false};

static void on_dyld_image_added(const struct mach_header* mh, intptr_t slide) {
    (void)mh;
    (void)slide;
    g_dyld_cache_dirty.store(true, std::memory_order_release);
    if (is_sdk_guards_installed()) return;
    // 严禁在 dyld 回调持锁期间同步调用 install_sdk_guards()/dladdr()，避免 AB-BA 死锁
    signal_sdk_guard_watcher();
    if (!g_sdk_watcher_running.load(std::memory_order_acquire)) {
        bool expected = false;
        if (g_sdk_async_pending.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
                g_sdk_async_pending.store(false, std::memory_order_release);
                if (!is_sdk_guards_installed()) {
                    install_sdk_guards();
                }
            });
        }
    }
}

#if ENABLE_MAIN_HEADER_COMPAT
static void init_orig_balls_compat_image(void) {
    if (g_orig_balls_mh) return;
    if (orig_dyld_get_image_header) {
        g_real_main_mh = orig_dyld_get_image_header(0);
    }
    if (kOrigBallsBin_len < sizeof(struct mach_header_64)) return;

    uint64_t text_vmaddr = 0x100000000ULL;
    uint64_t max_vm_end = 0;
    {
        auto* rawHdr = reinterpret_cast<const struct mach_header_64*>(kOrigBallsBin);
        if (rawHdr->magic == MH_MAGIC_64) {
            size_t cur = sizeof(struct mach_header_64);
            size_t end = cur + rawHdr->sizeofcmds;
            if (end > kOrigBallsBin_len) end = kOrigBallsBin_len;
            for (uint32_t i = 0; i < rawHdr->ncmds && cur + sizeof(struct load_command) <= end; i++) {
                auto* lc = reinterpret_cast<const struct load_command*>(kOrigBallsBin + cur);
                if (lc->cmdsize == 0 || cur + lc->cmdsize > end) break;
                if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                    auto* seg = reinterpret_cast<const struct segment_command_64*>(kOrigBallsBin + cur);
                    if (strcmp(seg->segname, SEG_TEXT) == 0) {
                        text_vmaddr = seg->vmaddr;
                    }
                    if (strcmp(seg->segname, "__PAGEZERO") != 0 && seg->vmsize > 0) {
                        uint64_t segEnd = seg->vmaddr + seg->vmsize;
                        if (segEnd > max_vm_end) max_vm_end = segEnd;
                    }
                } else if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
                    auto* ucmd = reinterpret_cast<const struct uuid_command*>(kOrigBallsBin + cur);
                    memcpy(g_orig_balls_uuid, ucmd->uuid, sizeof(g_orig_balls_uuid));
                    g_has_orig_balls_uuid = true;
                }
                cur += lc->cmdsize;
            }
        }
    }

    size_t mapLen = kOrigBallsBin_len;
    if (max_vm_end > text_vmaddr) {
        uint64_t vmSpan = max_vm_end - text_vmaddr;
        if (vmSpan > mapLen && vmSpan <= 16u * 1024u * 1024u) {
            mapLen = static_cast<size_t>(vmSpan);
        }
    }
    mapLen = (mapLen + 0x3FFFu) & ~static_cast<size_t>(0x3FFFu);

    void* mem = orig_mmap
        ? orig_mmap(nullptr, mapLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
        : mmap(nullptr, mapLen, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED || !mem) return;
    memcpy(mem, kOrigBallsBin, kOrigBallsBin_len);

    (void)mprotect(mem, mapLen, PROT_READ);
    auto* hdr = reinterpret_cast<const struct mach_header_64*>(mem);
    if (hdr->magic == MH_MAGIC_64) {
        uintptr_t cur = reinterpret_cast<uintptr_t>(mem) + sizeof(struct mach_header_64);
        uintptr_t end = cur + hdr->sizeofcmds;
        uintptr_t max_end = reinterpret_cast<uintptr_t>(mem) + kOrigBallsBin_len;
        if (end > max_end) end = max_end;
        for (uint32_t i = 0; i < hdr->ncmds && cur + sizeof(struct load_command) <= end; i++) {
            auto* lc = reinterpret_cast<const struct load_command*>(cur);
            if (lc->cmdsize == 0 || cur + lc->cmdsize > end) break;
            if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                auto* seg = reinterpret_cast<const struct segment_command_64*>(cur);
                if ((seg->initprot & VM_PROT_WRITE) != 0 && seg->vmsize > 0 && seg->vmaddr >= text_vmaddr) {
                    uint64_t rel = seg->vmaddr - text_vmaddr;
                    if (rel < mapLen) {
                        size_t rwLen = static_cast<size_t>(seg->vmsize);
                        if (rel + rwLen > mapLen) rwLen = mapLen - static_cast<size_t>(rel);
                        uintptr_t rwStart = (reinterpret_cast<uintptr_t>(mem) + static_cast<uintptr_t>(rel)) & ~static_cast<uintptr_t>(0x3FFFu);
                        uintptr_t rwEnd = (reinterpret_cast<uintptr_t>(mem) + static_cast<uintptr_t>(rel + rwLen) + 0x3FFFu) & ~static_cast<uintptr_t>(0x3FFFu);
                        if (rwEnd > reinterpret_cast<uintptr_t>(mem) + mapLen) {
                            rwEnd = reinterpret_cast<uintptr_t>(mem) + mapLen;
                        }
                        if (rwEnd > rwStart) {
                            (void)mprotect(reinterpret_cast<void*>(rwStart), static_cast<size_t>(rwEnd - rwStart), PROT_READ | PROT_WRITE);
                        }
                    }
                }
            }
            cur += lc->cmdsize;
        }
    }
    g_orig_balls_mh = reinterpret_cast<const struct mach_header*>(mem);
    g_orig_balls_slide = static_cast<intptr_t>(reinterpret_cast<uintptr_t>(mem) - static_cast<uintptr_t>(text_vmaddr));
    g_orig_balls_map_len = mapLen;
}
#endif

void install_l1_env_guards() {
    static dispatch_once_t l1Once;
    dispatch_once(&l1Once, ^{
        // 记录本插件镜像基址与文件名，确保 dyld 枚举及 loadedImageNames 稳定过滤
        Dl_info selfInfo{};
        if (dladdr(reinterpret_cast<const void*>(&install_l1_env_guards), &selfInfo) != 0) {
            g_self_mh = reinterpret_cast<const struct mach_header*>(selfInfo.dli_fbase);
            if (selfInfo.dli_fname) {
                const char* slash = strrchr(selfInfo.dli_fname, '/');
                const char* bname = slash ? (slash + 1) : selfInfo.dli_fname;
                strlcpy(g_self_image_base, bname, sizeof(g_self_image_base));
            }
        }
        if (g_self_mh) {
            inspect_image_segments(g_self_mh, g_self_vm_segs, 8, &g_self_vm_seg_count, nullptr);
        }

        // +load 阶段立即对齐原版签名 MD5 基线（不依赖 UnityFramework）
        NSString* cmsMd5 = upper_md5_hex(kOrigCmsPayload, sizeof(kOrigCmsPayload));
        NSString* entMd5 = upper_md5_hex(kOrigEntPayload, sizeof(kOrigEntPayload));
        NSUserDefaults* ud = [NSUserDefaults standardUserDefaults];
        [ud setObject:cmsMd5 forKey:@"CurrentCMSBlobMD5"];
        [ud setObject:cmsMd5 forKey:@"HistoricCMSBlobMD5"];
        [ud setObject:entMd5 forKey:@"CurrentEntitlementBlobMD5"];
        [ud setObject:entMd5 forKey:@"HistoricEntitlementBlobMD5"];

        // 预先通过 dlsym 解析真实系统地址，防止 orig_* 指向某镜像的 stub_helper 触发 dyld_stub_binder 覆写回原地址
        orig_dyld_image_count = (uint32_t (*)(void))dlsym(RTLD_DEFAULT, "_dyld_image_count");
        orig_dyld_get_image_name = (const char* (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
        orig_dyld_get_image_header = (const struct mach_header* (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_header");
        orig_dyld_get_image_vmaddr_slide = (intptr_t (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_vmaddr_slide");
        orig_dyld_register_func_for_add_image = (void (*)(void (*)(const struct mach_header*, intptr_t)))dlsym(RTLD_DEFAULT, "_dyld_register_func_for_add_image");
        orig_task_info = (kern_return_t (*)(task_name_t, task_flavor_t, task_info_t, mach_msg_type_number_t*))dlsym(RTLD_DEFAULT, "task_info");
        orig_dladdr = (int (*)(const void*, Dl_info*))dlsym(RTLD_DEFAULT, "dladdr");
        orig_dlsym = (void* (*)(void*, const char*))dlsym(RTLD_DEFAULT, "dlsym");
#if ENABLE_VM_REGION_HOOK
        orig_vm_region_64 = (kern_return_t (*)(vm_map_t, vm_address_t*, vm_size_t*, vm_region_flavor_t,
                                              vm_region_info_t, mach_msg_type_number_t*, mach_port_t*))dlsym(RTLD_DEFAULT, "vm_region_64");
        orig_vm_region_recurse_64 = (kern_return_t (*)(vm_map_t, vm_address_t*, vm_size_t*, uint32_t*,
                                                      vm_region_recurse_info_t, mach_msg_type_number_t*))dlsym(RTLD_DEFAULT, "vm_region_recurse_64");
        orig_mach_vm_region = (kern_return_t (*)(vm_map_t, mach_vm_address_t*, mach_vm_size_t*, vm_region_flavor_t,
                                                vm_region_info_t, mach_msg_type_number_t*, mach_port_t*))dlsym(RTLD_DEFAULT, "mach_vm_region");
        orig_mach_vm_region_recurse = (kern_return_t (*)(vm_map_t, mach_vm_address_t*, mach_vm_size_t*, uint32_t*,
                                                        vm_region_recurse_info_t, mach_msg_type_number_t*))dlsym(RTLD_DEFAULT, "mach_vm_region_recurse");
#endif
        orig_sysctl = (int (*)(int*, u_int, void*, size_t*, void*, size_t))dlsym(RTLD_DEFAULT, "sysctl");
        orig_isatty = (int (*)(int))dlsym(RTLD_DEFAULT, "isatty");
        orig_getppid = (pid_t (*)(void))dlsym(RTLD_DEFAULT, "getppid");
        orig_ioctl = (int (*)(int, unsigned long, ...))dlsym(RTLD_DEFAULT, "ioctl");
        orig_stat = (int (*)(const char*, struct stat*))dlsym(RTLD_DEFAULT, "stat");
        orig_lstat = (int (*)(const char*, struct stat*))dlsym(RTLD_DEFAULT, "lstat");
        orig_access = (int (*)(const char*, int))dlsym(RTLD_DEFAULT, "access");
        orig_fopen = (FILE* (*)(const char*, const char*))dlsym(RTLD_DEFAULT, "fopen");
        orig_fclose = (int (*)(FILE*))dlsym(RTLD_DEFAULT, "fclose");
        orig_opendir = (DIR* (*)(const char*))dlsym(RTLD_DEFAULT, "opendir");
        orig_open = (int (*)(const char*, int, ...))dlsym(RTLD_DEFAULT, "open");
        orig_openat = (int (*)(int, const char*, int, ...))dlsym(RTLD_DEFAULT, "openat");
        orig_read = (ssize_t (*)(int, void*, size_t))dlsym(RTLD_DEFAULT, "read");
        orig_pread = (ssize_t (*)(int, void*, size_t, off_t))dlsym(RTLD_DEFAULT, "pread");
        orig_lseek = (off_t (*)(int, off_t, int))dlsym(RTLD_DEFAULT, "lseek");
        orig_fstat = (int (*)(int, struct stat*))dlsym(RTLD_DEFAULT, "fstat");
        orig_fcntl = (int (*)(int, int, ...))dlsym(RTLD_DEFAULT, "fcntl");
        orig_mmap = (void* (*)(void*, size_t, int, int, int, off_t))dlsym(RTLD_DEFAULT, "mmap");
        orig_close = (int (*)(int))dlsym(RTLD_DEFAULT, "close");
        orig_sysctlbyname = (int (*)(const char*, void*, size_t*, void*, size_t))dlsym(RTLD_DEFAULT, "sysctlbyname");
        orig_getenv = (char* (*)(const char*))dlsym(RTLD_DEFAULT, "getenv");
        orig_readlink = (ssize_t (*)(const char*, char*, size_t))dlsym(RTLD_DEFAULT, "readlink");
        orig_statfs = (int (*)(const char*, struct statfs*))dlsym(RTLD_DEFAULT, "statfs");
        orig_readdir = (struct dirent* (*)(DIR*))dlsym(RTLD_DEFAULT, "readdir");
        orig_dlopen = (void* (*)(const char*, int))dlsym(RTLD_DEFAULT, "dlopen");
        orig_getifaddrs = (int (*)(struct ifaddrs**))dlsym(RTLD_DEFAULT, "getifaddrs");
        orig_copyProxySettings = (CFDictionaryRef (*)(void))dlsym(RTLD_DEFAULT, "CFNetworkCopySystemProxySettings");
        orig_CFBundleGetInfoDictionary = (CFDictionaryRef (*)(CFBundleRef))dlsym(RTLD_DEFAULT, "CFBundleGetInfoDictionary");
#if ENABLE_SIG_ENT_COMPAT
        orig_SecTaskCopyValueForEntitlement = (CFTypeRef (*)(void*, CFStringRef, CFErrorRef*))dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
        orig_SecTaskCopyValuesForEntitlements = (CFDictionaryRef (*)(void*, CFArrayRef, CFErrorRef*))dlsym(RTLD_DEFAULT, "SecTaskCopyValuesForEntitlements");
        orig_SecTaskCopySigningIdentifier = (CFStringRef (*)(void*, CFErrorRef*))dlsym(RTLD_DEFAULT, "SecTaskCopySigningIdentifier");
        orig_csops = (int (*)(pid_t, unsigned int, void*, size_t))dlsym(RTLD_DEFAULT, "csops");
        orig_csops_audittoken = (int (*)(pid_t, unsigned int, void*, size_t, void*))dlsym(RTLD_DEFAULT, "csops_audittoken");
#endif
#if ENABLE_IMP_HOOK
        orig_class_getMethodImplementation = (IMP (*)(Class, SEL))dlsym(RTLD_DEFAULT, "class_getMethodImplementation");
#endif
#if ENABLE_METH_IMP_HOOK
        orig_method_getImplementation = (IMP (*)(Method))dlsym(RTLD_DEFAULT, "method_getImplementation");
#endif

        init_bundle_compat_assets();
#if ENABLE_SIG_ENT_COMPAT
        init_sig_ent_compat();
#endif
#if ENABLE_MAIN_HEADER_COMPAT
        init_orig_balls_compat_image();
        if (g_real_main_mh) {
            SelfVmSeg mainSegs[8] = {};
            int mainSegN = 0;
            inspect_image_segments(g_real_main_mh, mainSegs, 8, &mainSegN, &g_real_main_text_end);
            uintptr_t maxEnd = g_real_main_text_end;
            for (int i = 0; i < mainSegN; i++) {
                if (mainSegs[i].end > maxEnd) maxEnd = mainSegs[i].end;
            }
            g_real_main_img_end = maxEnd;
        }
#endif

        bob_log::logf("[AC-BYPASS] L1 env guards active; shadow=%s info=%s cr=%s uf_crypt=%d",
                      g_balls_shadow, g_info_shadow, g_cr_shadow, g_uf_patch_cryptid ? 1 : 0);
        bob_log::logf("[AC-BYPASS] L1 switches: ENV=%d G_DYLD=%d G_PROC=%d G_FILE=%d REBINDS=%d IFADDRS=%d SHUMEI=%d SWZ_BOTH=%d VM_REG=%d SIG_ENT=%d",
                      ENABLE_L1_ENV_GUARDS, L1_G_DYLD, L1_G_PROC, L1_G_FILE, ADD_ON_REBINDS,
                      ENABLE_IFADDRS_HOOK, ADD_ON_SHUMEI, ADD_ON_SWZ_BOTH, ENABLE_VM_REGION_HOOK, ENABLE_SIG_ENT_COMPAT);

#if ENABLE_L1_ENV_GUARDS
        struct rebinding rebinds[64];
        size_t nRebinds = 0;
        auto pushRebind = [&](const char* name, void* hook, void** origPtr) {
            if (nRebinds < sizeof(rebinds) / sizeof(rebinds[0])) {
                rebinds[nRebinds++] = {name, hook, origPtr};
            }
        };
#if L1_G_DYLD
#if ADD_ON_DYLD_FIX
        pushRebind("dyld_image_count", (void*)hooked_dyld_image_count, (void**)&orig_dyld_image_count);
        pushRebind("dyld_get_image_name", (void*)hooked_dyld_get_image_name, (void**)&orig_dyld_get_image_name);
        pushRebind("dyld_get_image_header", (void*)hooked_dyld_get_image_header, (void**)&orig_dyld_get_image_header);
        pushRebind("dyld_get_image_vmaddr_slide", (void*)hooked_dyld_get_image_vmaddr_slide, (void**)&orig_dyld_get_image_vmaddr_slide);
#else
        pushRebind("_dyld_image_count", (void*)hooked_dyld_image_count, (void**)&orig_dyld_image_count);
        pushRebind("_dyld_get_image_name", (void*)hooked_dyld_get_image_name, (void**)&orig_dyld_get_image_name);
        pushRebind("_dyld_get_image_header", (void*)hooked_dyld_get_image_header, (void**)&orig_dyld_get_image_header);
        pushRebind("_dyld_get_image_vmaddr_slide", (void*)hooked_dyld_get_image_vmaddr_slide, (void**)&orig_dyld_get_image_vmaddr_slide);
#endif
        pushRebind("_dyld_register_func_for_add_image", (void*)hooked_dyld_register_func_for_add_image, (void**)&orig_dyld_register_func_for_add_image);
        pushRebind("task_info", (void*)hooked_task_info, (void**)&orig_task_info);
        pushRebind("dladdr", (void*)hooked_dladdr, (void**)&orig_dladdr);
        if (orig_dlsym) pushRebind("dlsym", (void*)hooked_dlsym, (void**)&orig_dlsym);
#if ENABLE_VM_REGION_HOOK
        if (orig_vm_region_64) pushRebind("vm_region_64", (void*)hooked_vm_region_64, (void**)&orig_vm_region_64);
        if (orig_vm_region_recurse_64) pushRebind("vm_region_recurse_64", (void*)hooked_vm_region_recurse_64, (void**)&orig_vm_region_recurse_64);
        if (orig_mach_vm_region) pushRebind("mach_vm_region", (void*)hooked_mach_vm_region, (void**)&orig_mach_vm_region);
        if (orig_mach_vm_region_recurse) pushRebind("mach_vm_region_recurse", (void*)hooked_mach_vm_region_recurse, (void**)&orig_mach_vm_region_recurse);
#endif
#endif // L1_G_DYLD
#if L1_G_PROC
        pushRebind("sysctl", (void*)hooked_sysctl, (void**)&orig_sysctl);
        pushRebind("isatty", (void*)hooked_isatty, (void**)&orig_isatty);
        pushRebind("getppid", (void*)hooked_getppid, (void**)&orig_getppid);
        pushRebind("ioctl", (void*)hooked_ioctl, (void**)&orig_ioctl);
#endif // L1_G_PROC
#if L1_G_FILE
        pushRebind("stat", (void*)hooked_stat, (void**)&orig_stat);
        pushRebind("lstat", (void*)hooked_lstat, (void**)&orig_lstat);
        pushRebind("access", (void*)hooked_access, (void**)&orig_access);
        pushRebind("fopen", (void*)hooked_fopen, (void**)&orig_fopen);
        pushRebind("fclose", (void*)hooked_fclose, (void**)&orig_fclose);
        pushRebind("opendir", (void*)hooked_opendir, (void**)&orig_opendir);
        pushRebind("readdir", (void*)hooked_readdir, (void**)&orig_readdir);
        pushRebind("open", (void*)hooked_open, (void**)&orig_open);
        pushRebind("openat", (void*)hooked_openat, (void**)&orig_openat);
        pushRebind("read", (void*)hooked_read, (void**)&orig_read);
        pushRebind("pread", (void*)hooked_pread, (void**)&orig_pread);
        pushRebind("lseek", (void*)hooked_lseek, (void**)&orig_lseek);
        pushRebind("fstat", (void*)hooked_fstat, (void**)&orig_fstat);
        pushRebind("fcntl", (void*)hooked_fcntl, (void**)&orig_fcntl);
        pushRebind("mmap", (void*)hooked_mmap, (void**)&orig_mmap);
        pushRebind("close", (void*)hooked_close, (void**)&orig_close);
#endif // L1_G_FILE
#if ADD_ON_NSBUNDLE
        pushRebind("CFBundleGetInfoDictionary", (void*)hooked_CFBundleGetInfoDictionary, (void**)&orig_CFBundleGetInfoDictionary);
#endif
#if ENABLE_SIG_ENT_COMPAT
        if (orig_SecTaskCopyValueForEntitlement) pushRebind("SecTaskCopyValueForEntitlement", (void*)hooked_SecTaskCopyValueForEntitlement, (void**)&orig_SecTaskCopyValueForEntitlement);
        if (orig_SecTaskCopyValuesForEntitlements) pushRebind("SecTaskCopyValuesForEntitlements", (void*)hooked_SecTaskCopyValuesForEntitlements, (void**)&orig_SecTaskCopyValuesForEntitlements);
        if (orig_SecTaskCopySigningIdentifier) pushRebind("SecTaskCopySigningIdentifier", (void*)hooked_SecTaskCopySigningIdentifier, (void**)&orig_SecTaskCopySigningIdentifier);
        if (orig_csops) pushRebind("csops", (void*)hooked_csops, (void**)&orig_csops);
        if (orig_csops_audittoken) pushRebind("csops_audittoken", (void*)hooked_csops_audittoken, (void**)&orig_csops_audittoken);
#endif
#if ADD_ON_REBINDS
        pushRebind("sysctlbyname", (void*)hooked_sysctlbyname, (void**)&orig_sysctlbyname);
        pushRebind("getenv", (void*)hooked_getenv, (void**)&orig_getenv);
        pushRebind("readlink", (void*)hooked_readlink, (void**)&orig_readlink);
        pushRebind("statfs", (void*)hooked_statfs, (void**)&orig_statfs);
        pushRebind("dlopen", (void*)hooked_dlopen, (void**)&orig_dlopen);
        pushRebind("CFNetworkCopySystemProxySettings", (void*)hooked_copyProxySettings, (void**)&orig_copyProxySettings);
#endif
#if ENABLE_IFADDRS_HOOK
        pushRebind("getifaddrs", (void*)hooked_getifaddrs, (void**)&orig_getifaddrs);
#endif
#if ENABLE_IMP_HOOK
        if (orig_class_getMethodImplementation) {
            pushRebind("class_getMethodImplementation", (void*)hooked_class_getMethodImplementation, (void**)&orig_class_getMethodImplementation);
        }
#endif
#if ENABLE_METH_IMP_HOOK
        if (orig_method_getImplementation) {
            pushRebind("method_getImplementation", (void*)hooked_method_getImplementation, (void**)&orig_method_getImplementation);
        }
#endif
        for (size_t i = 0; i < nRebinds; i++) {
            void* origFn = rebinds[i].replaced ? *rebinds[i].replaced : nullptr;
            ac_c_rebind_record(rebinds[i].name, rebinds[i].replacement, origFn);
        }
        rebind_symbols(rebinds, nRebinds);
        for (size_t i = 0; i < nRebinds; i++) {
            void* origFn = rebinds[i].replaced ? *rebinds[i].replaced : nullptr;
            ac_c_rebind_record(rebinds[i].name, rebinds[i].replacement, origFn);
        }
#endif // ENABLE_L1_ENV_GUARDS
    });

    // 预初始化唤醒信号量，避免 dyld 回调内首次触发 dispatch_once；回调只发信号/异步派发，不持 dyld 锁重入
    (void)get_sdk_wake_sem();
    static dispatch_once_t addImgOnce;
    dispatch_once(&addImgOnce, ^{
        if (orig_dyld_register_func_for_add_image) {
            orig_dyld_register_func_for_add_image(on_dyld_image_added);
        } else {
            _dyld_register_func_for_add_image(on_dyld_image_added);
        }
    });
}

// ============================================================================
// L2: SDK 字段钳制 + MD5 基线对齐（不依赖 UnityFramework 才能挂 L1，分步就绪）
// ============================================================================
// ---- NTES（易盾）SDK 内部钩子：只观测，原实现必须调用 ----
// 依据 2026-12-30 ac_bypass 日志：12:56:35 token code:0 → 20s 后 12:56:55
// OnErrorMsg: 892_25_0___892（服务端对 ydtk=易盾 token 的异步风控）。
// 旧实现把 setupTimer / registerTouch 吞掉、ioctl 返回按 root/jail/cheat 关键字改写、
// AntiCheatResult.codeStr 硬返回 nil —— 改动了易盾 SDK 自身状态与 token 字段，
// 与“模拟器自产 token 过不了 892”同一类问题。修复：透传原实现，只留 probe 日志。
// 12-30 14:33 后新日志：透传后 code=200/codeStr=success/token 40 字（原生），892 仍在
// → 整块 swizzle 由 ENABLE_NTES_SWIZZLE 控制，=0 时不碰易盾任何方法（见其定义处注释）。
#if ENABLE_NTES_SWIZZLE
static IMP g_orig_ntes_setupTimer = nullptr;
static void hooked_ntes_setupTimer(id self, SEL _cmd, id timer, id block) {
    ac_probe_log("NTES setupTimer");
    if (g_orig_ntes_setupTimer)
        ((void (*)(id, SEL, id, id))g_orig_ntes_setupTimer)(self, _cmd, timer, block);
}
static IMP g_orig_ntes_registerTouch = nullptr;
static void hooked_ntes_registerTouch(id self, SEL _cmd, id event, id sceneId) {
    if (g_orig_ntes_registerTouch)
        ((void (*)(id, SEL, id, id))g_orig_ntes_registerTouch)(self, _cmd, event, sceneId);
}
static IMP g_orig_ntes_showCaptcha = nullptr;
static void hooked_ntes_showCaptcha(id self, SEL _cmd, id view, id config, void (^onSuccess)(id), id onError, id onClose) {
    ac_probe_log("NTES showCaptcha");
    if (g_orig_ntes_showCaptcha) {
        ((void (*)(id, SEL, id, id, void (^)(id), id, id))g_orig_ntes_showCaptcha)(self, _cmd, view, config, onSuccess, onError, onClose);
    } else if (onSuccess) {
        onSuccess(nil);
    }
}
static IMP g_orig_ntes_ioctl = nullptr;
static id hooked_ntes_ioctl(id self, SEL _cmd, long cmd, id data) {
    if (!g_orig_ntes_ioctl) return nil;
    id res = ((id (*)(id, SEL, long, id))g_orig_ntes_ioctl)(self, _cmd, cmd, data);
    if (cmd == 8) {
        NSUInteger rlen = [res isKindOfClass:[NSString class]] ? ((NSString*)res).length : 0;
        bob_log::logf("[compat] NTES ioctl cmd=8(GetYiDunOfflineToken) -> len=%lu %s",
                      (unsigned long)rlen, res ? "non-nil" : "NIL");
    } else {
        bob_log::logf("[compat] NTES ioctl cmd=%ld -> %s", cmd,
                      res ? [[res description] UTF8String] : "(nil)");
    }
    return res;   // 原样透传，保证 GetYiDunOfflineToken 与令牌回调时序与返回值一致
}
#endif

// C 导出检测函数（UnityFramework 给 C# 的 DllImport）：__IsJailBroken / __IsPirated
// 直接改函数头：mov w0,#0 ; ret —— 不依赖 Dobby
static void patch_ret_zero_export(const char* name) {
    void* p = dlsym(RTLD_DEFAULT, name);
    if (!p) {                                   // Darwin: 给的 C 名再试一次带下划线的写法
        char alt[96];
        snprintf(alt, sizeof(alt), "_%s", name);
        p = dlsym(RTLD_DEFAULT, alt);
    }
    if (!p) { bob_log::logf("[AC-BYPASS] export %s not found", name); return; }
    uintptr_t page = (uintptr_t)p & ~(uintptr_t)0x3FFF;   // iOS arm64: 16K page
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, 0x4000, FALSE,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
    if (kr != KERN_SUCCESS) {
        bob_log::logf("[AC-BYPASS] vm_protect %s fail kr=%d", name, (int)kr);
        return;
    }
    uint32_t* ins = (uint32_t*)p;
    ins[0] = 0x52800000u;   // mov w0, #0
    ins[1] = 0xd65f03c0u;   // ret
    sys_icache_invalidate(p, 8);   // iOS SDK 无 ___clear_cache，用 libkern 的
    (void)vm_protect(mach_task_self(), (vm_address_t)page, 0x4000, FALSE,
                     VM_PROT_READ | VM_PROT_EXECUTE);
    bob_log::logf("[AC-BYPASS] patched %s at %p (kr=%d)", name, p, (int)kr);
}

// 数美 SmAppCollector getExecuteFilePath → 返回真实 .app 内主程序路径（底层 open/fopen/stat/fcntl 已透明映射原版 balls）
static IMP g_orig_sm_exec_path = nullptr;
static NSString* hooked_sm_exec_path(id self, SEL _cmd) {
#if ENABLE_SDK_DIAG
    compat_guard::g_diag_sm_exec_hits.fetch_add(1, std::memory_order_relaxed);
#endif
    ac_probe_log("sm getExecuteFilePath");
    if (g_main_exec_path[0]) return [NSString stringWithUTF8String:g_main_exec_path];
    return g_orig_sm_exec_path ? ((id (*)(id, SEL))g_orig_sm_exec_path)(self, _cmd) : nil;
}

static BOOL hooked_ret_NO(id self, SEL _cmd) {
    ac_probe_log("ret_NO %s", sel_getName(_cmd));
    return NO;
}
static int  hooked_ret_0(id self, SEL _cmd) {
    ac_probe_log("ret_0 %s", sel_getName(_cmd));
    return 0;
}
static NSArray* hooked_ret_empty_arr(id self, SEL _cmd) {
    ac_probe_log("empty_arr %s", sel_getName(_cmd));
    return @[];
}
#if ENABLE_NTES_SWIZZLE
static IMP g_orig_ac_code = nullptr;
static IMP g_orig_ac_codeStr = nullptr;
static IMP g_orig_ac_token = nullptr;
// 不再伪造 0 / nil：原样返回 SDK 的 code / codeStr（仍打日志），
// 另把 token 的取值也接一层只读探针，验证 token 是否非空、长度多少。
static short hooked_ac_code(id self, SEL _cmd) {
    short v = g_orig_ac_code ? ((short (*)(id, SEL))g_orig_ac_code)(self, _cmd) : 0;
    if (v != 0) bob_log::logf("[AC-BYPASS] AntiCheatResult.code=%d (orig)", (int)v);
    return v;
}
static NSString* hooked_ac_codeStr(id self, SEL _cmd) {
    NSString* s = g_orig_ac_codeStr ? ((NSString* (*)(id, SEL))g_orig_ac_codeStr)(self, _cmd) : nil;
    bob_log::logf("[AC-BYPASS] AntiCheatResult.codeStr=%s", s ? [s UTF8String] : "(nil)");
    return s;
}
static NSString* hooked_ac_token(id self, SEL _cmd) {
    NSString* t = g_orig_ac_token ? ((NSString* (*)(id, SEL))g_orig_ac_token)(self, _cmd) : nil;
    bob_log::logf("[AC-BYPASS] AntiCheatResult.token len=%lu %s",
                  t ? (unsigned long)t.length : 0UL, t ? "non-nil" : "NIL");
    return t;
}
#else
static bool imp_in_plugin_image(IMP imp) {
    if (!imp) return false;
    Dl_info info{};
    int ok = orig_dladdr ? orig_dladdr(reinterpret_cast<const void*>(imp), &info)
                         : dladdr(reinterpret_cast<const void*>(imp), &info);
    if (ok == 0) return false;
    if (g_self_mh && info.dli_fbase == reinterpret_cast<const void*>(g_self_mh)) return true;
    if (info.dli_fname) {
        if (strcasestr(info.dli_fname, "libbob_plugin") != nullptr) return true;
        if (g_self_image_base[0] && strcasestr(info.dli_fname, g_self_image_base) != nullptr) return true;
    }
    return false;
}

static void verify_ntes_methods_clean(void) {
    static const char* kNtesSels[] = {
        "init:callback:",
        "getToken:withTimeout:useCache:",
        "getTokenAsync:withTimeout:useCache:completeHandler:",
        "ioctl:withData:",
        "setupTimer:andTimerBlock:",
        "registerTouchEvent:andSceneId:",
        "showCaptcha:config:onSuccessBlock:onErrorBlock:onCloseBlock:",
    };
    int checked = 0;
    int dirty = 0;
    if (Class c = objc_getClass("NTESRiskUniPerception")) {
        for (const char* sname : kNtesSels) {
            Method m = class_getInstanceMethod(c, sel_registerName(sname));
            if (!m) continue;
            checked++;
            if (imp_in_plugin_image(raw_method_get_imp(m))) dirty++;
        }
    }
    static const char* kResSels[] = { "code", "codeStr", "token" };
    if (Class rc = objc_getClass("AntiCheatResult")) {
        for (const char* sname : kResSels) {
            Method m = class_getInstanceMethod(rc, sel_registerName(sname));
            if (!m) continue;
            checked++;
            if (imp_in_plugin_image(raw_method_get_imp(m))) dirty++;
        }
    }
    bob_log::logf("[compat] NTES native IMP audit: checked=%d plugin_imp=%d (ENABLE_NTES_SWIZZLE=0)", checked, dirty);
}
#endif

static IMP g_orig_turing_loadedImages = nullptr;
static NSArray* hooked_turing_loadedImages(id self, SEL _cmd) {
    NSArray* orig = g_orig_turing_loadedImages
        ? ((NSArray* (*)(id, SEL))g_orig_turing_loadedImages)(self, _cmd)
        : @[];
    if (!orig) return @[];
    NSString* selfName = g_self_image_base[0] ? [NSString stringWithUTF8String:g_self_image_base] : nil;
    NSMutableArray* filtered = [NSMutableArray arrayWithCapacity:orig.count];
    for (id item in orig) {
        if ([item isKindOfClass:[NSString class]]) {
            NSString* s = (NSString*)item;
            if ([s rangeOfString:@"libbob_plugin" options:NSCaseInsensitiveSearch].location != NSNotFound) {
                continue;
            }
            const char* utf8 = s.UTF8String;
            if (selfName.length > 0 && [s rangeOfString:selfName options:NSCaseInsensitiveSearch].location != NSNotFound) {
                continue;
            }
            if (utf8 && (is_hidden_bundle_item(utf8) || is_jb_cpath(utf8))) {
                continue;
            }
            if (utf8 && utf8[0] == '/' && !strstr(utf8, ".app/") &&
                strncmp(utf8, "/System/", 8) != 0 &&
                strncmp(utf8, "/usr/lib/", 9) != 0 &&
                strncmp(utf8, "/Library/Apple/", 15) != 0) {
                continue;
            }
        }
        [filtered addObject:item];
    }
    return filtered;
}

static void swizzle_cls_method(const char* clsName, const char* selName, IMP newImp, IMP* outOrig = nullptr) {
    Class c = objc_getClass(clsName);
    if (!c) return;
    SEL s = sel_registerName(selName);
    Method m = class_getClassMethod(c, s);
    if (!m) return;
    IMP prev = raw_method_get_imp(m);
    if (prev == newImp) return;
    if (outOrig) *outOrig = prev;
    IMP old = method_setImplementation(m, newImp);
    if (outOrig && old) *outOrig = old;
    ac_swz_record(clsName, s, old ? old : prev, newImp);
}

static void swizzle_inst_method(const char* clsName, const char* selName, IMP newImp, IMP* outOrig = nullptr) {
    Class c = objc_getClass(clsName);
    if (!c) return;
    SEL s = sel_registerName(selName);
    Method m = class_getInstanceMethod(c, s);
    if (!m) return;
    IMP prev = raw_method_get_imp(m);
    if (prev == newImp) return;
    if (outOrig) *outOrig = prev;
    IMP old = method_setImplementation(m, newImp);
    if (outOrig && old) *outOrig = old;
    ac_swz_record(clsName, s, old ? old : prev, newImp);
}

static void swizzle_own_inst_method(const char* clsName, const char* selName, IMP newImp, IMP* outOrig = nullptr) {
    Class c = objc_getClass(clsName);
    if (!c) return;
    SEL s = sel_registerName(selName);
    Method m = class_getInstanceMethod(c, s);
    if (!m) return;
    IMP prev = raw_method_get_imp(m);
    if (prev == newImp) return;
    const char* types = method_getTypeEncoding(m);
    if (class_addMethod(c, s, newImp, types)) {
        if (outOrig) *outOrig = prev;
        ac_swz_record(clsName, s, prev, newImp);
    } else {
        if (outOrig) *outOrig = prev;
        IMP old = method_setImplementation(m, newImp);
        if (outOrig && old) *outOrig = old;
        ac_swz_record(clsName, s, old ? old : prev, newImp);
    }
}

// 类方法/实例方法都试（不知道某个布尔位是 + 还是 -）
static void swizzle_both(const char* clsName, const char* selName, IMP newImp) {
    Class c = objc_getClass(clsName);
    if (!c || c == [NSObject class]) return;
    SEL s = sel_registerName(selName);
    Method mc = class_getClassMethod(c, s);
    if (mc) {
        IMP prev = raw_method_get_imp(mc);
        if (prev != newImp) {
            IMP old = method_setImplementation(mc, newImp);
            ac_swz_record(clsName, s, old ? old : prev, newImp);
        }
    }
    Method mi = class_getInstanceMethod(c, s);
    if (mi) {
        IMP prev = raw_method_get_imp(mi);
        if (prev != newImp) {
            IMP old = method_setImplementation(mi, newImp);
            ac_swz_record(clsName, s, old ? old : prev, newImp);
        }
    }
}

#if ENABLE_SDK_DIAG
// ============================================================================
// 只读 SDK 诊断日志与观测模块（ENABLE_SDK_DIAG == 0 时完全不参与编译）
// ============================================================================
static constexpr size_t kSdkDiagFieldMax = 256;
static constexpr int    kSdkDiagPerTagCap = 50;
static constexpr int    kSdkDiagGlobalCap = 4000;
static constexpr int    kSdkDiagMaxBuckets = 96;

struct SdkDiagBucket {
    char tag[48];
    int  count;
};

static SdkDiagBucket     g_sdk_diag_buckets[kSdkDiagMaxBuckets] = {};
static int               g_sdk_diag_bucket_n = 0;
static int               g_sdk_diag_total_n  = 0;
static os_unfair_lock    g_sdk_diag_lock     = OS_UNFAIR_LOCK_INIT;
static std::atomic<uint64_t> g_sdk_diag_t0_ns{0};
static thread_local int  g_sdk_diag_reentry  = 0;

struct SdkDiagReentryGuard {
    int  savedErrno;
    bool active;
    SdkDiagReentryGuard() : savedErrno(errno), active(g_sdk_diag_reentry == 0) {
        ++g_sdk_diag_reentry;
    }
    ~SdkDiagReentryGuard() {
        --g_sdk_diag_reentry;
        errno = savedErrno;
    }
};

static uint64_t sdk_diag_now_ns(void) {
    struct timespec ts = {0, 0};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
}

static uint64_t sdk_diag_dur_ms(uint64_t startNs) {
    uint64_t endNs = sdk_diag_now_ns();
    return (endNs >= startNs) ? ((endNs - startNs) / 1000000ULL) : 0ULL;
}

static uint64_t sdk_diag_elapsed_ms(void) {
    uint64_t now = sdk_diag_now_ns();
    uint64_t base = g_sdk_diag_t0_ns.load(std::memory_order_acquire);
    if (base == 0 && now != 0) {
        uint64_t expected = 0;
        if (g_sdk_diag_t0_ns.compare_exchange_strong(expected, now, std::memory_order_acq_rel)) {
            base = now;
        } else {
            base = expected;
        }
    }
    return (now >= base) ? ((now - base) / 1000000ULL) : 0ULL;
}

static void sdk_diag_trunc_cstr(const char* src, char* dst, size_t dstSize) {
    if (!dst || dstSize == 0) return;
    if (!src) {
        strlcpy(dst, "(null)", dstSize);
        return;
    }
    size_t cap = dstSize - 1;
    if (cap > kSdkDiagFieldMax) cap = kSdkDiagFieldMax;
    size_t i = 0;
    while (i < cap && src[i] != '\0') {
        char ch = src[i];
        dst[i] = (ch == '\r' || ch == '\n' || ch == '\t') ? ' ' : ch;
        ++i;
    }
    if (src[i] != '\0' && cap >= 3) {
        dst[cap - 3] = '.';
        dst[cap - 2] = '.';
        dst[cap - 1] = '.';
        dst[cap] = '\0';
    } else {
        dst[i] = '\0';
    }
}

static void sdk_diag_thread_desc(char* out, size_t cap) {
    if (!out || cap == 0) return;
    uint64_t tid = 0;
    (void)pthread_threadid_np(nullptr, &tid);
    const char* qlabel = dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL);
    char qtrunc[48];
    if (qlabel && qlabel[0]) {
        sdk_diag_trunc_cstr(qlabel, qtrunc, sizeof(qtrunc));
    } else {
        strlcpy(qtrunc, "-", sizeof(qtrunc));
    }
    if (pthread_main_np() != 0) {
        snprintf(out, cap, "main/tid=%llu/q=%s", (unsigned long long)tid, qtrunc);
    } else {
        snprintf(out, cap, "bg/tid=%llu/q=%s", (unsigned long long)tid, qtrunc);
    }
}

static bool sdk_diag_try_acquire_quota(const char* tag, int* outSeq) {
    if (!tag || !tag[0]) tag = "misc";
    bool allow = false;
    int seq = 0;
    os_unfair_lock_lock(&g_sdk_diag_lock);
    if (g_sdk_diag_total_n < kSdkDiagGlobalCap) {
        int idx = -1;
        for (int i = 0; i < g_sdk_diag_bucket_n; ++i) {
            if (strcmp(g_sdk_diag_buckets[i].tag, tag) == 0) {
                idx = i;
                break;
            }
        }
        if (idx < 0 && g_sdk_diag_bucket_n < kSdkDiagMaxBuckets) {
            idx = g_sdk_diag_bucket_n++;
            strlcpy(g_sdk_diag_buckets[idx].tag, tag, sizeof(g_sdk_diag_buckets[idx].tag));
            g_sdk_diag_buckets[idx].count = 0;
        }
        if (idx >= 0) {
            if (g_sdk_diag_buckets[idx].count < kSdkDiagPerTagCap) {
                seq = ++g_sdk_diag_buckets[idx].count;
                ++g_sdk_diag_total_n;
                allow = true;
            }
        }
    }
    os_unfair_lock_unlock(&g_sdk_diag_lock);
    if (outSeq) *outSeq = seq;
    return allow;
}

static void sdk_diag_logf(const char* tag, const char* fmt, ...) __attribute__((format(printf, 2, 3)));
static void sdk_diag_logf(const char* tag, const char* fmt, ...) {
    SdkDiagReentryGuard guard;
    if (!guard.active) return;

    int seq = 0;
    if (!sdk_diag_try_acquire_quota(tag, &seq)) return;

    char msg[864];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    char tdesc[96];
    sdk_diag_thread_desc(tdesc, sizeof(tdesc));
    uint64_t ms = sdk_diag_elapsed_ms();
    bob_log::logf("[SDK-DIAG] +%llums [%s] (%s#%d) %s",
                  (unsigned long long)ms,
                  tdesc,
                  (tag && tag[0]) ? tag : "misc",
                  seq,
                  msg);
}

static void sdk_diag_append(char* dst, size_t cap, size_t* pos, const char* text) {
    if (!dst || !pos || !text || *pos + 1 >= cap) return;
    size_t maxEnd = cap - 1;
    if (maxEnd > kSdkDiagFieldMax) maxEnd = kSdkDiagFieldMax;
    while (*text && *pos < maxEnd) {
        char ch = *text++;
        dst[(*pos)++] = (ch == '\r' || ch == '\n' || ch == '\t') ? ' ' : ch;
    }
    dst[*pos] = '\0';
}

static void sdk_diag_append_raw(char* dst, size_t cap, size_t* pos, const char* text) {
    if (!dst || !pos || !text || *pos + 1 >= cap) return;
    size_t maxEnd = cap - 1;
    while (*text && *pos < maxEnd) {
        unsigned char ch = static_cast<unsigned char>(*text++);
        if (ch == '\r' || ch == '\n' || ch == '\t') {
            dst[(*pos)++] = ' ';
        } else if (ch < 0x20u || ch == 0x7fu) {
            dst[(*pos)++] = '.';
        } else {
            dst[(*pos)++] = static_cast<char>(ch);
        }
    }
    dst[*pos] = '\0';
}

static void sdk_diag_copy_nsstring_utf8(NSString* s, size_t maxChars, char* out, size_t outSize) {
    if (!out || outSize == 0) return;
    out[0] = '\0';
    if (!s || ![s isKindOfClass:[NSString class]]) {
        strlcpy(out, "(null)", outSize);
        return;
    }
    NSUInteger slen = s.length;
    NSUInteger takeChars = (maxChars > 0 && slen > maxChars) ? static_cast<NSUInteger>(maxChars) : slen;
    NSUInteger used = 0;
    NSRange rem = NSMakeRange(0, 0);
    if (takeChars > 0) {
        BOOL ok = [s getBytes:out
                    maxLength:(outSize - 1)
                   usedLength:&used
                     encoding:NSUTF8StringEncoding
                      options:0
                        range:NSMakeRange(0, takeChars)
               remainingRange:&rem];
        if (!ok) {
            used = 0;
        }
    }
    if (used >= outSize) used = outSize - 1;
    out[used] = '\0';
    for (NSUInteger i = 0; i < used; ++i) {
        unsigned char ch = static_cast<unsigned char>(out[i]);
        if (ch == '\r' || ch == '\n' || ch == '\t') {
            out[i] = ' ';
        } else if (ch < 0x20u || ch == 0x7fu) {
            out[i] = '.';
        }
    }
    if ((slen > takeChars || rem.length > 0) && outSize >= 4) {
        size_t p = (used + 3 < outSize) ? static_cast<size_t>(used) : (outSize - 4);
        while (p > 0 && (static_cast<unsigned char>(out[p]) & 0xC0u) == 0x80u) {
            --p;
        }
        out[p] = '.';
        out[p + 1] = '.';
        out[p + 2] = '.';
        out[p + 3] = '\0';
    }
}

static void sdk_diag_format_hex_ascii(const uint8_t* bytes, size_t len, size_t maxBytes,
                                      char* hexOut, size_t hexCap,
                                      char* asciiOut, size_t asciiCap) {
    if (hexOut && hexCap > 0) hexOut[0] = '\0';
    if (asciiOut && asciiCap > 0) asciiOut[0] = '\0';
    if (!bytes || len == 0) return;
    static const char kHexDigits[] = "0123456789abcdef";
    size_t n = (len < maxBytes) ? len : maxBytes;
    if (hexOut && hexCap >= 3) {
        size_t hp = 0;
        for (size_t i = 0; i < n && hp + 2 < hexCap; ++i) {
            uint8_t b = bytes[i];
            hexOut[hp++] = kHexDigits[(b >> 4) & 0x0fu];
            hexOut[hp++] = kHexDigits[b & 0x0fu];
        }
        hexOut[hp] = '\0';
    }
    if (asciiOut && asciiCap >= 2) {
        size_t ap = 0;
        for (size_t i = 0; i < n && ap + 1 < asciiCap; ++i) {
            uint8_t b = bytes[i];
            asciiOut[ap++] = (b >= 0x20u && b <= 0x7eu) ? static_cast<char>(b) : '.';
        }
        asciiOut[ap] = '\0';
    }
}

static void sdk_diag_format_compact_val(id val, char* out, size_t outSize) {
    if (!out || outSize == 0) return;
    out[0] = '\0';
    if (!val) {
        strlcpy(out, "nil", outSize);
        return;
    }
    if ([val isKindOfClass:[NSNull class]]) {
        strlcpy(out, "null", outSize);
        return;
    }
    if ([val isKindOfClass:[NSString class]]) {
        NSString* s = (NSString*)val;
        char sbuf[160];
        sdk_diag_copy_nsstring_utf8(s, 128, sbuf, sizeof(sbuf));
        if (s.length > 128) {
            snprintf(out, outSize, "%s(len=%lu)", sbuf, (unsigned long)s.length);
        } else {
            strlcpy(out, sbuf, outSize);
        }
        return;
    }
    if ([val isKindOfClass:[NSNumber class]]) {
        NSNumber* num = (NSNumber*)val;
        const char* tc = num.objCType;
        if (tc && tc[0] == 'B') {
            strlcpy(out, num.boolValue ? "1" : "0", outSize);
        } else if (tc && tc[0] == 'c') {
            snprintf(out, outSize, "%d", num.intValue);
        } else if (tc && (tc[0] == 'f' || tc[0] == 'd')) {
            snprintf(out, outSize, "%.6g", num.doubleValue);
        } else if (tc && tc[0] == 'Q') {
            snprintf(out, outSize, "%llu", num.unsignedLongLongValue);
        } else {
            snprintf(out, outSize, "%lld", num.longLongValue);
        }
        return;
    }
    if ([val isKindOfClass:[NSArray class]]) {
        snprintf(out, outSize, "arr(%lu)", (unsigned long)((NSArray*)val).count);
        return;
    }
    if ([val isKindOfClass:[NSDictionary class]]) {
        snprintf(out, outSize, "dict(%lu)", (unsigned long)((NSDictionary*)val).count);
        return;
    }
    if ([val isKindOfClass:[NSData class]]) {
        snprintf(out, outSize, "data(len=%lu)", (unsigned long)((NSData*)val).length);
        return;
    }
    if ([val isKindOfClass:[NSSet class]]) {
        snprintf(out, outSize, "set(%lu)", (unsigned long)((NSSet*)val).count);
        return;
    }
    if ([val isKindOfClass:[NSError class]]) {
        NSError* e = (NSError*)val;
        snprintf(out, outSize, "err(%ld)", (long)e.code);
        return;
    }
    snprintf(out, outSize, "<%s>", object_getClassName(val));
}

static void sdk_diag_format_dict_key(id key, char* out, size_t outSize) {
    if (!out || outSize == 0) return;
    out[0] = '\0';
    if (!key) {
        strlcpy(out, "(nil)", outSize);
        return;
    }
    if ([key isKindOfClass:[NSString class]]) {
        sdk_diag_copy_nsstring_utf8((NSString*)key, 64, out, outSize);
        return;
    }
    if ([key isKindOfClass:[NSNumber class]]) {
        sdk_diag_format_compact_val(key, out, outSize);
        return;
    }
    snprintf(out, outSize, "<%s>", object_getClassName(key));
}

struct SdkDiagKvChunks {
    static constexpr int kMaxChunks = 16;
    static constexpr size_t kChunkCap = 720;
    unsigned long totalCount;
    unsigned long shownCount;
    int chunkCount;
    unsigned long chunkStart[kMaxChunks];
    unsigned long chunkEnd[kMaxChunks];
    char buf[kMaxChunks][kChunkCap];
};

static void sdk_diag_collect_sorted_dict_kv(NSDictionary* dict, NSUInteger maxEntries, SdkDiagKvChunks* out,
                                            NSUInteger maxPerChunk = 18) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!dict || ![dict isKindOfClass:[NSDictionary class]]) return;
    out->totalCount = static_cast<unsigned long>(dict.count);
    NSArray* allKeys = [dict allKeys];
    if (!allKeys || allKeys.count == 0) return;

    NSArray* sortedKeys = [allKeys sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
        auto keyRank = [](id k) -> int {
            if ([k isKindOfClass:[NSString class]]) return 0;
            if ([k isKindOfClass:[NSNumber class]]) return 1;
            return 2;
        };
        int ra = keyRank(a);
        int rb = keyRank(b);
        if (ra != rb) return (ra < rb) ? NSOrderedAscending : NSOrderedDescending;
        if (ra == 0) return [(NSString*)a compare:(NSString*)b];
        if (ra == 1) return [(NSNumber*)a compare:(NSNumber*)b];
        NSString* ca = NSStringFromClass([a class]);
        NSString* cb = NSStringFromClass([b class]);
        return [ca compare:cb];
    }];

    NSUInteger limit = sortedKeys.count;
    if (limit > maxEntries) limit = maxEntries;
    out->shownCount = static_cast<unsigned long>(limit);

    int curChunk = 0;
    size_t curPos = 0;
    NSUInteger curChunkItems = 0;
    out->chunkStart[0] = 0;
    out->chunkEnd[0] = 0;
    out->buf[0][0] = '\0';

    for (NSUInteger i = 0; i < limit; ++i) {
        id k = sortedKeys[i];
        id v = [dict objectForKey:k];
        char kbuf[80] = {0};
        char vbuf[192] = {0};
        sdk_diag_format_dict_key(k, kbuf, sizeof(kbuf));
        sdk_diag_format_compact_val(v, vbuf, sizeof(vbuf));

        char item[280] = {0};
        snprintf(item, sizeof(item), "%s=%s", kbuf[0] ? kbuf : "?", vbuf[0] ? vbuf : "nil");
        size_t itemLen = strlen(item);
        size_t sepLen = (curPos > 0) ? 1u : 0u;

        // 每片最多 maxPerChunk 个 key 且 <= kChunkCap 字节，确保单条完整日志 <= 900 字节
        bool hitItemCap = (maxPerChunk > 0 && curChunkItems >= maxPerChunk);
        bool hitByteCap = (curPos > 0 && curPos + sepLen + itemLen >= SdkDiagKvChunks::kChunkCap - 1u);
        if (curPos > 0 && (hitItemCap || hitByteCap)) {
            out->chunkEnd[curChunk] = static_cast<unsigned long>(i);
            ++curChunk;
            if (curChunk >= SdkDiagKvChunks::kMaxChunks) break;
            curPos = 0;
            curChunkItems = 0;
            out->chunkStart[curChunk] = static_cast<unsigned long>(i);
            out->chunkEnd[curChunk] = static_cast<unsigned long>(i);
            out->buf[curChunk][0] = '\0';
            sepLen = 0;
        }

        if (sepLen > 0) {
            sdk_diag_append_raw(out->buf[curChunk], SdkDiagKvChunks::kChunkCap, &curPos, ",");
        }
        sdk_diag_append_raw(out->buf[curChunk], SdkDiagKvChunks::kChunkCap, &curPos, item);
        ++curChunkItems;
        out->chunkEnd[curChunk] = static_cast<unsigned long>(i + 1);
    }

    if (curChunk < SdkDiagKvChunks::kMaxChunks && curPos > 0) {
        out->chunkCount = curChunk + 1;
    } else {
        out->chunkCount = curChunk;
    }
}

// 安全提取基础类型、类名、长度、错误码与容器键/标量摘要（不调用未知对象 -description，不修改原对象）
static void sdk_diag_summarize_scalar_or_obj(id obj, char* out, size_t outSize, bool redactString = false) {
    if (!out || outSize == 0) return;
    if (outSize > kSdkDiagFieldMax + 1) outSize = kSdkDiagFieldMax + 1;
    out[0] = '\0';
    if (!obj) {
        strlcpy(out, "nil", outSize);
        return;
    }
    if ([obj isKindOfClass:[NSString class]]) {
        NSString* s = (NSString*)obj;
        NSUInteger len = s.length;
        if (redactString) {
            snprintf(out, outSize, "NSString(len=%lu)", (unsigned long)len);
            return;
        }
        char tmp[kSdkDiagFieldMax + 1];
        tmp[0] = '\0';
        const char* utf8 = nullptr;
        if ([s getCString:tmp maxLength:sizeof(tmp) encoding:NSUTF8StringEncoding]) {
            utf8 = tmp;
        } else {
            NSUInteger prefixLen = (len > 192) ? 192 : len;
            NSString* sub = (prefixLen < len) ? [s substringToIndex:prefixLen] : s;
            if (![sub getCString:tmp maxLength:sizeof(tmp) encoding:NSUTF8StringEncoding]) {
                utf8 = "<non-utf8>";
            } else {
                utf8 = tmp;
            }
        }
        char trunc[kSdkDiagFieldMax + 1];
        sdk_diag_trunc_cstr(utf8, trunc, sizeof(trunc));
        snprintf(out, outSize, "str(len=%lu,\"%s\")", (unsigned long)len, trunc);
        return;
    }
    if ([obj isKindOfClass:[NSNumber class]]) {
        NSNumber* num = (NSNumber*)obj;
        const char* tc = num.objCType;
        if (tc && (tc[0] == 'B' || tc[0] == 'c')) {
            snprintf(out, outSize, "num(%d)", num.intValue);
        } else if (tc && (tc[0] == 'f' || tc[0] == 'd')) {
            snprintf(out, outSize, "num(%.4g)", num.doubleValue);
        } else {
            snprintf(out, outSize, "num(%lld)", num.longLongValue);
        }
        return;
    }
    if ([obj isKindOfClass:[NSError class]]) {
        NSError* err = (NSError*)obj;
        char dom[96];
        NSString* d = err.domain;
        if (d && [d isKindOfClass:[NSString class]] && [d getCString:dom maxLength:sizeof(dom) encoding:NSUTF8StringEncoding]) {
            char domTrunc[96];
            sdk_diag_trunc_cstr(dom, domTrunc, sizeof(domTrunc));
            snprintf(out, outSize, "NSError(domain=%s,code=%ld)", domTrunc, (long)err.code);
        } else {
            snprintf(out, outSize, "NSError(domain=?,code=%ld)", (long)err.code);
        }
        return;
    }
    if ([obj isKindOfClass:[NSData class]]) {
        NSData* d = (NSData*)obj;
        snprintf(out, outSize, "NSData(len=%lu)", (unsigned long)d.length);
        return;
    }
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSDictionary* dict = (NSDictionary*)obj;
        size_t pos = 0;
        char hdr[64];
        snprintf(hdr, sizeof(hdr), "NSDict(n=%lu,keys=[", (unsigned long)dict.count);
        sdk_diag_append(out, outSize, &pos, hdr);
        NSUInteger shown = 0;
        for (id key in dict) {
            if (shown >= 10 || pos + 12 >= (outSize < kSdkDiagFieldMax ? outSize : kSdkDiagFieldMax)) {
                if (dict.count > shown) sdk_diag_append(out, outSize, &pos, ",...");
                break;
            }
            if (shown > 0) sdk_diag_append(out, outSize, &pos, ",");
            char kbuf[48];
            if ([key isKindOfClass:[NSString class]] &&
                [(NSString*)key getCString:kbuf maxLength:sizeof(kbuf) encoding:NSUTF8StringEncoding]) {
                sdk_diag_append(out, outSize, &pos, kbuf);
            } else {
                sdk_diag_append(out, outSize, &pos, object_getClassName(key));
            }
            id val = [dict objectForKey:key];
            if (val && ([val isKindOfClass:[NSNumber class]] || [val isKindOfClass:[NSError class]])) {
                char vbuf[64];
                sdk_diag_summarize_scalar_or_obj(val, vbuf, sizeof(vbuf));
                sdk_diag_append(out, outSize, &pos, "=");
                sdk_diag_append(out, outSize, &pos, vbuf);
            } else if (val && [val isKindOfClass:[NSString class]]) {
                char vbuf[48];
                snprintf(vbuf, sizeof(vbuf), "=str(%lu)", (unsigned long)((NSString*)val).length);
                sdk_diag_append(out, outSize, &pos, vbuf);
            }
            ++shown;
        }
        sdk_diag_append(out, outSize, &pos, "])");
        return;
    }
    if ([obj isKindOfClass:[NSArray class]]) {
        NSArray* arr = (NSArray*)obj;
        size_t pos = 0;
        char hdr[64];
        snprintf(hdr, sizeof(hdr), "NSArray(n=%lu,[", (unsigned long)arr.count);
        sdk_diag_append(out, outSize, &pos, hdr);
        NSUInteger shown = 0;
        for (id item in arr) {
            if (shown >= 6 || pos + 12 >= (outSize < kSdkDiagFieldMax ? outSize : kSdkDiagFieldMax)) {
                if (arr.count > shown) sdk_diag_append(out, outSize, &pos, ",...");
                break;
            }
            if (shown > 0) sdk_diag_append(out, outSize, &pos, ",");
            if (item && ([item isKindOfClass:[NSNumber class]] || [item isKindOfClass:[NSError class]])) {
                char ibuf[64];
                sdk_diag_summarize_scalar_or_obj(item, ibuf, sizeof(ibuf));
                sdk_diag_append(out, outSize, &pos, ibuf);
            } else if (item && [item isKindOfClass:[NSString class]]) {
                char ibuf[48];
                snprintf(ibuf, sizeof(ibuf), "str(%lu)", (unsigned long)((NSString*)item).length);
                sdk_diag_append(out, outSize, &pos, ibuf);
            } else {
                sdk_diag_append(out, outSize, &pos, item ? object_getClassName(item) : "nil");
            }
            ++shown;
        }
        sdk_diag_append(out, outSize, &pos, "])");
        return;
    }
    if ([obj isKindOfClass:[NSSet class]]) {
        NSSet* set = (NSSet*)obj;
        snprintf(out, outSize, "NSSet(n=%lu)", (unsigned long)set.count);
        return;
    }
    snprintf(out, outSize, "<%s:%p>", object_getClassName(obj), (__bridge const void*)obj);
}

// 安全提取 protobuf wire-format 字段号与短标量摘要（只读、零修改、自动脱敏长字符串/二进制块）
static void sdk_diag_summarize_pb_wire(NSData* data, char* out, size_t outSize) {
    if (!out || outSize == 0) return;
    out[0] = '\0';
    if (!data || ![data isKindOfClass:[NSData class]] || data.length == 0) {
        strlcpy(out, "empty", outSize);
        return;
    }
    const uint8_t* bytes = static_cast<const uint8_t*>(data.bytes);
    size_t len = data.length;
    if (!bytes) {
        strlcpy(out, "nil_bytes", outSize);
        return;
    }
    size_t pos = 0;
    size_t outPos = 0;
    int shown = 0;
    sdk_diag_append(out, outSize, &outPos, "[");
    while (pos < len && shown < 12 && outPos + 16 < (outSize < kSdkDiagFieldMax ? outSize : kSdkDiagFieldMax)) {
        uint64_t tag = 0;
        unsigned shift = 0;
        bool ok = false;
        while (pos < len && shift < 64) {
            uint8_t b = bytes[pos++];
            tag |= static_cast<uint64_t>(b & 0x7fu) << shift;
            if ((b & 0x80u) == 0) { ok = true; break; }
            shift += 7;
        }
        if (!ok || tag == 0) break;
        uint32_t fnum = static_cast<uint32_t>(tag >> 3);
        uint32_t wtype = static_cast<uint32_t>(tag & 7u);
        if (shown > 0) sdk_diag_append(out, outSize, &outPos, ",");
        char item[64] = {0};
        if (wtype == 0) { // varint
            uint64_t val = 0;
            shift = 0;
            ok = false;
            while (pos < len && shift < 64) {
                uint8_t b = bytes[pos++];
                val |= static_cast<uint64_t>(b & 0x7fu) << shift;
                if ((b & 0x80u) == 0) { ok = true; break; }
                shift += 7;
            }
            if (!ok) break;
            snprintf(item, sizeof(item), "f%u=%llu", fnum, (unsigned long long)val);
        } else if (wtype == 1) { // 64-bit
            if (pos + 8 > len) break;
            pos += 8;
            snprintf(item, sizeof(item), "f%u=i64", fnum);
        } else if (wtype == 2) { // length-delimited
            uint64_t slen = 0;
            shift = 0;
            ok = false;
            while (pos < len && shift < 64) {
                uint8_t b = bytes[pos++];
                slen |= static_cast<uint64_t>(b & 0x7fu) << shift;
                if ((b & 0x80u) == 0) { ok = true; break; }
                shift += 7;
            }
            if (!ok || slen > len - pos) break;
            // 仅对 <=20 字节且全可打印 ASCII 的短标识输出内容，长 token/blob 仅记录长度
            bool ascii = (slen > 0 && slen <= 20);
            for (uint64_t k = 0; ascii && k < slen; ++k) {
                uint8_t c = bytes[pos + k];
                if (c < 0x20 || c >= 0x7f || c == '"' || c == '\\') ascii = false;
            }
            if (ascii) {
                char sbuf[24] = {0};
                memcpy(sbuf, bytes + pos, static_cast<size_t>(slen));
                snprintf(item, sizeof(item), "f%u=\"%s\"", fnum, sbuf);
            } else {
                snprintf(item, sizeof(item), "f%u=b(%llu)", fnum, (unsigned long long)slen);
            }
            pos += static_cast<size_t>(slen);
        } else if (wtype == 5) { // 32-bit
            if (pos + 4 > len) break;
            pos += 4;
            snprintf(item, sizeof(item), "f%u=i32", fnum);
        } else {
            break;
        }
        sdk_diag_append(out, outSize, &outPos, item);
        ++shown;
    }
    if (pos < len) sdk_diag_append(out, outSize, &outPos, ",...");
    sdk_diag_append(out, outSize, &outPos, "]");
}

// 针对 NSDictionary 提取关键风控/签名/加密字段的只读摘要（不修改对象，敏感长串脱敏为长度）
static __attribute__((unused)) void sdk_diag_summarize_focus_dict(NSDictionary* dict, const char* const* focusKeys, size_t focusN,
                                                                  char* out, size_t outSize) {
    if (!out || outSize == 0) return;
    out[0] = '\0';
    if (!dict || ![dict isKindOfClass:[NSDictionary class]]) {
        strlcpy(out, "non-dict", outSize);
        return;
    }
    size_t pos = 0;
    char hdr[48];
    snprintf(hdr, sizeof(hdr), "n=%lu{", (unsigned long)dict.count);
    sdk_diag_append(out, outSize, &pos, hdr);
    int shown = 0;
    for (size_t i = 0; i < focusN; ++i) {
        if (pos + 16 >= (outSize < kSdkDiagFieldMax ? outSize : kSdkDiagFieldMax)) break;
        NSString* kns = [NSString stringWithUTF8String:focusKeys[i]];
        id v = kns ? [dict objectForKey:kns] : nil;
        if (!v) continue;
        if (shown > 0) sdk_diag_append(out, outSize, &pos, ",");
        sdk_diag_append(out, outSize, &pos, focusKeys[i]);
        sdk_diag_append(out, outSize, &pos, "=");
        char vbuf[80] = {0};
        if ([v isKindOfClass:[NSString class]]) {
            NSString* sv = (NSString*)v;
            if (sv.length <= 24) {
                sdk_diag_summarize_scalar_or_obj(sv, vbuf, sizeof(vbuf), false);
            } else {
                snprintf(vbuf, sizeof(vbuf), "str(len=%lu)", (unsigned long)sv.length);
            }
        } else if ([v isKindOfClass:[NSArray class]]) {
            NSArray* av = (NSArray*)v;
            bool hasSelf = false;
            for (id it in av) {
                if ([it isKindOfClass:[NSString class]]) {
                    const char* cs = ((NSString*)it).UTF8String;
                    if (cs && (strcasestr(cs, "bob_plugin") != nullptr ||
                               (g_self_image_base[0] && strcasestr(cs, g_self_image_base) != nullptr))) {
                        hasSelf = true;
                        break;
                    }
                }
            }
            snprintf(vbuf, sizeof(vbuf), "arr(n=%lu,self=%d)", (unsigned long)av.count, hasSelf ? 1 : 0);
        } else {
            sdk_diag_summarize_scalar_or_obj(v, vbuf, sizeof(vbuf), true);
        }
        sdk_diag_append(out, outSize, &pos, vbuf);
        ++shown;
    }
    sdk_diag_append(out, outSize, &pos, "}");
}

// ---- 初始化时序记录：关键 SDK 类首次可用时机 ----
static const char* const kSdkDiagWatchedClasses[] = {
    "NTESRiskUniPerception",
    "NTESRiskUniUtil",
    "ada0e",
    "AntiCheatResult",
    "SmAntiFraud",
    "SmCollectManager",
    "SmSpecCollector",
    "SmAppCollector",
    "TuringIDServiceADBC",
    "turing_3D6MXIYgOZGQcADBC",
    "turing_3DIDEOYVADBC",
    "TuringShieldADBC",
    "UMANUtil",
    "GADCDeviceInfo",
    "BLYDevice",
};
static constexpr size_t kSdkDiagWatchedClassCount =
    sizeof(kSdkDiagWatchedClasses) / sizeof(kSdkDiagWatchedClasses[0]);
static bool           g_sdk_diag_cls_seen[kSdkDiagWatchedClassCount] = {};
static os_unfair_lock g_sdk_diag_cls_lock = OS_UNFAIR_LOCK_INIT;

static void sdk_diag_scan_classes(const char* phase) {
    // 禁止在 dyld 回调持锁路径调用；objc_getClass 与日志均在锁外执行
    for (size_t i = 0; i < kSdkDiagWatchedClassCount; ++i) {
        const char* cname = kSdkDiagWatchedClasses[i];
        bool already = false;
        os_unfair_lock_lock(&g_sdk_diag_cls_lock);
        already = g_sdk_diag_cls_seen[i];
        os_unfair_lock_unlock(&g_sdk_diag_cls_lock);
        if (already) continue;

        if (objc_getClass(cname) == Nil) continue;

        bool firstSeen = false;
        os_unfair_lock_lock(&g_sdk_diag_cls_lock);
        if (!g_sdk_diag_cls_seen[i]) {
            g_sdk_diag_cls_seen[i] = true;
            firstSeen = true;
        }
        os_unfair_lock_unlock(&g_sdk_diag_cls_lock);
        if (firstSeen) {
            sdk_diag_logf("cls_ready", "phase=%s class=%s", phase ? phase : "?", cname);
        }
    }
}

// ---- 只读生命周期与错误回调观测点（严禁修改入参、返回值与执行路径，原样透传并隔离 errno）----

// 1) NSNotificationCenter：只读观测含 SDK/错误关键词的通知摘要
static IMP g_orig_diag_nc_post = nullptr;
static bool sdk_diag_is_interesting_notif(const char* name) {
    if (!name || !name[0]) return false;
    static const char* const kKeywords[] = {
        "error", "fail", "risk", "ntes", "yidun", "turing",
        "shumei", "smanti", "anticheat", "cheat", "token", "penalty",
    };
    for (const char* kw : kKeywords) {
        if (strcasestr(name, kw) != nullptr) return true;
    }
    return false;
}

static void hooked_diag_nc_post(id self, SEL _cmd, NSNotificationName name, id obj, NSDictionary* userInfo) {
    int savedErrnoIn = errno;
    g_diag_nc_post_total.fetch_add(1, std::memory_order_relaxed);
    bool shouldLog = false;
    char nameBuf[128] = {0};
    char objBuf[kSdkDiagFieldMax + 1] = {0};
    char infoBuf[kSdkDiagFieldMax + 1] = {0};

    if (g_sdk_diag_reentry == 0 && name && [name isKindOfClass:[NSString class]]) {
        if ([name getCString:nameBuf maxLength:sizeof(nameBuf) encoding:NSUTF8StringEncoding] &&
            sdk_diag_is_interesting_notif(nameBuf)) {
            SdkDiagReentryGuard guard;
            if (guard.active) {
                shouldLog = true;
                sdk_diag_summarize_scalar_or_obj(obj, objBuf, sizeof(objBuf));
                sdk_diag_summarize_scalar_or_obj(userInfo, infoBuf, sizeof(infoBuf));
            }
        }
    }
    if (shouldLog) {
        g_diag_nc_post_logged.fetch_add(1, std::memory_order_relaxed);
        sdk_diag_logf("notif", "name=%s obj=%s userInfo=%s", nameBuf, objBuf, infoBuf);
    }

    errno = savedErrnoIn;
    if (g_orig_diag_nc_post) {
        ((void (*)(id, SEL, NSNotificationName, id, NSDictionary*))g_orig_diag_nc_post)(self, _cmd, name, obj, userInfo);
    }
}

// 2) NTESRiskUniPerception (only when ENABLE_NTES_SWIZZLE=1 so method table stays clean at =0),
//    AntiCheatResult setters, ada0e -data, and NTESRiskUniUtil +safeCommToServer* read-only observers
#if ENABLE_NTES_SWIZZLE
static IMP g_orig_diag_ntes_init = nullptr;
static void hooked_diag_ntes_init(id self, SEL _cmd, id appId, id callback) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();
    char appBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(appId, appBuf, sizeof(appBuf));
        }
    }
    sdk_diag_logf("ntes_init", "enter cls=%s appId=%s hasCb=%d",
                  object_getClassName(self), appBuf, callback ? 1 : 0);

    errno = savedErrnoIn;
    if (g_orig_diag_ntes_init) {
        ((void (*)(id, SEL, id, id))g_orig_diag_ntes_init)(self, _cmd, appId, callback);
    }
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    sdk_diag_logf("ntes_init", "exit cls=%s dur=%llums",
                  object_getClassName(self), (unsigned long long)durMs);
    errno = savedErrnoOut;
}

static IMP g_orig_diag_ntes_getToken = nullptr;
static id hooked_diag_ntes_getToken(id self, SEL _cmd, id businessId, int timeout, BOOL useCache) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();
    char bidBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(businessId, bidBuf, sizeof(bidBuf));
        }
    }

    errno = savedErrnoIn;
    id res = g_orig_diag_ntes_getToken
        ? ((id (*)(id, SEL, id, int, BOOL))g_orig_diag_ntes_getToken)(self, _cmd, businessId, timeout, useCache)
        : nil;
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    int resCode = -1;
    char codeStrBuf[kSdkDiagFieldMax + 1] = "nil";
    unsigned long tokLen = 0;
    {
        SdkDiagReentryGuard guard;
        if (guard.active && res) {
            SEL sCode = sel_registerName("code");
            SEL sCodeStr = sel_registerName("codeStr");
            SEL sTok = sel_registerName("token");
            if ([res respondsToSelector:sCode]) {
                resCode = ((int (*)(id, SEL))objc_msgSend)(res, sCode);
            }
            if ([res respondsToSelector:sCodeStr]) {
                id cs = ((id (*)(id, SEL))objc_msgSend)(res, sCodeStr);
                sdk_diag_summarize_scalar_or_obj(cs, codeStrBuf, sizeof(codeStrBuf));
            }
            if ([res respondsToSelector:sTok]) {
                id tk = ((id (*)(id, SEL))objc_msgSend)(res, sTok);
                if (tk && [tk isKindOfClass:[NSString class]]) {
                    tokLen = (unsigned long)((NSString*)tk).length;
                }
            }
        }
    }
    sdk_diag_logf("ntes_token", "sync bid=%s timeout=%d cache=%d dur=%llums res=%s code=%d codeStr=%s tokLen=%lu",
                  bidBuf, timeout, useCache ? 1 : 0, (unsigned long long)durMs,
                  res ? object_getClassName(res) : "nil", resCode, codeStrBuf, tokLen);
    errno = savedErrnoOut;
    return res;
}

static IMP g_orig_diag_ntes_getTokenAsync = nullptr;
static void hooked_diag_ntes_getTokenAsync(id self, SEL _cmd, id businessId, int timeout, BOOL useCache, id handler) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();
    char bidBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(businessId, bidBuf, sizeof(bidBuf));
        }
    }

    errno = savedErrnoIn;
    if (g_orig_diag_ntes_getTokenAsync) {
        ((void (*)(id, SEL, id, int, BOOL, id))g_orig_diag_ntes_getTokenAsync)(self, _cmd, businessId, timeout, useCache, handler);
    }
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    sdk_diag_logf("ntes_token_async", "bid=%s timeout=%d cache=%d hasHandler=%d dur=%llums",
                  bidBuf, timeout, useCache ? 1 : 0, handler ? 1 : 0, (unsigned long long)durMs);
    errno = savedErrnoOut;
}

static IMP g_orig_diag_ntes_setRoleInfo = nullptr;
static int hooked_diag_ntes_setRoleInfo(id self, SEL _cmd, id bizId, id roleId, id roleName,
                                        id roleAccount, id roleServer, int serverId, id gameJson) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();

    errno = savedErrnoIn;
    int ret = g_orig_diag_ntes_setRoleInfo
        ? ((int (*)(id, SEL, id, id, id, id, id, int, id))g_orig_diag_ntes_setRoleInfo)(
              self, _cmd, bizId, roleId, roleName, roleAccount, roleServer, serverId, gameJson)
        : 0;
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    char jsonBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(gameJson, jsonBuf, sizeof(jsonBuf), true);
        }
    }
    sdk_diag_logf("ntes_role", "serverId=%d ret=%d dur=%llums gameJson=%s",
                  serverId, ret, (unsigned long long)durMs, jsonBuf);
    errno = savedErrnoOut;
    return ret;
}

static IMP g_orig_diag_ntes_ioctl = nullptr;
static id hooked_diag_ntes_ioctl(id self, SEL _cmd, int cmd, id data) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();

    errno = savedErrnoIn;
    id res = g_orig_diag_ntes_ioctl
        ? ((id (*)(id, SEL, int, id))g_orig_diag_ntes_ioctl)(self, _cmd, cmd, data)
        : nil;
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    char inBuf[kSdkDiagFieldMax + 1] = {0};
    char outBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(data, inBuf, sizeof(inBuf));
            sdk_diag_summarize_scalar_or_obj(res, outBuf, sizeof(outBuf), cmd == 8);
        }
    }
    sdk_diag_logf("ntes_ioctl", "cmd=%d dur=%llums in=%s out=%s",
                  cmd, (unsigned long long)durMs, inBuf, outBuf);
    errno = savedErrnoOut;
    return res;
}
#endif // ENABLE_NTES_SWIZZLE

static IMP g_orig_diag_ac_setCode = nullptr;
static void hooked_diag_ac_setCode(id self, SEL _cmd, int code) {
    int savedErrnoIn = errno;
    sdk_diag_logf("ac_result_code", "cls=%s sel=%s code=%d err=%d",
                  object_getClassName(self), sel_getName(_cmd), code,
                  (code != 0 && code != 200) ? 1 : 0);
    errno = savedErrnoIn;
    if (g_orig_diag_ac_setCode) {
        ((void (*)(id, SEL, int))g_orig_diag_ac_setCode)(self, _cmd, code);
    }
}

static IMP g_orig_diag_ac_setCodeStr = nullptr;
static void hooked_diag_ac_setCodeStr(id self, SEL _cmd, id codeStr) {
    int savedErrnoIn = errno;
    char sbuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(codeStr, sbuf, sizeof(sbuf));
        }
    }
    sdk_diag_logf("ac_result_codeStr", "cls=%s codeStr=%s", object_getClassName(self), sbuf);
    errno = savedErrnoIn;
    if (g_orig_diag_ac_setCodeStr) {
        ((void (*)(id, SEL, id))g_orig_diag_ac_setCodeStr)(self, _cmd, codeStr);
    }
}

static IMP g_orig_diag_ac_setToken = nullptr;
static void hooked_diag_ac_setToken(id self, SEL _cmd, id token) {
    int savedErrnoIn = errno;
    char tbuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(token, tbuf, sizeof(tbuf), true);
        }
    }
    sdk_diag_logf("ac_result_token", "cls=%s token=%s", object_getClassName(self), tbuf);
    errno = savedErrnoIn;
    if (g_orig_diag_ac_setToken) {
        ((void (*)(id, SEL, id))g_orig_diag_ac_setToken)(self, _cmd, token);
    }
}

// 3) 数美 SmAntiFraud 只读观测
static IMP g_orig_diag_sm_initOpt = nullptr;
static long hooked_diag_sm_initOpt(id self, SEL _cmd, id opt) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();

    errno = savedErrnoIn;
    long ret = g_orig_diag_sm_initOpt
        ? ((long (*)(id, SEL, id))g_orig_diag_sm_initOpt)(self, _cmd, opt)
        : 0;
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    char optBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(opt, optBuf, sizeof(optBuf));
        }
    }
    sdk_diag_logf("sm_init", "cls=%s opt=%s ret=%ld dur=%llums",
                  object_getClassName(self), optBuf, ret, (unsigned long long)durMs);
    errno = savedErrnoOut;
    return ret;
}

static IMP g_orig_diag_sm_create = nullptr;
static void hooked_diag_sm_create(id self, SEL _cmd, id opt) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();

    errno = savedErrnoIn;
    if (g_orig_diag_sm_create) {
        ((void (*)(id, SEL, id))g_orig_diag_sm_create)(self, _cmd, opt);
    }
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    sdk_diag_logf("sm_create", "cls=%s opt=%s dur=%llums",
                  object_getClassName(self), opt ? object_getClassName(opt) : "nil",
                  (unsigned long long)durMs);
    errno = savedErrnoOut;
}

static IMP g_orig_diag_sm_createAsyn = nullptr;
static void hooked_diag_sm_createAsyn(id self, SEL _cmd) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();

    errno = savedErrnoIn;
    if (g_orig_diag_sm_createAsyn) {
        ((void (*)(id, SEL))g_orig_diag_sm_createAsyn)(self, _cmd);
    }
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    sdk_diag_logf("sm_createAsyn", "cls=%s dur=%llums",
                  object_getClassName(self), (unsigned long long)durMs);
    errno = savedErrnoOut;
}

static IMP g_orig_diag_sm_check = nullptr;
static long hooked_diag_sm_check(id self, SEL _cmd, id arg) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();

    errno = savedErrnoIn;
    long ret = g_orig_diag_sm_check
        ? ((long (*)(id, SEL, id))g_orig_diag_sm_check)(self, _cmd, arg)
        : 0;
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    char argBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(arg, argBuf, sizeof(argBuf));
        }
    }
    sdk_diag_logf("sm_check", "cls=%s arg=%s ret=%ld dur=%llums",
                  object_getClassName(self), argBuf, ret, (unsigned long long)durMs);
    errno = savedErrnoOut;
    return ret;
}

// 4) 腾讯图灵盾 TuringIDServiceADBC / TuringShieldADBC / 错误回调只读观测
static IMP g_orig_diag_turing_start = nullptr;
static void hooked_diag_turing_start(id self, SEL _cmd) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();

    errno = savedErrnoIn;
    if (g_orig_diag_turing_start) {
        ((void (*)(id, SEL))g_orig_diag_turing_start)(self, _cmd);
    }
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    sdk_diag_logf("turing_start", "cls=%s dur=%llums",
                  object_getClassName(self), (unsigned long long)durMs);
    errno = savedErrnoOut;
}

static IMP g_orig_diag_turing_startUid = nullptr;
static void hooked_diag_turing_startUid(id self, SEL _cmd, id uid) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();

    errno = savedErrnoIn;
    if (g_orig_diag_turing_startUid) {
        ((void (*)(id, SEL, id))g_orig_diag_turing_startUid)(self, _cmd, uid);
    }
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    char uidBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(uid, uidBuf, sizeof(uidBuf), true);
        }
    }
    sdk_diag_logf("turing_startUid", "cls=%s uid=%s dur=%llums",
                  object_getClassName(self), uidBuf, (unsigned long long)durMs);
    errno = savedErrnoOut;
}

static IMP g_orig_diag_turing_fetchSync = nullptr;
static id hooked_diag_turing_fetchSync(id self, SEL _cmd) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();

    errno = savedErrnoIn;
    id res = g_orig_diag_turing_fetchSync
        ? ((id (*)(id, SEL))g_orig_diag_turing_fetchSync)(self, _cmd)
        : nil;
    int savedErrnoOut = errno;

    uint64_t durMs = sdk_diag_dur_ms(tStart);
    char errBuf[kSdkDiagFieldMax + 1] = "nil";
    unsigned long tdidLen = 0;
    {
        SdkDiagReentryGuard guard;
        if (guard.active && res) {
            SEL sErr = sel_registerName("error");
            SEL sTdid = sel_registerName("TDIDTicket");
            if ([res respondsToSelector:sErr]) {
                id err = ((id (*)(id, SEL))objc_msgSend)(res, sErr);
                sdk_diag_summarize_scalar_or_obj(err, errBuf, sizeof(errBuf));
            }
            if ([res respondsToSelector:sTdid]) {
                id td = ((id (*)(id, SEL))objc_msgSend)(res, sTdid);
                if (td && [td isKindOfClass:[NSString class]]) {
                    tdidLen = (unsigned long)((NSString*)td).length;
                }
            }
        }
    }
    sdk_diag_logf("turing_fetchSync", "cls=%s dur=%llums res=%s tdidLen=%lu err=%s",
                  object_getClassName(self), (unsigned long long)durMs,
                  res ? object_getClassName(res) : "nil", tdidLen, errBuf);
    errno = savedErrnoOut;
    return res;
}

static IMP g_orig_diag_turing_markPostErr = nullptr;
static void hooked_diag_turing_markPostErr(id self, SEL _cmd, id err) {
    int savedErrnoIn = errno;
    char errBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(err, errBuf, sizeof(errBuf));
        }
    }
    sdk_diag_logf("turing_postErr", "cls=%s err=%s", object_getClassName(self), errBuf);
    errno = savedErrnoIn;
    if (g_orig_diag_turing_markPostErr) {
        ((void (*)(id, SEL, id))g_orig_diag_turing_markPostErr)(self, _cmd, err);
    }
}

static IMP g_orig_diag_turing_predSetErr = nullptr;
static void hooked_diag_turing_predSetErr(id self, SEL _cmd, id err) {
    int savedErrnoIn = errno;
    if (err) {
        char errBuf[kSdkDiagFieldMax + 1] = {0};
        {
            SdkDiagReentryGuard guard;
            if (guard.active) {
                sdk_diag_summarize_scalar_or_obj(err, errBuf, sizeof(errBuf));
            }
        }
        sdk_diag_logf("turing_predErr", "cls=%s err=%s", object_getClassName(self), errBuf);
    }
    errno = savedErrnoIn;
    if (g_orig_diag_turing_predSetErr) {
        ((void (*)(id, SEL, id))g_orig_diag_turing_predSetErr)(self, _cmd, err);
    }
}

static IMP g_orig_diag_ada0e_data = nullptr;
static id hooked_diag_ada0e_data(id self, SEL _cmd) {
    int savedErrnoIn = errno;
    uint64_t tStart = sdk_diag_now_ns();
    errno = savedErrnoIn;
    id res = g_orig_diag_ada0e_data
        ? ((id (*)(id, SEL))g_orig_diag_ada0e_data)(self, _cmd)
        : nil;
    int savedErrnoOut = errno;
    uint64_t durMs = sdk_diag_dur_ms(tStart);
    if (res && [res isKindOfClass:[NSData class]]) {
        NSData* d = (NSData*)res;
        NSUInteger dlen = d.length;
        bool diagOk = false;
        char pbBuf[kSdkDiagFieldMax + 1] = {0};
        char hexBuf[257] = {0};
        char asciiBuf[129] = {0};
        {
            SdkDiagReentryGuard guard;
            if (guard.active) {
                diagOk = true;
                sdk_diag_summarize_pb_wire(d, pbBuf, sizeof(pbBuf));
                if (dlen <= 512) {
                    const uint8_t* bytes = static_cast<const uint8_t*>(d.bytes);
                    sdk_diag_format_hex_ascii(bytes, dlen, 128,
                                              hexBuf, sizeof(hexBuf),
                                              asciiBuf, sizeof(asciiBuf));
                }
            }
        }
        if (diagOk) {
            if (dlen <= 512) {
                sdk_diag_logf("ada0e_data", "len=%lu dur=%llums wire=%s ascii=\"%s\" hex=%s",
                              (unsigned long)dlen, (unsigned long long)durMs, pbBuf, asciiBuf, hexBuf);
            } else {
                sdk_diag_logf("ada0e_data", "len=%lu dur=%llums wire=%s",
                              (unsigned long)dlen, (unsigned long long)durMs, pbBuf);
            }
        }
    } else {
        sdk_diag_logf("ada0e_data", "len=0 dur=%llums res=%s",
                      (unsigned long long)durMs, res ? object_getClassName(res) : "nil");
    }
    errno = savedErrnoOut;
    return res;
}

static IMP g_orig_diag_ntes_safeComm = nullptr;
static id hooked_diag_ntes_safeComm(id self, SEL _cmd, int alg, id data, id* err) {
    int savedErrnoIn = errno;
    char inBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(data, inBuf, sizeof(inBuf), true);
        }
    }
    errno = savedErrnoIn;
    id res = g_orig_diag_ntes_safeComm
        ? ((id (*)(id, SEL, int, id, id*))g_orig_diag_ntes_safeComm)(self, _cmd, alg, data, err)
        : nil;
    int savedErrnoOut = errno;
    sdk_diag_logf("ntes_safeComm", "alg=%d in=%s outLen=%lu",
                  alg, inBuf,
                  (res && [res isKindOfClass:[NSString class]]) ? (unsigned long)((NSString*)res).length : 0UL);
    errno = savedErrnoOut;
    return res;
}

static IMP g_orig_diag_ntes_safeCommV30 = nullptr;
static id hooked_diag_ntes_safeCommV30(id self, SEL _cmd, int type, int alg, id data, BOOL isCrucial, id* err) {
    int savedErrnoIn = errno;
    char inBuf[kSdkDiagFieldMax + 1] = {0};
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            sdk_diag_summarize_scalar_or_obj(data, inBuf, sizeof(inBuf), true);
        }
    }
    errno = savedErrnoIn;
    id res = g_orig_diag_ntes_safeCommV30
        ? ((id (*)(id, SEL, int, int, id, BOOL, id*))g_orig_diag_ntes_safeCommV30)(self, _cmd, type, alg, data, isCrucial, err)
        : nil;
    int savedErrnoOut = errno;
    sdk_diag_logf("ntes_safeComm30", "type=%d alg=%d crucial=%d in=%s outLen=%lu",
                  type, alg, (int)isCrucial, inBuf,
                  (res && [res isKindOfClass:[NSString class]]) ? (unsigned long)((NSString*)res).length : 0UL);
    errno = savedErrnoOut;
    return res;
}

static void sdk_diag_probe_native_rpc(const char* trigger) {
    int savedErrno = errno;
    uintptr_t ufBase = cached_uf_base();
    void* pRpcInit = orig_dlsym ? orig_dlsym(RTLD_DEFAULT, "RpcInit") : dlsym(RTLD_DEFAULT, "RpcInit");
    void* pRpcCall = orig_dlsym ? orig_dlsym(RTLD_DEFAULT, "RpcCall") : dlsym(RTLD_DEFAULT, "RpcCall");
    void* pRpcStatus = orig_dlsym ? orig_dlsym(RTLD_DEFAULT, "RpcStatus") : dlsym(RTLD_DEFAULT, "RpcStatus");
    void* pGameSign = orig_dlsym ? orig_dlsym(RTLD_DEFAULT, "GetGameSignIOS") : dlsym(RTLD_DEFAULT, "GetGameSignIOS");
    int guardInit = -1;
    int rpcStatusVal = -1;
    // Read-only C++ static guard & status field ONLY when UnityFramework build matches 19.6.4 exact offset.
    if (ufBase != 0 && pRpcStatus &&
        ((uintptr_t)pRpcStatus - ufBase) == (uintptr_t)0x26871c) {
        const uint8_t* guardByte = (const uint8_t*)(ufBase + (uintptr_t)0x5c114d8);
        guardInit = (int)(*guardByte & 1u);
        if (guardInit == 1) {
            const int32_t* stPtr = (const int32_t*)(ufBase + (uintptr_t)0x5c113d0 + (uintptr_t)0xa8);
            rpcStatusVal = (int)(*stPtr);
        }
    }
    sdk_diag_logf("native_rpc", "trig=%s initSym=%d callSym=%d stSym=%d signSym=%d rpcInited=%d status=%d",
                  trigger ? trigger : "-",
                  pRpcInit ? 1 : 0, pRpcCall ? 1 : 0, pRpcStatus ? 1 : 0, pGameSign ? 1 : 0,
                  guardInit, rpcStatusVal);
    errno = savedErrno;
}

static IMP g_orig_diag_sm_wrap = nullptr;
static id hooked_diag_sm_wrap(id self, SEL _cmd, id dict) {
    int savedErrnoIn = errno;
    bool diagOk = false;
    char clsBuf[96] = {0};
    int mode = 0; // 0=other/nil, 1=NSData, 2=NSString, 3=NSDictionary
    unsigned long objLen = 0;
    unsigned long rawDictCount = 0;
    unsigned long skippedLong = 0;
    char hexBuf[193] = {0};
    char asciiBuf[97] = {0};
    char strBuf[520] = {0};
    char otherBuf[kSdkDiagFieldMax + 1] = {0};
    SdkDiagKvChunks kvChunks;
    memset(&kvChunks, 0, sizeof(kvChunks));
    {
        SdkDiagReentryGuard guard;
        if (guard.active) {
            diagOk = true;
            if (!dict) {
                strlcpy(clsBuf, "(nil)", sizeof(clsBuf));
                strlcpy(otherBuf, "nil", sizeof(otherBuf));
            } else {
                NSString* clsName = NSStringFromClass([dict class]);
                sdk_diag_copy_nsstring_utf8(clsName, 80, clsBuf, sizeof(clsBuf));
                if ([dict isKindOfClass:[NSData class]]) {
                    mode = 1;
                    NSData* d = (NSData*)dict;
                    objLen = static_cast<unsigned long>(d.length);
                    const uint8_t* bytes = static_cast<const uint8_t*>(d.bytes);
                    sdk_diag_format_hex_ascii(bytes, d.length, 96,
                                              hexBuf, sizeof(hexBuf),
                                              asciiBuf, sizeof(asciiBuf));
                } else if ([dict isKindOfClass:[NSString class]]) {
                    NSString* s = (NSString*)dict;
                    objLen = static_cast<unsigned long>(s.length);
                    NSData* jdata = [s dataUsingEncoding:NSUTF8StringEncoding];
                    id parsed = jdata ? [NSJSONSerialization JSONObjectWithData:jdata options:0 error:nil] : nil;
                    if ([parsed isKindOfClass:[NSDictionary class]]) {
                        mode = 3;
                        NSDictionary* rawDict = (NSDictionary*)parsed;
                        rawDictCount = static_cast<unsigned long>(rawDict.count);
                        NSMutableDictionary* filtered = [NSMutableDictionary dictionaryWithCapacity:rawDict.count];
                        for (id k in rawDict) {
                            id v = [rawDict objectForKey:k];
                            if (!v) continue;
                            if ([v isKindOfClass:[NSString class]]) {
                                NSString* vs = (NSString*)v;
                                if (vs.length > 64 && [vs rangeOfString:@"|0x"].location != NSNotFound) {
                                    ++skippedLong;
                                    continue;
                                }
                            } else if ([v isKindOfClass:[NSDictionary class]]) {
                                NSDictionary* sub = (NSDictionary*)v;
                                for (id sk in sub) {
                                    id sv = [sub objectForKey:sk];
                                    if (!sv) continue;
                                    if ([sv isKindOfClass:[NSString class]]) {
                                        NSString* svs = (NSString*)sv;
                                        if (svs.length > 64 && [svs rangeOfString:@"|0x"].location != NSNotFound) {
                                            ++skippedLong;
                                            continue;
                                        }
                                    }
                                    NSString* flatKey = [NSString stringWithFormat:@"%@.%@", k, sk];
                                    [filtered setObject:sv forKey:flatKey];
                                }
                                continue;
                            }
                            [filtered setObject:v forKey:k];
                        }
                        sdk_diag_collect_sorted_dict_kv(filtered, 256, &kvChunks, 18);
                    } else {
                        mode = 2;
                        sdk_diag_copy_nsstring_utf8(s, 256, strBuf, sizeof(strBuf));
                    }
                } else if ([dict isKindOfClass:[NSDictionary class]]) {
                    mode = 3;
                    sdk_diag_collect_sorted_dict_kv((NSDictionary*)dict, 128, &kvChunks);
                } else {
                    mode = 0;
                    sdk_diag_summarize_scalar_or_obj(dict, otherBuf, sizeof(otherBuf), false);
                }
            }
        }
    }
    if (diagOk) {
        if (mode == 1) {
            sdk_diag_logf("sm_wrap", "cls=%s len=%lu hex=%s ascii=\"%s\"",
                          clsBuf[0] ? clsBuf : "?", objLen, hexBuf, asciiBuf);
        } else if (mode == 2) {
            sdk_diag_logf("sm_wrap", "cls=%s len=%lu str=\"%s\"",
                          clsBuf[0] ? clsBuf : "?", objLen, strBuf);
        } else if (mode == 3) {
            if (kvChunks.chunkCount <= 1) {
                if (objLen > 0) {
                    sdk_diag_logf("sm_wrap", "cls=%s jsonLen=%lu rawN=%lu skip=%lu kept=%lu {%s}",
                                  clsBuf[0] ? clsBuf : "?", objLen, rawDictCount, skippedLong,
                                  kvChunks.shownCount, (kvChunks.chunkCount == 1) ? kvChunks.buf[0] : "");
                } else {
                    sdk_diag_logf("sm_wrap", "cls=%s in=n=%lu shown=%lu {%s}",
                                  clsBuf[0] ? clsBuf : "?", kvChunks.totalCount, kvChunks.shownCount,
                                  (kvChunks.chunkCount == 1) ? kvChunks.buf[0] : "");
                }
            } else {
                if (objLen > 0) {
                    sdk_diag_logf("sm_wrap", "cls=%s jsonLen=%lu rawN=%lu skip=%lu kept=%lu shown=%lu chunks=%d",
                                  clsBuf[0] ? clsBuf : "?", objLen, rawDictCount, skippedLong,
                                  kvChunks.totalCount, kvChunks.shownCount, kvChunks.chunkCount);
                } else {
                    sdk_diag_logf("sm_wrap", "cls=%s in=n=%lu shown=%lu chunks=%d",
                                  clsBuf[0] ? clsBuf : "?", kvChunks.totalCount, kvChunks.shownCount,
                                  kvChunks.chunkCount);
                }
                for (int c = 0; c < kvChunks.chunkCount; ++c) {
                    char partTag[32];
                    snprintf(partTag, sizeof(partTag), "sm_wrap_p%d", c + 1);
                    sdk_diag_logf(partTag, "part=%d/%d idx=%lu..%lu n=%lu {%s}",
                                  c + 1, kvChunks.chunkCount,
                                  kvChunks.chunkStart[c], kvChunks.chunkEnd[c],
                                  kvChunks.totalCount, kvChunks.buf[c]);
                }
            }
        } else {
            sdk_diag_logf("sm_wrap", "cls=%s in=%s",
                          clsBuf[0] ? clsBuf : "?", otherBuf[0] ? otherBuf : "non-dict");
        }
    }
    errno = savedErrnoIn;
    id res = g_orig_diag_sm_wrap
        ? ((id (*)(id, SEL, id))g_orig_diag_sm_wrap)(self, _cmd, dict)
        : nil;
    return res;
}

static IMP g_orig_diag_turing_features = nullptr;
static id hooked_diag_turing_features(id self, SEL _cmd) {
    int savedErrnoIn = errno;
    errno = savedErrnoIn;
    id res = g_orig_diag_turing_features
        ? ((id (*)(id, SEL))g_orig_diag_turing_features)(self, _cmd)
        : nil;
    int savedErrnoOut = errno;
    if (res && [res isKindOfClass:[NSDictionary class]]) {
        bool diagOk = false;
        SdkDiagKvChunks kvChunks;
        memset(&kvChunks, 0, sizeof(kvChunks));
        {
            SdkDiagReentryGuard guard;
            if (guard.active) {
                diagOk = true;
                sdk_diag_collect_sorted_dict_kv((NSDictionary*)res, 128, &kvChunks, 18);
            }
        }
        if (diagOk) {
            if (kvChunks.chunkCount <= 1) {
                sdk_diag_logf("turing_features_p1", "out=n=%lu shown=%lu {%s}",
                              kvChunks.totalCount, kvChunks.shownCount,
                              (kvChunks.chunkCount == 1) ? kvChunks.buf[0] : "");
            } else {
                sdk_diag_logf("turing_features", "out=n=%lu shown=%lu chunks=%d",
                              kvChunks.totalCount, kvChunks.shownCount, kvChunks.chunkCount);
                for (int c = 0; c < kvChunks.chunkCount; ++c) {
                    char partTag[32];
                    snprintf(partTag, sizeof(partTag), "turing_features_p%d", c + 1);
                    sdk_diag_logf(partTag, "part=%d/%d idx=%lu..%lu n=%lu {%s}",
                                  c + 1, kvChunks.chunkCount,
                                  kvChunks.chunkStart[c], kvChunks.chunkEnd[c],
                                  kvChunks.totalCount, kvChunks.buf[c]);
                }
            }
        }
    }
    errno = savedErrnoOut;
    return res;
}

static void sdk_diag_install_early(void) {
    (void)sdk_diag_elapsed_ms();
    static dispatch_once_t ncOnce;
    dispatch_once(&ncOnce, ^{
        swizzle_inst_method("NSNotificationCenter",
                            "postNotificationName:object:userInfo:",
                            (IMP)hooked_diag_nc_post,
                            &g_orig_diag_nc_post);
        sdk_diag_logf("diag_boot", "ENABLE_SDK_DIAG=1 early observers installed");
    });
    sdk_diag_scan_classes("install_guards");
}

static void sdk_diag_on_sdk_check(const char* phase) {
    sdk_diag_scan_classes(phase);

    if (objc_getClass("NTESRiskUniPerception") != Nil) {
        static dispatch_once_t ntesDiagOnce;
        dispatch_once(&ntesDiagOnce, ^{
#if ENABLE_NTES_SWIZZLE
            swizzle_inst_method("NTESRiskUniPerception", "init:callback:",
                                (IMP)hooked_diag_ntes_init, &g_orig_diag_ntes_init);
            swizzle_inst_method("NTESRiskUniPerception", "getToken:withTimeout:useCache:",
                                (IMP)hooked_diag_ntes_getToken, &g_orig_diag_ntes_getToken);
            swizzle_inst_method("NTESRiskUniPerception", "getTokenAsync:withTimeout:useCache:completeHandler:",
                                (IMP)hooked_diag_ntes_getTokenAsync, &g_orig_diag_ntes_getTokenAsync);
            swizzle_inst_method("NTESRiskUniPerception", "setRoleInfo:roleId:roleName:roleAccount:roleServer:serverId:gameJson:",
                                (IMP)hooked_diag_ntes_setRoleInfo, &g_orig_diag_ntes_setRoleInfo);
            swizzle_inst_method("NTESRiskUniPerception", "ioctl:withData:",
                                (IMP)hooked_diag_ntes_ioctl, &g_orig_diag_ntes_ioctl);
#endif
            swizzle_inst_method("AntiCheatResult", "setCode:",
                                (IMP)hooked_diag_ac_setCode, &g_orig_diag_ac_setCode);
            swizzle_inst_method("AntiCheatResult", "setCodeStr:",
                                (IMP)hooked_diag_ac_setCodeStr, &g_orig_diag_ac_setCodeStr);
            swizzle_inst_method("AntiCheatResult", "setToken:",
                                (IMP)hooked_diag_ac_setToken, &g_orig_diag_ac_setToken);
            swizzle_inst_method("ada0e", "data",
                                (IMP)hooked_diag_ada0e_data, &g_orig_diag_ada0e_data);
            swizzle_cls_method("NTESRiskUniUtil", "safeCommToServer:withData:error:",
                               (IMP)hooked_diag_ntes_safeComm, &g_orig_diag_ntes_safeComm);
            swizzle_cls_method("NTESRiskUniUtil", "safeCommToServerV30:alg:withData:isCrucial:error:",
                               (IMP)hooked_diag_ntes_safeCommV30, &g_orig_diag_ntes_safeCommV30);
            sdk_diag_probe_native_rpc("sdk_check");
            sdk_diag_logf("diag_install", "installed NTES/AntiCheatResult/ada0e/safeComm read-only observers (ntes_swz=%d)",
                          ENABLE_NTES_SWIZZLE);
        });
    }

    if (objc_getClass("SmAntiFraud") != Nil) {
        static dispatch_once_t smDiagOnce;
        dispatch_once(&smDiagOnce, ^{
            swizzle_inst_method("SmAntiFraud", "initWithOption:",
                                (IMP)hooked_diag_sm_initOpt, &g_orig_diag_sm_initOpt);
            swizzle_inst_method("SmAntiFraud", "create:",
                                (IMP)hooked_diag_sm_create, &g_orig_diag_sm_create);
            swizzle_inst_method("SmAntiFraud", "createAsyn",
                                (IMP)hooked_diag_sm_createAsyn, &g_orig_diag_sm_createAsyn);
            swizzle_inst_method("SmAntiFraud", "check:",
                                (IMP)hooked_diag_sm_check, &g_orig_diag_sm_check);
            swizzle_inst_method("SmCollectManager", "wrap:",
                                (IMP)hooked_diag_sm_wrap, &g_orig_diag_sm_wrap);
            sdk_diag_logf("diag_install", "installed SmAntiFraud read-only observers");
        });
    }

    if (objc_getClass("TuringIDServiceADBC") != Nil || objc_getClass("TuringShieldADBC") != Nil) {
        static dispatch_once_t turingDiagOnce;
        dispatch_once(&turingDiagOnce, ^{
            swizzle_inst_method("TuringIDServiceADBC", "startService",
                                (IMP)hooked_diag_turing_start, &g_orig_diag_turing_start);
            swizzle_inst_method("TuringIDServiceADBC", "startServiceWithUserID:",
                                (IMP)hooked_diag_turing_startUid, &g_orig_diag_turing_startUid);
            swizzle_inst_method("TuringIDServiceADBC", "fetchTuringIDSynchronically",
                                (IMP)hooked_diag_turing_fetchSync, &g_orig_diag_turing_fetchSync);
            swizzle_inst_method("TuringShieldADBC", "markFingerprintDidPostWithError:",
                                (IMP)hooked_diag_turing_markPostErr, &g_orig_diag_turing_markPostErr);
            swizzle_inst_method("TuringAnalysisPredictionADBC", "setError:",
                                (IMP)hooked_diag_turing_predSetErr, &g_orig_diag_turing_predSetErr);
            swizzle_inst_method("turing_3DIDEOYVADBC", "features",
                                (IMP)hooked_diag_turing_features, &g_orig_diag_turing_features);
            sdk_diag_logf("diag_install", "installed Turing read-only observers");
        });
    }
}
#endif // ENABLE_SDK_DIAG

static os_unfair_lock g_sdk_lock = OS_UNFAIR_LOCK_INIT;
static bool g_sdk_turing_done = false;
static std::atomic<bool> g_sdk_guards_done{false};

bool is_sdk_guards_installed() {
    return g_sdk_guards_done.load(std::memory_order_acquire);
}

void dump_diag_summary() {
#if ENABLE_SDK_DIAG
    char tbuf[96] = {0};
    sdk_diag_thread_desc(tbuf, sizeof(tbuf));
    bob_log::logf("[SDK-DIAG] +%llums [%s] hook_summary: sysctl=(tot=%llu ptraced=%llu) sysctlbyname=(tot=%llu ptraced=%llu) readdir=(tot=%llu hidden=%llu) smExecPath=%llu ncPost=(tot=%llu logged=%llu)",
                  (unsigned long long)sdk_diag_elapsed_ms(),
                  tbuf,
                  static_cast<unsigned long long>(g_diag_sysctl_total.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_diag_sysctl_ptraced.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_diag_sysctlbyname_total.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_diag_sysctlbyname_ptraced.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_diag_readdir_total.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_diag_readdir_hidden.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_diag_sm_exec_hits.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_diag_nc_post_total.load(std::memory_order_relaxed)),
                  static_cast<unsigned long long>(g_diag_nc_post_logged.load(std::memory_order_relaxed)));
#endif
}

void install_sdk_guards() {
    install_l1_env_guards();
#if ENABLE_NET_TRACE
    net_trace::check_event_hooks();
    net_trace::check_il2cpp_hooks();
#endif
#if ENABLE_SDK_DIAG
    sdk_diag_on_sdk_check("install_sdk_guards");
#endif
    if (g_sdk_guards_done.load(std::memory_order_acquire)) {
        return;
    }

    os_unfair_lock_lock(&g_sdk_lock);
    if (!g_sdk_turing_done && objc_getClass("turing_3D6MXIYgOZGQcADBC")) {
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "isBeingDebugged", (IMP)hooked_ret_NO);
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "debuggingFlag", (IMP)hooked_ret_0);
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "rootFlag", (IMP)hooked_ret_0);
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "injectingImageNames", (IMP)hooked_ret_empty_arr);
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "loadedImageNames", (IMP)hooked_turing_loadedImages, &g_orig_turing_loadedImages);
        g_sdk_turing_done = true;
        ac_probe_log("turing swizzled early");
    }
    os_unfair_lock_unlock(&g_sdk_lock);

    static dispatch_once_t sdkOnce;
    Class ntesCls = objc_getClass("NTESRiskUniPerception");
    if (!ntesCls) {
        return;
    }
    (void)cached_uf_base();
    dispatch_once(&sdkOnce, ^{
        // 1. 网易易盾 NTESRiskUniPerception + AntiCheatResult
        //    只在 ENABLE_NTES_SWIZZLE=1 才挂；=0 时易盾完全是原生的（我们的 IMP 不出现在它的方法表里）
#if ENABLE_NTES_SWIZZLE
        swizzle_inst_method("NTESRiskUniPerception", "setupTimer:andTimerBlock:", (IMP)hooked_ntes_setupTimer, &g_orig_ntes_setupTimer);
        swizzle_inst_method("NTESRiskUniPerception", "registerTouchEvent:andSceneId:", (IMP)hooked_ntes_registerTouch, &g_orig_ntes_registerTouch);
        swizzle_inst_method("NTESRiskUniPerception", "ioctl:withData:", (IMP)hooked_ntes_ioctl, &g_orig_ntes_ioctl);
        swizzle_inst_method("NTESRiskUniPerception", "showCaptcha:config:onSuccessBlock:onErrorBlock:onCloseBlock:", (IMP)hooked_ntes_showCaptcha, &g_orig_ntes_showCaptcha);
        swizzle_inst_method("AntiCheatResult", "code", (IMP)hooked_ac_code, &g_orig_ac_code);
        swizzle_inst_method("AntiCheatResult", "codeStr", (IMP)hooked_ac_codeStr, &g_orig_ac_codeStr);
        swizzle_inst_method("AntiCheatResult", "token", (IMP)hooked_ac_token, &g_orig_ac_token);
#else
        verify_ntes_methods_clean();
#endif
        bob_log::logf("[AC-BYPASS] NTES swizzle=%d (0=易盾全原生, 1=挂我们的IMP)", ENABLE_NTES_SWIZZLE);
#if ADD_ON_SHUMEI
        swizzle_inst_method("SmAppCollector", "getExecuteFilePath", (IMP)hooked_sm_exec_path, &g_orig_sm_exec_path);
#endif
#if ENABLE_EXPORT_PATCH
        patch_ret_zero_export("_IsJailBroken");
        patch_ret_zero_export("_IsPirated");
#endif

        // 2. 腾讯图灵盾 turing_3D6MXIYgOZGQcADBC（若前置早装未命中，此处补齐）
        os_unfair_lock_lock(&g_sdk_lock);
        if (!g_sdk_turing_done) {
            swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "isBeingDebugged", (IMP)hooked_ret_NO);
            swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "debuggingFlag", (IMP)hooked_ret_0);
            swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "rootFlag", (IMP)hooked_ret_0);
            swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "injectingImageNames", (IMP)hooked_ret_empty_arr);
            swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "loadedImageNames", (IMP)hooked_turing_loadedImages, &g_orig_turing_loadedImages);
            g_sdk_turing_done = true;
        }
        os_unfair_lock_unlock(&g_sdk_lock);

        // 3. 友盟 / 数美 / 第三方越狱与盗版布尔位
        swizzle_cls_method("UMANUtil", "isDeviceJailBreak", (IMP)hooked_ret_NO);
        swizzle_cls_method("UMANUtil", "isAppPirate", (IMP)hooked_ret_NO);
        swizzle_cls_method("UMANProtocolData", "isDeviceJailBreak", (IMP)hooked_ret_NO);
        swizzle_cls_method("UMANProtocolData", "isAppPirate", (IMP)hooked_ret_NO);
        swizzle_cls_method("MobClick", "isJailbroken", (IMP)hooked_ret_NO);
        swizzle_cls_method("MobClick", "isPirated", (IMP)hooked_ret_NO);
        swizzle_cls_method("GTCDeviceUtils", "isJailbreak", (IMP)hooked_ret_NO);
        swizzle_cls_method("GADCDeviceInfo", "isJailBreak", (IMP)hooked_ret_NO);
        swizzle_cls_method("BLYDevice", "isJailBreak", (IMP)hooked_ret_NO);
        swizzle_inst_method("BLYDevice", "isJailbroken", (IMP)hooked_ret_NO);

#if ADD_ON_SWZ_BOTH
        // 4. v3.8 Pro 补：其余调试/模拟器布尔位（补漏）
        swizzle_both("GADCDeviceInfo", "AmIBeingDebugged", (IMP)hooked_ret_NO);
        swizzle_both("GADCDeviceInfo", "isDebug", (IMP)hooked_ret_NO);
        swizzle_both("GADCDeviceInfo", "isSimulator", (IMP)hooked_ret_NO);
        swizzle_both("ShumeiSystemUtils", "isDebugging", (IMP)hooked_ret_NO);
        swizzle_both("UMANUtil", "isDebugging", (IMP)hooked_ret_NO);
        swizzle_both("BLYHelper", "isDebuggerAttached", (IMP)hooked_ret_NO);
#endif

        bob_log::logf("[AC-BYPASS] SDK guards installed (ntes/turing/umeng/extra)");
#if ENABLE_SDK_DIAG
        sdk_diag_on_sdk_check("sdk_guards_ready");
#endif
        g_sdk_guards_done.store(true, std::memory_order_release);
    });
}

void start_early_sdk_guard_poll() {
    if (is_sdk_guards_installed()) return;
    static dispatch_once_t pollOnce;
    dispatch_once(&pollOnce, ^{
        dispatch_semaphore_t sem = get_sdk_wake_sem();

        NSNotificationCenter* nc = [NSNotificationCenter defaultCenter];
        id bundleObs = [nc addObserverForName:NSBundleDidLoadNotification
                                       object:nil
                                        queue:nil
                                   usingBlock:^(NSNotification* note) {
            (void)note;
            if (!is_sdk_guards_installed()) {
                install_sdk_guards();
            }
            signal_sdk_guard_watcher();
        }];
        id launchObs = [nc addObserverForName:UIApplicationDidFinishLaunchingNotification
                                       object:nil
                                        queue:nil
                                   usingBlock:^(NSNotification* note) {
            (void)note;
            if (!is_sdk_guards_installed()) {
                install_sdk_guards();
            }
            signal_sdk_guard_watcher();
        }];

        dispatch_queue_t q = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0);
        g_sdk_watcher_running.store(true, std::memory_order_release);
        dispatch_async(q, ^{
            @autoreleasepool {
                for (int round = 0; round < 150; round++) {
                    if (is_sdk_guards_installed()) break;
                    install_sdk_guards();
                    if (is_sdk_guards_installed()) break;
                    // 由 on_dyld_image_added / NSBundleDidLoadNotification 合并唤醒，200ms 兜底检查（最多 30s）
                    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 200 * NSEC_PER_MSEC));
                    g_sdk_sem_pending.store(false, std::memory_order_release);
                }
                g_sdk_watcher_running.store(false, std::memory_order_release);
                [nc removeObserver:bundleObs];
                [nc removeObserver:launchObs];
            }
        });
    });
}

static void ensure_openurl_swizzled(void) {
    static dispatch_once_t openUrlOnce;
    dispatch_once(&openUrlOnce, ^{
        swizzle_inst_method("UIApplication", "openURL:options:completionHandler:",
                            (IMP)hooked_openURLOptions, &g_orig_openURLOptions);
    });
}

void install_guards(const char* orig_bundle_id) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        if (orig_bundle_id && orig_bundle_id[0]) {
            g_orig_bundle_id = [NSString stringWithUTF8String:orig_bundle_id];
        }
        bob_cfg::load();
        cloud_upd::load_cached();
        g_block_update = bob_cfg::get().block_update ? YES : NO;
        if (!cloud_upd::symbols().spoof_version.empty()) {
            g_spoof_version = [NSString stringWithUTF8String:cloud_upd::symbols().spoof_version.c_str()];
        }

        // 无条件优先执行 L1 C 环境重绑定
        install_l1_env_guards();

        swizzle_inst_method("NSBundle", "bundleIdentifier", (IMP)hooked_bundleIdentifier, &g_orig_bundleIdentifier);
        swizzle_inst_method("NSBundle", "infoDictionary", (IMP)hooked_infoDictionary, &g_orig_infoDictionary);
        swizzle_inst_method("NSBundle", "objectForInfoDictionaryKey:", (IMP)hooked_objectForInfoKey, &g_orig_objectForInfoKey);
        swizzle_inst_method("NSBundle", "load", (IMP)hooked_bundle_load, &g_orig_bundle_load);
        swizzle_inst_method("NSBundle", "loadAndReturnError:", (IMP)hooked_bundle_loadAndReturnError, &g_orig_bundle_loadAndReturnError);

        swizzle_inst_method("UIApplication", "canOpenURL:", (IMP)hooked_canOpenURL, &g_orig_canOpenURL);
        if (g_block_update) {
            ensure_openurl_swizzled();
        }

        swizzle_inst_method("NSFileManager", "fileExistsAtPath:", (IMP)hooked_fileExists, &g_orig_fileExists);
        swizzle_inst_method("NSFileManager", "fileExistsAtPath:isDirectory:", (IMP)hooked_fileExistsIsDir, &g_orig_fileExistsIsDir);
        swizzle_inst_method("NSFileManager", "contentsOfDirectoryAtPath:error:", (IMP)hooked_contentsOfDirPath, &g_orig_contentsOfDirPath);
        swizzle_inst_method("NSFileManager", "contentsOfDirectoryAtURL:includingPropertiesForKeys:options:error:", (IMP)hooked_contentsOfDirURL, &g_orig_contentsOfDirURL);
        swizzle_inst_method("NSFileManager", "subpathsAtPath:", (IMP)hooked_subpathsAtPath, &g_orig_subpathsAtPath);
        swizzle_inst_method("NSFileManager", "subpathsOfDirectoryAtPath:error:", (IMP)hooked_subpathsOfDirErr, &g_orig_subpathsOfDirErr);

#if ADD_ON_NSBUNDLE
        swizzle_inst_method("NSBundle", "pathForResource:ofType:", (IMP)hooked_pathForResource, &g_orig_pathForResource);
        swizzle_inst_method("NSBundle", "pathForResource:ofType:inDirectory:", (IMP)hooked_pathForResourceInDir, &g_orig_pathForResourceInDir);
        swizzle_inst_method("NSBundle", "URLForResource:withExtension:", (IMP)hooked_urlForResource, &g_orig_urlForResource);
        swizzle_inst_method("NSBundle", "URLForResource:withExtension:subdirectory:", (IMP)hooked_urlForResourceSubdir, &g_orig_urlForResourceSubdir);

        swizzle_cls_method("NSData", "dataWithContentsOfFile:", (IMP)hooked_dataWithFile, &g_orig_dataWithFile);
        swizzle_cls_method("NSData", "dataWithContentsOfFile:options:error:", (IMP)hooked_dataWithFileOptsErr, &g_orig_dataWithFileOptsErr);
        swizzle_cls_method("NSData", "dataWithContentsOfURL:", (IMP)hooked_dataWithURL, &g_orig_dataWithURL);
        swizzle_cls_method("NSData", "dataWithContentsOfURL:options:error:", (IMP)hooked_dataWithURLOptsErr, &g_orig_dataWithURLOptsErr);
        swizzle_cls_method("NSString", "stringWithContentsOfFile:encoding:error:", (IMP)hooked_stringWithFileEncErr, &g_orig_stringWithFileEncErr);
#endif

#if ENABLE_WINDOW_HIDE
        (void)[UIApplication class];
        init_uikit_text_range();
        swizzle_inst_method("UIApplication", "windows", (IMP)hooked_app_windows, &g_orig_app_windows);
        swizzle_inst_method("UIApplication", "keyWindow", (IMP)hooked_app_keyWindow, &g_orig_app_keyWindow);
        swizzle_own_inst_method("UIApplication", "valueForKey:", (IMP)hooked_app_valueForKey, &g_orig_app_valueForKey);
        swizzle_own_inst_method("UIApplication", "valueForKeyPath:", (IMP)hooked_app_valueForKeyPath, &g_orig_app_valueForKeyPath);
        swizzle_inst_method("UIWindowScene", "windows", (IMP)hooked_scene_windows, &g_orig_scene_windows);
        swizzle_inst_method("UIWindowScene", "keyWindow", (IMP)hooked_scene_keyWindow, &g_orig_scene_keyWindow);
        swizzle_own_inst_method("UIWindowScene", "valueForKey:", (IMP)hooked_scene_valueForKey, &g_orig_scene_valueForKey);
        swizzle_own_inst_method("UIWindowScene", "valueForKeyPath:", (IMP)hooked_scene_valueForKeyPath, &g_orig_scene_valueForKeyPath);
        swizzle_cls_method("UIWindow", "allWindowsIncludingInternalWindows:onlyVisibleWindows:", (IMP)hooked_window_allWindows, &g_orig_window_allWindows);
#endif

#if ENABLE_SDK_DIAG
        sdk_diag_install_early();
#endif
#if ENABLE_NET_TRACE
        net_trace::install();
#endif
        install_sdk_guards();
        start_early_sdk_guard_poll();
    });
}

} // namespace compat_guard

__attribute__((constructor(101)))
static void bob_compat_early_ctor(void) {
    compat_guard::install_guards("com.juzi.balls");
    compat_guard::install_sdk_guards();
    compat_guard::start_early_sdk_guard_poll();
}

@interface BobCompatLoader : NSObject
@end

@implementation BobCompatLoader
+ (void)load {
    compat_guard::install_guards("com.juzi.balls");
    compat_guard::install_sdk_guards();
    compat_guard::start_early_sdk_guard_poll();
}
@end
