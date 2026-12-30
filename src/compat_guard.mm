#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCrypto.h>
#import <mach-o/dyld.h>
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

static NSString* g_orig_bundle_id = @"com.juzi.balls";
static NSString* g_spoof_version  = @"19.7.7";
static BOOL      g_block_update   = NO;

// 诊断 probe（限 400 条）：定位入局卡死前最后调到的 hook
static int g_probe_n = 0;
static void ac_probe_log(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
static void ac_probe_log(const char* fmt, ...) {
    if (g_probe_n > 400) return;
    g_probe_n++;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    bob_log::logf("[AC-BYPASS] probe: %s", buf);
}

// 安全版开关：下面三项风险最高（写代码页 / 全局重绑 runtime 函数 / 改 getifaddrs 内存），先关掉定位闪退
#define ENABLE_EXPORT_PATCH   0   // _IsJailBroken/_IsPirated inline patch (vm_protect+写 __TEXT)
#define ENABLE_IMP_HOOK       0   // class_getMethodImplementation 全局 rebind
#define ENABLE_IFADDRS_HOOK   0   // getifaddrs utun -> lo0 原地改名

// ---- 二分定位用分组开关（bisect）----
#define ADD_ON_REBINDS   0   // sysctlbyname/getenv/readlink/statfs/readdir/dlopen/CFNetwork 代理

// ---- L1 环境 hook 细分组（2026-12-30 晚：易盾 swizzle 已撤，892 仍在时下一刀砍这里）----
// ENABLE_L1_ENV_GUARDS=0 -> 一个 libc 符号都不重绑（MD5 基线与 balls_shadow 仍照做，不是 hook）
#define ENABLE_L1_ENV_GUARDS 1
#define L1_G_DYLD  1         // _dyld_image_count / get_image_name / get_image_header / get_image_vmaddr_slide
#define L1_G_PROC  1         // sysctl / isatty / getppid / ioctl
#define L1_G_FILE  1         // stat / lstat / access / fopen / opendir / open / fstat / mmap / close
#define ENABLE_MAIN_HEADER_COMPAT 1 // _dyld_get_image_header(0)/slide(0)/dladdr 与 kOrigBallsBin 保持一致
#define ADD_ON_NSBUNDLE  1   // NSBundle pathForResource/URLForResource -> 隐藏 mobileprovision
#define ADD_ON_SWZ_BOTH  0   // 6 个调试/模拟器布尔位 swizzle
#define ADD_ON_SHUMEI    0   // SmAppCollector getExecuteFilePath + fopen 主二进制 -> shadow
#define ADD_ON_DYLD_FIX  0   // 保持 0：Mach-O strtab 为 __dyld_*，fishhook 跳过 1 个 '_' 后匹配 "_dyld_*"
#define ENABLE_NTES_SWIZZLE 0 // 是否 swizzle 易盾 NTESRiskUniPerception / AntiCheatResult 方法
                              // 0 = 完全不碰易盾（IMP 不指向 libbob_plugin.dylib），只留 L1 环境 hook。
                              // 依据 12-30 日志：token 链路已原生（code=200/codeStr=success/token 40 字），
                              // 但仍进对局 ~3-45s 出 892；剩下唯一能碰易盾的就是这层 swizzle（易盾若自检
                              // IMP 是否落在本镜像内/是否被 hook，就会把结果写进 token → 服务端 892）。

static IMP g_orig_bundleIdentifier = nullptr;
static IMP g_orig_infoDictionary   = nullptr;
static IMP g_orig_objectForInfoKey = nullptr;
static IMP g_orig_openURLOptions   = nullptr;
static IMP g_orig_fileExists       = nullptr;

// 统一越狱/注入路径黑名单（L1 C 函数与 NSFileManager 共用）
static BOOL is_jb_cpath(const char* p) {
    if (!p) return NO;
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

static void hooked_openURLOptions(id self, SEL _cmd, NSURL* url, NSDictionary* options, void (^completion)(BOOL)) {
    if (g_block_update && url) {
        NSString* s = url.absoluteString.lowercaseString;
        if ([s containsString:@"itunes.apple.com"] ||
            [s containsString:@"apps.apple.com"] ||
            [s hasPrefix:@"itms-apps://"] ||
            [s hasPrefix:@"itms-appss://"]) {
            if (completion) completion(NO);
            return;
        }
    }
    ((void (*)(id, SEL, NSURL*, NSDictionary*, void (^)(BOOL)))g_orig_openURLOptions)(self, _cmd, url, options, completion);
}

static BOOL hooked_fileExists(id self, SEL _cmd, NSString* path) {
    if (path && is_jb_cpath(path.UTF8String)) {
        return NO;
    }
    return ((BOOL (*)(id, SEL, NSString*))g_orig_fileExists)(self, _cmd, path);
}

static IMP g_orig_fileExistsIsDir = nullptr;
static BOOL hooked_fileExistsIsDir(id self, SEL _cmd, NSString* path, BOOL* isDir) {
    if (path && is_jb_cpath(path.UTF8String)) {
        if (isDir) *isDir = NO;
        return NO;
    }
    return ((BOOL (*)(id, SEL, NSString*, BOOL*))g_orig_fileExistsIsDir)(self, _cmd, path, isDir);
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
        return nil;
    }
    return ((id (*)(id, SEL, NSString*, NSString*))g_orig_pathForResource)(self, _cmd, name, ext);
}

static IMP g_orig_pathForResourceInDir = nullptr;
static id hooked_pathForResourceInDir(id self, SEL _cmd, NSString* name, NSString* ext, NSString* subpath) {
    if (is_mobileprovision_query(name, ext)) {
        ac_probe_log("hide mobileprovision inDir");
        return nil;
    }
    return ((id (*)(id, SEL, NSString*, NSString*, NSString*))g_orig_pathForResourceInDir)(self, _cmd, name, ext, subpath);
}

static IMP g_orig_urlForResource = nullptr;
static id hooked_urlForResource(id self, SEL _cmd, NSString* name, NSString* ext) {
    if (is_mobileprovision_query(name, ext)) {
        ac_probe_log("hide mobileprovision url");
        return nil;
    }
    return ((id (*)(id, SEL, NSString*, NSString*))g_orig_urlForResource)(self, _cmd, name, ext);
}

static IMP g_orig_urlForResourceSubdir = nullptr;
static id hooked_urlForResourceSubdir(id self, SEL _cmd, NSString* name, NSString* ext, NSString* subpath) {
    if (is_mobileprovision_query(name, ext)) {
        ac_probe_log("hide mobileprovision url subdir");
        return nil;
    }
    return ((id (*)(id, SEL, NSString*, NSString*, NSString*))g_orig_urlForResourceSubdir)(self, _cmd, name, ext, subpath);
}

namespace compat_guard {

void set_block_update(bool enabled) { g_block_update = enabled ? YES : NO; }

void set_spoof_version(const char* version_str) {
    if (version_str && version_str[0]) {
        g_spoof_version = [NSString stringWithUTF8String:version_str];
    }
}

// ============================================================================
// L1: dyld 图像隐藏 + 反调试 + 越狱路径过滤 + 主二进制 _open/_fstat/_mmap 虚拟镜像
// ============================================================================
static uint32_t (*orig_dyld_image_count)(void) = nullptr;
static const char* (*orig_dyld_get_image_name)(uint32_t) = nullptr;
static const struct mach_header* (*orig_dyld_get_image_header)(uint32_t) = nullptr;
static intptr_t (*orig_dyld_get_image_vmaddr_slide)(uint32_t) = nullptr;
static int (*orig_dladdr)(const void*, Dl_info*) = nullptr;

static const struct mach_header* g_self_mh = nullptr;
static char g_self_image_base[128] = {0};
static const struct mach_header* g_real_main_mh = nullptr;
static const struct mach_header* g_orig_balls_mh = nullptr;
static intptr_t g_orig_balls_slide = 0;

static BOOL is_plugin_idx(uint32_t i) {
    if (g_self_mh && orig_dyld_get_image_header && orig_dyld_get_image_header(i) == g_self_mh) {
        return YES;
    }
    const char* n = orig_dyld_get_image_name ? orig_dyld_get_image_name(i) : nullptr;
    if (!n) return NO;
    if (strcasestr(n, "libbob_plugin") != nullptr) return YES;
    if (g_self_image_base[0] && strcasestr(n, g_self_image_base) != nullptr) return YES;
    return NO;
}

static int32_t map_dyld_idx(uint32_t idx) {
    uint32_t n = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    uint32_t k = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (is_plugin_idx(i)) continue;
        if (k == idx) return (int32_t)i;
        k++;
    }
    return -1;
}

static uint32_t hooked_dyld_image_count(void) {
    static int once = 0;
    if (!once) { once = 1; ac_probe_log("dyld_image_count hooked"); }
    uint32_t n = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (!is_plugin_idx(i)) cnt++;
    }
    return cnt;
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

#if ENABLE_MAIN_HEADER_COMPAT
static int hooked_dladdr(const void* addr, Dl_info* info) {
    if (g_orig_balls_mh && g_real_main_mh && addr) {
        uintptr_t a = (uintptr_t)addr;
        uintptr_t base = (uintptr_t)g_orig_balls_mh;
        if (a >= base && a < base + kOrigBallsBin_len) {
            int r = orig_dladdr ? orig_dladdr(g_real_main_mh, info) : 0;
            if (r != 0 && info) {
                info->dli_fbase = (void*)g_orig_balls_mh;
            }
            return r;
        }
    }
    return orig_dladdr ? orig_dladdr(addr, info) : 0;
}
#endif

static int (*orig_sysctl)(int*, u_int, void*, size_t*, void*, size_t) = nullptr;
static int hooked_sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen) {
    int ret = orig_sysctl ? orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen) : -1;
    // 对齐 Apple ARM64 kinfo_proc.kp_proc.p_flag（oldp + 0x20）清 P_TRACED (0x800)
    if (ret == 0 && namelen >= 3 && name[0] == CTL_KERN && name[1] == KERN_PROC &&
        oldp && oldlenp && *oldlenp >= 0x24) {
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

static char g_balls_shadow[PATH_MAX] = {0};
static bool is_main_balls_binary(const char* path);

struct OrigBallsMemStream {
    const uint8_t* data;
    size_t len;
    size_t pos;
};

static int orig_balls_mem_read(void* cookie, char* buf, int n) {
    if (!cookie || !buf || n <= 0) return 0;
    auto* ctx = static_cast<OrigBallsMemStream*>(cookie);
    if (ctx->pos >= ctx->len) return 0;
    size_t avail = ctx->len - ctx->pos;
    size_t take = (size_t)n < avail ? (size_t)n : avail;
    memcpy(buf, ctx->data + ctx->pos, take);
    ctx->pos += take;
    return (int)take;
}

static fpos_t orig_balls_mem_seek(void* cookie, fpos_t offset, int whence) {
    if (!cookie) { errno = EINVAL; return -1; }
    auto* ctx = static_cast<OrigBallsMemStream*>(cookie);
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

static int orig_balls_mem_close(void* cookie) {
    free(cookie);
    return 0;
}

static FILE* open_orig_balls_memfile(void) {
    auto* ctx = static_cast<OrigBallsMemStream*>(malloc(sizeof(OrigBallsMemStream)));
    if (!ctx) return nullptr;
    ctx->data = kOrigBallsBin;
    ctx->len  = kOrigBallsBin_len;
    ctx->pos  = 0;
    FILE* fp = funopen(ctx, orig_balls_mem_read, nullptr, orig_balls_mem_seek, orig_balls_mem_close);
    if (!fp) {
        free(ctx);
        return nullptr;
    }
    return fp;
}

static int (*orig_stat)(const char*, struct stat*) = nullptr;
static int hooked_stat(const char* p, struct stat* st) {
    if (is_jb_cpath(p)) { errno = ENOENT; return -1; }
    int r = orig_stat ? orig_stat(p, st) : -1;
    if (r == 0 && st && is_main_balls_binary(p)) {
        st->st_size = (off_t)kOrigBallsBin_len;
    }
    return r;
}

static int (*orig_lstat)(const char*, struct stat*) = nullptr;
static int hooked_lstat(const char* p, struct stat* st) {
    if (is_jb_cpath(p)) { errno = ENOENT; return -1; }
    int r = orig_lstat ? orig_lstat(p, st) : -1;
    if (r == 0 && st && is_main_balls_binary(p)) {
        st->st_size = (off_t)kOrigBallsBin_len;
    }
    return r;
}

static int (*orig_access)(const char*, int) = nullptr;
static int hooked_access(const char* p, int mode) {
    if (is_jb_cpath(p)) { errno = ENOENT; return -1; }
    return orig_access ? orig_access(p, mode) : -1;
}

static FILE* (*orig_fopen)(const char*, const char*) = nullptr;
static FILE* hooked_fopen(const char* p, const char* mode) {
    if (is_jb_cpath(p)) { errno = ENOENT; return nullptr; }
    if (is_main_balls_binary(p) && mode && mode[0] == 'r') {
        ac_probe_log("fopen main-balls -> orig_balls");
#if ADD_ON_SHUMEI
        if (g_balls_shadow[0]) {
            return orig_fopen ? orig_fopen(g_balls_shadow, mode) : nullptr;
        }
#endif
        FILE* mfp = open_orig_balls_memfile();
        if (mfp) return mfp;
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
    ac_probe_log("sysctlbyname(%s)", name ? name : "?");
    int r = orig_sysctlbyname ? orig_sysctlbyname(name, oldp, oldlenp, newp, newlen) : -1;
    if (r == 0 && oldp && name && strstr(name, "kern.proc") && oldlenp && *oldlenp >= 0x28) {
        uint32_t* pflag = (uint32_t*)((uint8_t*)oldp + 0x20);
        *pflag &= ~0x800u;
    }
    return r;
}

static char* (*orig_getenv)(const char*) = nullptr;
static char* hooked_getenv(const char* name) {
    if (name) {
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
        const char* n = e->d_name;
        if (n && (strcasestr(n, "libbob_plugin") || strcasestr(n, "mobileprovision"))) {
            ac_probe_log("readdir hide %s", n);
            continue;
        }
        return e;
    }
    return nullptr;
}

static void* (*orig_dlopen)(const char*, int) = nullptr;
static void* hooked_dlopen(const char* path, int mode) {
    ac_probe_log("dlopen(%s)", path ? path : "NULL");
    if (is_jb_cpath(path)) { errno = ENOENT; return nullptr; }
    return orig_dlopen ? orig_dlopen(path, mode) : nullptr;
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
    ac_probe_log("copyProxySettings -> {}");
    return (CFDictionaryRef)CFBridgingRetain(@{});   // 假装没有代理/VPN 配置
}

// ---- v3.8 Pro 补：class_getMethodImplementation 过滤（数美 SmSyscallUtil 用 IMP+dladdr 查 hook）----
typedef struct { const char* clsname; SEL sel; IMP imp; } ac_swz_rec_t;
static ac_swz_rec_t g_swz_recs[96];
static int g_swz_rec_n = 0;
static void ac_swz_record(const char* clsName, SEL sel, IMP oldImp) {
    if (g_swz_rec_n < 96 && clsName && sel && oldImp) {
        g_swz_recs[g_swz_rec_n].clsname = clsName;
        g_swz_recs[g_swz_rec_n].sel = sel;
        g_swz_recs[g_swz_rec_n].imp = oldImp;
        g_swz_rec_n++;
    }
}

static IMP (*orig_class_getMethodImplementation)(Class, SEL) = nullptr;
static IMP hooked_class_getMethodImplementation(Class cls, SEL sel) {
    if (cls && sel) {
        const char* cn = class_getName(cls);
        if (cn) {
            for (int i = 0; i < g_swz_rec_n; i++) {
                if (g_swz_recs[i].sel == sel && strcmp(cn, g_swz_recs[i].clsname) == 0) return g_swz_recs[i].imp;
            }
        }
    }
    return orig_class_getMethodImplementation ? orig_class_getMethodImplementation(cls, sel) : nullptr;
}

// 图灵盾 0x1e7c60 通过 open -> fstat -> mmap 读取主二进制 balls，
// 拦截该链并返回原版纯净 + cryptid=1 镜像，使解析出来的 CryptID/LoadDylibs/CMS/Entitlement 与基线完全一致。
static char g_main_exec_path[PATH_MAX] = {0};
static os_unfair_lock g_fake_fd_lock = OS_UNFAIR_LOCK_INIT;
static int g_fake_balls_fds[64] = {0};
static int g_fake_fd_count = 0;

static void fake_fd_add(int fd) {
    os_unfair_lock_lock(&g_fake_fd_lock);
    if (g_fake_fd_count < 64) {
        g_fake_balls_fds[g_fake_fd_count++] = fd;
    }
    os_unfair_lock_unlock(&g_fake_fd_lock);
}

static bool fake_fd_has(int fd) {
    if (fd < 0) return false;
    os_unfair_lock_lock(&g_fake_fd_lock);
    bool found = false;
    for (int i = 0; i < g_fake_fd_count; i++) {
        if (g_fake_balls_fds[i] == fd) { found = true; break; }
    }
    os_unfair_lock_unlock(&g_fake_fd_lock);
    return found;
}

static void fake_fd_remove(int fd) {
    if (fd < 0) return;
    os_unfair_lock_lock(&g_fake_fd_lock);
    for (int i = 0; i < g_fake_fd_count; i++) {
        if (g_fake_balls_fds[i] == fd) {
            g_fake_balls_fds[i] = g_fake_balls_fds[--g_fake_fd_count];
            break;
        }
    }
    os_unfair_lock_unlock(&g_fake_fd_lock);
}

static bool is_main_balls_binary(const char* path) {
    if (!path) return false;
    if (g_main_exec_path[0] && strcmp(path, g_main_exec_path) == 0) {
        return true;
    }
    const char* suffix = "/balls.app/balls";
    size_t plen = strlen(path);
    size_t slen = strlen(suffix);
    return plen >= slen && strcmp(path + (plen - slen), suffix) == 0;
}

static int (*orig_open)(const char*, int, ...) = nullptr;
static int (*orig_fstat)(int, struct stat*) = nullptr;
static int (*orig_close)(int) = nullptr;
static void* (*orig_mmap)(void*, size_t, int, int, int, off_t) = nullptr;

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

    if (is_main_balls_binary(path) && (oflag & O_ACCMODE) == O_RDONLY && orig_open) {
        int fd = orig_open("/dev/null", O_RDONLY);
        if (fd >= 0) {
            fake_fd_add(fd);
            return fd;
        }
    }

    if (!orig_open) { errno = ENOSYS; return -1; }
    return (oflag & O_CREAT) ? orig_open(path, oflag, mode) : orig_open(path, oflag);
}

static int hooked_fstat(int fd, struct stat* st) {
    if (fake_fd_has(fd) && st) {
        int r = orig_fstat ? orig_fstat(fd, st) : 0;
        if (r == 0) {
            st->st_mode = S_IFREG | 0755;
            st->st_size = (off_t)kOrigBallsBin_len;
        }
        return r;
    }
    return orig_fstat ? orig_fstat(fd, st) : -1;
}

static void* hooked_mmap(void* addr, size_t len, int prot, int flags, int fd, off_t offset) {
    if (fake_fd_has(fd) && orig_mmap) {
        void* mem = orig_mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (mem != MAP_FAILED) {
            if (offset >= 0 && (size_t)offset < kOrigBallsBin_len) {
                size_t avail = kOrigBallsBin_len - (size_t)offset;
                size_t to_copy = len < avail ? len : avail;
                memcpy(mem, kOrigBallsBin + (size_t)offset, to_copy);
            }
            if ((prot & PROT_WRITE) == 0) {
                mprotect(mem, len, prot);
            }
        }
        return mem;
    }
    return orig_mmap ? orig_mmap(addr, len, prot, flags, fd, offset) : MAP_FAILED;
}

static int hooked_close(int fd) {
    fake_fd_remove(fd);
    return orig_close ? orig_close(fd) : -1;
}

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

static void on_dyld_image_added(const struct mach_header* mh, intptr_t slide) {
    (void)slide;
    Dl_info info{};
    int ok = orig_dladdr ? orig_dladdr(mh, &info) : dladdr(mh, &info);
    if (ok != 0 && info.dli_fname && strstr(info.dli_fname, "UnityFramework") != nullptr) {
        install_sdk_guards();
    }
}

#if ENABLE_MAIN_HEADER_COMPAT
static void init_orig_balls_compat_image(void) {
    if (g_orig_balls_mh) return;
    if (orig_dyld_get_image_header) {
        g_real_main_mh = orig_dyld_get_image_header(0);
    }
    if (kOrigBallsBin_len < sizeof(struct mach_header_64)) return;

    void* mem = orig_mmap
        ? orig_mmap(nullptr, kOrigBallsBin_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
        : mmap(nullptr, kOrigBallsBin_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED || !mem) return;
    memcpy(mem, kOrigBallsBin, kOrigBallsBin_len);

    auto* hdr = reinterpret_cast<const struct mach_header_64*>(mem);
    uint64_t text_vmaddr = 0x100000000ULL;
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
                if (strcmp(seg->segname, SEG_TEXT) == 0) {
                    text_vmaddr = seg->vmaddr;
                    break;
                }
            }
            cur += lc->cmdsize;
        }
    }
    (void)mprotect(mem, kOrigBallsBin_len, PROT_READ);
    g_orig_balls_mh = reinterpret_cast<const struct mach_header*>(mem);
    g_orig_balls_slide = static_cast<intptr_t>(reinterpret_cast<uintptr_t>(mem) - static_cast<uintptr_t>(text_vmaddr));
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

        // +load 阶段立即对齐原版签名 MD5 基线（不依赖 UnityFramework）
        NSString* cmsMd5 = upper_md5_hex(kOrigCmsPayload, sizeof(kOrigCmsPayload));
        NSString* entMd5 = upper_md5_hex(kOrigEntPayload, sizeof(kOrigEntPayload));
        NSUserDefaults* ud = [NSUserDefaults standardUserDefaults];
        [ud setObject:cmsMd5 forKey:@"CurrentCMSBlobMD5"];
        [ud setObject:cmsMd5 forKey:@"HistoricCMSBlobMD5"];
        [ud setObject:entMd5 forKey:@"CurrentEntitlementBlobMD5"];
        [ud setObject:entMd5 forKey:@"HistoricEntitlementBlobMD5"];
        [ud synchronize];

        NSString* execPath = [[NSBundle mainBundle] executablePath];
        if (execPath.length > 0 && execPath.length < sizeof(g_main_exec_path)) {
            strlcpy(g_main_exec_path, execPath.UTF8String, sizeof(g_main_exec_path));
        }
        // v3.8 Pro 补：数美 SmAppCollector 用 fopen/fread 读主二进制 → 原版(cryptid=1)影子文件
        // 只有 ADD_ON_SHUMEI=1 才需要这个文件；=0 时不再写 tmp/balls_shadow.bin（沙盒残留指纹）
#if ADD_ON_SHUMEI
        {
            NSString* sh = [NSTemporaryDirectory() stringByAppendingPathComponent:@"balls_shadow.bin"];
            NSData* shData = [NSData dataWithBytes:kOrigBallsBin length:kOrigBallsBin_len];
            if (shData && [shData writeToFile:sh atomically:YES] && sh.length < sizeof(g_balls_shadow)) {
                strlcpy(g_balls_shadow, sh.UTF8String, sizeof(g_balls_shadow));
            }
        }
#endif
        bob_log::logf("[AC-BYPASS] L1 env guards active; build=bisect0 shadow=%s", g_balls_shadow);
        bob_log::logf("[AC-BYPASS] L1 switches: ENV=%d G_DYLD=%d G_PROC=%d G_FILE=%d REBINDS=%d NTES_SWZ=%d",
                      ENABLE_L1_ENV_GUARDS, L1_G_DYLD, L1_G_PROC, L1_G_FILE, ADD_ON_REBINDS, ENABLE_NTES_SWIZZLE);
        // 预先通过 dlsym 解析真实系统地址，防止 orig_* 指向某镜像的 stub_helper 触发 dyld_stub_binder 覆写回原地址
        orig_dyld_image_count = (uint32_t (*)(void))dlsym(RTLD_DEFAULT, "_dyld_image_count");
        orig_dyld_get_image_name = (const char* (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
        orig_dyld_get_image_header = (const struct mach_header* (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_header");
        orig_dyld_get_image_vmaddr_slide = (intptr_t (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_vmaddr_slide");
        orig_dladdr = (int (*)(const void*, Dl_info*))dlsym(RTLD_DEFAULT, "dladdr");
        orig_sysctl = (int (*)(int*, u_int, void*, size_t*, void*, size_t))dlsym(RTLD_DEFAULT, "sysctl");
        orig_isatty = (int (*)(int))dlsym(RTLD_DEFAULT, "isatty");
        orig_getppid = (pid_t (*)(void))dlsym(RTLD_DEFAULT, "getppid");
        orig_ioctl = (int (*)(int, unsigned long, ...))dlsym(RTLD_DEFAULT, "ioctl");
        orig_stat = (int (*)(const char*, struct stat*))dlsym(RTLD_DEFAULT, "stat");
        orig_lstat = (int (*)(const char*, struct stat*))dlsym(RTLD_DEFAULT, "lstat");
        orig_access = (int (*)(const char*, int))dlsym(RTLD_DEFAULT, "access");
        orig_fopen = (FILE* (*)(const char*, const char*))dlsym(RTLD_DEFAULT, "fopen");
        orig_opendir = (DIR* (*)(const char*))dlsym(RTLD_DEFAULT, "opendir");
        orig_open = (int (*)(const char*, int, ...))dlsym(RTLD_DEFAULT, "open");
        orig_fstat = (int (*)(int, struct stat*))dlsym(RTLD_DEFAULT, "fstat");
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
#if ENABLE_IMP_HOOK
        orig_class_getMethodImplementation = (IMP (*)(Class, SEL))dlsym(RTLD_DEFAULT, "class_getMethodImplementation");
#endif
#if ENABLE_MAIN_HEADER_COMPAT
        init_orig_balls_compat_image();
#endif

#if ENABLE_L1_ENV_GUARDS
        struct rebinding rebinds[] = {
#if L1_G_DYLD
#if ADD_ON_DYLD_FIX
            {"dyld_image_count", (void*)hooked_dyld_image_count, (void**)&orig_dyld_image_count},
            {"dyld_get_image_name", (void*)hooked_dyld_get_image_name, (void**)&orig_dyld_get_image_name},
            {"dyld_get_image_header", (void*)hooked_dyld_get_image_header, (void**)&orig_dyld_get_image_header},
            {"dyld_get_image_vmaddr_slide", (void*)hooked_dyld_get_image_vmaddr_slide, (void**)&orig_dyld_get_image_vmaddr_slide},
#else
            {"_dyld_image_count", (void*)hooked_dyld_image_count, (void**)&orig_dyld_image_count},
            {"_dyld_get_image_name", (void*)hooked_dyld_get_image_name, (void**)&orig_dyld_get_image_name},
            {"_dyld_get_image_header", (void*)hooked_dyld_get_image_header, (void**)&orig_dyld_get_image_header},
            {"_dyld_get_image_vmaddr_slide", (void*)hooked_dyld_get_image_vmaddr_slide, (void**)&orig_dyld_get_image_vmaddr_slide},
#endif
#if ENABLE_MAIN_HEADER_COMPAT
            {"dladdr", (void*)hooked_dladdr, (void**)&orig_dladdr},
#endif
#endif // L1_G_DYLD
#if L1_G_PROC
            {"sysctl", (void*)hooked_sysctl, (void**)&orig_sysctl},
            {"isatty", (void*)hooked_isatty, (void**)&orig_isatty},
            {"getppid", (void*)hooked_getppid, (void**)&orig_getppid},
            {"ioctl", (void*)hooked_ioctl, (void**)&orig_ioctl},
#endif // L1_G_PROC
#if L1_G_FILE
            {"stat", (void*)hooked_stat, (void**)&orig_stat},
            {"lstat", (void*)hooked_lstat, (void**)&orig_lstat},
            {"access", (void*)hooked_access, (void**)&orig_access},
            {"fopen", (void*)hooked_fopen, (void**)&orig_fopen},
            {"opendir", (void*)hooked_opendir, (void**)&orig_opendir},
            {"open", (void*)hooked_open, (void**)&orig_open},
            {"fstat", (void*)hooked_fstat, (void**)&orig_fstat},
            {"mmap", (void*)hooked_mmap, (void**)&orig_mmap},
            {"close", (void*)hooked_close, (void**)&orig_close},
#endif // L1_G_FILE
#if ADD_ON_REBINDS
            {"sysctlbyname", (void*)hooked_sysctlbyname, (void**)&orig_sysctlbyname},
            {"getenv", (void*)hooked_getenv, (void**)&orig_getenv},
            {"readlink", (void*)hooked_readlink, (void**)&orig_readlink},
            {"statfs", (void*)hooked_statfs, (void**)&orig_statfs},
            {"readdir", (void*)hooked_readdir, (void**)&orig_readdir},
            {"dlopen", (void*)hooked_dlopen, (void**)&orig_dlopen},
#endif
#if ENABLE_IFADDRS_HOOK
            {"getifaddrs", (void*)hooked_getifaddrs, (void**)&orig_getifaddrs},
#endif
#if ADD_ON_REBINDS
            {"CFNetworkCopySystemProxySettings", (void*)hooked_copyProxySettings, (void**)&orig_copyProxySettings},
#endif
#if ENABLE_IMP_HOOK
            {"class_getMethodImplementation", (void*)hooked_class_getMethodImplementation, (void**)&orig_class_getMethodImplementation},
#endif
        };
        rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));
#endif // ENABLE_L1_ENV_GUARDS
    });

    // 在 l1Once 块外注册 dyld 回调：若 UnityFramework 已加载，同步回调触发 install_sdk_guards 不会重入死锁 l1Once
    static dispatch_once_t addImgOnce;
    dispatch_once(&addImgOnce, ^{
        _dyld_register_func_for_add_image(on_dyld_image_added);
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
    }
    uint32_t* ins = (uint32_t*)p;
    ins[0] = 0x52800000u;   // mov w0, #0
    ins[1] = 0xd65f03c0u;   // ret
    sys_icache_invalidate(p, 8);   // iOS SDK 无 ___clear_cache，用 libkern 的
    bob_log::logf("[AC-BYPASS] patched %s at %p (kr=%d)", name, p, (int)kr);
}

// 数美 SmAppCollector getExecuteFilePath → 影子副本（原版 balls + cryptid=1）
static IMP g_orig_sm_exec_path = nullptr;
static NSString* hooked_sm_exec_path(id self, SEL _cmd) {
    ac_probe_log("sm getExecuteFilePath");
    if (g_balls_shadow[0]) return [NSString stringWithUTF8String:g_balls_shadow];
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
            if (imp_in_plugin_image(method_getImplementation(m))) dirty++;
        }
    }
    static const char* kResSels[] = { "code", "codeStr", "token" };
    if (Class rc = objc_getClass("AntiCheatResult")) {
        for (const char* sname : kResSels) {
            Method m = class_getInstanceMethod(rc, sel_registerName(sname));
            if (!m) continue;
            checked++;
            if (imp_in_plugin_image(method_getImplementation(m))) dirty++;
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
            if (selfName.length > 0 && [s rangeOfString:selfName options:NSCaseInsensitiveSearch].location != NSNotFound) {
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
    IMP old = method_setImplementation(m, newImp);
    if (outOrig) *outOrig = old;
    ac_swz_record(clsName, s, old);
}

static void swizzle_inst_method(const char* clsName, const char* selName, IMP newImp, IMP* outOrig = nullptr) {
    Class c = objc_getClass(clsName);
    if (!c) return;
    SEL s = sel_registerName(selName);
    Method m = class_getInstanceMethod(c, s);
    if (!m) return;
    IMP old = method_setImplementation(m, newImp);
    if (outOrig) *outOrig = old;
    ac_swz_record(clsName, s, old);
}

// 类方法/实例方法都试（不知道某个布尔位是 + 还是 -）
static void swizzle_both(const char* clsName, const char* selName, IMP newImp) {
    Class c = objc_getClass(clsName);
    if (!c) return;
    SEL s = sel_registerName(selName);
    Method mc = class_getClassMethod(c, s);
    if (mc && method_getImplementation(mc) != newImp) {
        IMP old = method_setImplementation(mc, newImp);
        ac_swz_record(clsName, s, old);
    }
    Method mi = class_getInstanceMethod(c, s);
    if (mi && method_getImplementation(mi) != newImp) {
        IMP old = method_setImplementation(mi, newImp);
        ac_swz_record(clsName, s, old);
    }
}

static os_unfair_lock g_sdk_lock = OS_UNFAIR_LOCK_INIT;
static bool g_sdk_turing_done = false;
static std::atomic<bool> g_sdk_guards_done{false};

bool is_sdk_guards_installed() {
    return g_sdk_guards_done.load(std::memory_order_acquire);
}

void install_sdk_guards() {
    install_l1_env_guards();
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
    }
    os_unfair_lock_unlock(&g_sdk_lock);

    static dispatch_once_t sdkOnce;
    Class ntesCls = objc_getClass("NTESRiskUniPerception");
    if (!ntesCls) {
        return;
    }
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
        g_sdk_guards_done.store(true, std::memory_order_release);
    });
}

void start_early_sdk_guard_poll() {
    if (is_sdk_guards_installed()) return;
    static dispatch_once_t pollOnce;
    dispatch_once(&pollOnce, ^{
        static dispatch_source_t s_poll = nullptr;
        static std::atomic<int> s_ticks{0};
        dispatch_queue_t q = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0);
        s_poll = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
        dispatch_source_set_timer(s_poll, dispatch_time(DISPATCH_TIME_NOW, 0),
                                  2 * NSEC_PER_MSEC, 1 * NSEC_PER_MSEC);
        dispatch_source_set_event_handler(s_poll, ^{
            if (is_sdk_guards_installed() || s_ticks.fetch_add(1, std::memory_order_relaxed) >= 15000) {
                dispatch_source_cancel(s_poll);
                return;
            }
            install_sdk_guards();
        });
        dispatch_resume(s_poll);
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

        Class bundleCls = [NSBundle class];
        Method m1 = class_getInstanceMethod(bundleCls, @selector(bundleIdentifier));
        if (m1) g_orig_bundleIdentifier = method_setImplementation(m1, (IMP)hooked_bundleIdentifier);

        Method m2 = class_getInstanceMethod(bundleCls, @selector(infoDictionary));
        if (m2) g_orig_infoDictionary = method_setImplementation(m2, (IMP)hooked_infoDictionary);

        Method m3 = class_getInstanceMethod(bundleCls, @selector(objectForInfoDictionaryKey:));
        if (m3) g_orig_objectForInfoKey = method_setImplementation(m3, (IMP)hooked_objectForInfoKey);

        Class appCls = [UIApplication class];
        Method m4 = class_getInstanceMethod(appCls, @selector(openURL:options:completionHandler:));
        if (m4) g_orig_openURLOptions = method_setImplementation(m4, (IMP)hooked_openURLOptions);

        Class fmCls = [NSFileManager class];
        Method m5 = class_getInstanceMethod(fmCls, @selector(fileExistsAtPath:));
        if (m5) g_orig_fileExists = method_setImplementation(m5, (IMP)hooked_fileExists);

        Method m5b = class_getInstanceMethod(fmCls, @selector(fileExistsAtPath:isDirectory:));
        if (m5b) g_orig_fileExistsIsDir = method_setImplementation(m5b, (IMP)hooked_fileExistsIsDir);

#if ADD_ON_NSBUNDLE
        Method m6 = class_getInstanceMethod(bundleCls, @selector(pathForResource:ofType:));
        if (m6) g_orig_pathForResource = method_setImplementation(m6, (IMP)hooked_pathForResource);

        Method m6b = class_getInstanceMethod(bundleCls, @selector(pathForResource:ofType:inDirectory:));
        if (m6b) g_orig_pathForResourceInDir = method_setImplementation(m6b, (IMP)hooked_pathForResourceInDir);

        Method m6c = class_getInstanceMethod(bundleCls, @selector(URLForResource:withExtension:));
        if (m6c) g_orig_urlForResource = method_setImplementation(m6c, (IMP)hooked_urlForResource);

        Method m6d = class_getInstanceMethod(bundleCls, @selector(URLForResource:withExtension:subdirectory:));
        if (m6d) g_orig_urlForResourceSubdir = method_setImplementation(m6d, (IMP)hooked_urlForResourceSubdir);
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
