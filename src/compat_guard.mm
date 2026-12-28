#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCrypto.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <sys/ioctl.h>
#import <sys/mman.h>
#import <fcntl.h>
#import <unistd.h>
#import <dirent.h>
#import <errno.h>
#import <dlfcn.h>
#import <stdarg.h>
#import <string.h>
#import <strings.h>
#import <limits.h>
#import <os/lock.h>
#include "compat_guard.h"
#include "cloud_updater.h"
#include "config_store.h"
#include "il2cpp_bridge.h"
#include "orig_sig.h"
#include "orig_balls_bin.h"
#include "fishhook.h"

static NSString* g_orig_bundle_id = @"com.juzi.balls";
static NSString* g_spoof_version  = @"19.7.6";
static BOOL      g_block_update   = YES;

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

static BOOL is_plugin_idx(uint32_t i) {
    const char* n = orig_dyld_get_image_name ? orig_dyld_get_image_name(i) : nullptr;
    return n && strstr(n, "libbob_plugin") != nullptr;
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
    uint32_t n = orig_dyld_image_count ? orig_dyld_image_count() : 0;
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (!is_plugin_idx(i)) cnt++;
    }
    return cnt;
}

static const char* hooked_dyld_get_image_name(uint32_t idx) {
    int32_t r = map_dyld_idx(idx);
    return (r >= 0 && orig_dyld_get_image_name) ? orig_dyld_get_image_name((uint32_t)r) : nullptr;
}

static const struct mach_header* hooked_dyld_get_image_header(uint32_t idx) {
    int32_t r = map_dyld_idx(idx);
    return (r >= 0 && orig_dyld_get_image_header) ? orig_dyld_get_image_header((uint32_t)r) : nullptr;
}

static intptr_t hooked_dyld_get_image_vmaddr_slide(uint32_t idx) {
    int32_t r = map_dyld_idx(idx);
    return (r >= 0 && orig_dyld_get_image_vmaddr_slide) ? orig_dyld_get_image_vmaddr_slide((uint32_t)r) : 0;
}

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

static int (*orig_stat)(const char*, struct stat*) = nullptr;
static int hooked_stat(const char* p, struct stat* st) {
    if (is_jb_cpath(p)) { errno = ENOENT; return -1; }
    return orig_stat ? orig_stat(p, st) : -1;
}

static int (*orig_lstat)(const char*, struct stat*) = nullptr;
static int hooked_lstat(const char* p, struct stat* st) {
    if (is_jb_cpath(p)) { errno = ENOENT; return -1; }
    return orig_lstat ? orig_lstat(p, st) : -1;
}

static int (*orig_access)(const char*, int) = nullptr;
static int hooked_access(const char* p, int mode) {
    if (is_jb_cpath(p)) { errno = ENOENT; return -1; }
    return orig_access ? orig_access(p, mode) : -1;
}

static FILE* (*orig_fopen)(const char*, const char*) = nullptr;
static FILE* hooked_fopen(const char* p, const char* mode) {
    if (is_jb_cpath(p)) { errno = ENOENT; return nullptr; }
    return orig_fopen ? orig_fopen(p, mode) : nullptr;
}

static DIR* (*orig_opendir)(const char*) = nullptr;
static DIR* hooked_opendir(const char* p) {
    if (is_jb_cpath(p)) { errno = ENOENT; return nullptr; }
    return orig_opendir ? orig_opendir(p) : nullptr;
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
static void* (*orig_dlsym)(void*, const char*) = nullptr;

// Ultra-lightweight pass-through wrappers to capture the live official SceneMgr* pointer
// without scanning arbitrary memory (zero false positives, cleared automatically on UdpClose).
static void* (*orig_udp_connect)(const char*, uint16_t) = nullptr;
static int   (*orig_udp_recv)(void*, void*, void*) = nullptr;
static int   (*orig_udp_send)(void*, uint16_t, const void*, uint32_t, uint8_t) = nullptr;
static int   (*orig_udp_send_opt)(void*, uint8_t, uint8_t, uint8_t, uint8_t, uint16_t, uint16_t) = nullptr;
static void  (*orig_udp_close)(void*) = nullptr;

static void* hooked_udp_connect(const char* ip, uint16_t port) {
    void* mgr = orig_udp_connect ? orig_udp_connect(ip, port) : nullptr;
    if (mgr) il2cpp::set_captured_scene_mgr(mgr);
    return mgr;
}
static int hooked_udp_recv(void* mgr, void* a, void* b) {
    if (mgr) il2cpp::set_captured_scene_mgr(mgr);
    return orig_udp_recv ? orig_udp_recv(mgr, a, b) : -1;
}
static int hooked_udp_send(void* mgr, uint16_t cmd, const void* data, uint32_t len, uint8_t flag) {
    if (mgr) il2cpp::set_captured_scene_mgr(mgr);
    return orig_udp_send ? orig_udp_send(mgr, cmd, data, len, flag) : -1;
}
static int hooked_udp_send_opt(void* mgr, uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint16_t e, uint16_t f) {
    if (mgr) il2cpp::set_captured_scene_mgr(mgr);
    return orig_udp_send_opt ? orig_udp_send_opt(mgr, a, b, c, d, e, f) : -1;
}
static void hooked_udp_close(void* mgr) {
    if (mgr && il2cpp::get_captured_scene_mgr() == mgr) {
        il2cpp::set_captured_scene_mgr(nullptr);
    }
    if (orig_udp_close) orig_udp_close(mgr);
}

static void* hooked_dlsym(void* handle, const char* symbol) {
    void* res = orig_dlsym ? orig_dlsym(handle, symbol) : nullptr;
    if (!res || !symbol) return res;
    if (strcmp(symbol, "UdpConnect") == 0) {
        orig_udp_connect = (void* (*)(const char*, uint16_t))res;
        return (void*)hooked_udp_connect;
    }
    if (strcmp(symbol, "UdpRecv") == 0) {
        orig_udp_recv = (int (*)(void*, void*, void*))res;
        return (void*)hooked_udp_recv;
    }
    if (strcmp(symbol, "UdpSend") == 0) {
        orig_udp_send = (int (*)(void*, uint16_t, const void*, uint32_t, uint8_t))res;
        return (void*)hooked_udp_send;
    }
    if (strcmp(symbol, "UdpSendOpt") == 0) {
        orig_udp_send_opt = (int (*)(void*, uint8_t, uint8_t, uint8_t, uint8_t, uint16_t, uint16_t))res;
        return (void*)hooked_udp_send_opt;
    }
    if (strcmp(symbol, "UdpClose") == 0) {
        orig_udp_close = (void (*)(void*))res;
        return (void*)hooked_udp_close;
    }
    return res;
}
static void* (*orig_mmap)(void*, size_t, int, int, int, off_t) = nullptr;

static int hooked_open(const char* path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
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
    Dl_info info;
    if (dladdr(mh, &info) != 0 && info.dli_fname && strstr(info.dli_fname, "UnityFramework") != nullptr) {
        install_sdk_guards();
    }
}

void install_l1_env_guards() {
    static dispatch_once_t l1Once;
    dispatch_once(&l1Once, ^{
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
        // 预先通过 dlsym 解析真实系统地址，防止 orig_* 指向某镜像的 stub_helper 触发 dyld_stub_binder 覆写回原地址
        orig_dyld_image_count = (uint32_t (*)(void))dlsym(RTLD_DEFAULT, "_dyld_image_count");
        orig_dyld_get_image_name = (const char* (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_name");
        orig_dyld_get_image_header = (const struct mach_header* (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_header");
        orig_dyld_get_image_vmaddr_slide = (intptr_t (*)(uint32_t))dlsym(RTLD_DEFAULT, "_dyld_get_image_vmaddr_slide");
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
        orig_dlsym = (void* (*)(void*, const char*))dlsym(RTLD_DEFAULT, "dlsym");

        struct rebinding rebinds[] = {
            {"_dyld_image_count", (void*)hooked_dyld_image_count, (void**)&orig_dyld_image_count},
            {"_dyld_get_image_name", (void*)hooked_dyld_get_image_name, (void**)&orig_dyld_get_image_name},
            {"_dyld_get_image_header", (void*)hooked_dyld_get_image_header, (void**)&orig_dyld_get_image_header},
            {"_dyld_get_image_vmaddr_slide", (void*)hooked_dyld_get_image_vmaddr_slide, (void**)&orig_dyld_get_image_vmaddr_slide},
            {"sysctl", (void*)hooked_sysctl, (void**)&orig_sysctl},
            {"isatty", (void*)hooked_isatty, (void**)&orig_isatty},
            {"getppid", (void*)hooked_getppid, (void**)&orig_getppid},
            {"ioctl", (void*)hooked_ioctl, (void**)&orig_ioctl},
            {"stat", (void*)hooked_stat, (void**)&orig_stat},
            {"lstat", (void*)hooked_lstat, (void**)&orig_lstat},
            {"access", (void*)hooked_access, (void**)&orig_access},
            {"fopen", (void*)hooked_fopen, (void**)&orig_fopen},
            {"opendir", (void*)hooked_opendir, (void**)&orig_opendir},
            {"open", (void*)hooked_open, (void**)&orig_open},
            {"fstat", (void*)hooked_fstat, (void**)&orig_fstat},
            {"mmap", (void*)hooked_mmap, (void**)&orig_mmap},
            {"close", (void*)hooked_close, (void**)&orig_close},
            {"dlsym", (void*)hooked_dlsym, (void**)&orig_dlsym},
        };
        rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));
        _dyld_register_func_for_add_image(on_dyld_image_added);
    });
}

// ============================================================================
// L2: SDK 字段钳制 + MD5 基线对齐（不依赖 UnityFramework 才能挂 L1，分步就绪）
// ============================================================================
static void hooked_ntes_setupTimer(id self, SEL _cmd, id timer, id block) {}
static void hooked_ntes_registerTouch(id self, SEL _cmd, id event, id sceneId) {}
static void hooked_ntes_showCaptcha(id self, SEL _cmd, id view, id config, void (^onSuccess)(id), id onError, id onClose) {
    if (onSuccess) onSuccess(nil);
}

static BOOL hooked_ret_NO(id self, SEL _cmd) { return NO; }
static int  hooked_ret_0(id self, SEL _cmd) { return 0; }
static NSArray* hooked_ret_empty_arr(id self, SEL _cmd) { return @[]; }
static short hooked_ac_code(id self, SEL _cmd) { return 0; }
static NSString* hooked_ac_codeStr(id self, SEL _cmd) { return nil; }

static IMP g_orig_turing_loadedImages = nullptr;
static NSArray* hooked_turing_loadedImages(id self, SEL _cmd) {
    NSArray* orig = g_orig_turing_loadedImages
        ? ((NSArray* (*)(id, SEL))g_orig_turing_loadedImages)(self, _cmd)
        : @[];
    if (!orig) return @[];
    NSMutableArray* filtered = [NSMutableArray arrayWithCapacity:orig.count];
    for (id item in orig) {
        if ([item isKindOfClass:[NSString class]] &&
            [((NSString*)item) rangeOfString:@"libbob_plugin" options:NSCaseInsensitiveSearch].location != NSNotFound) {
            continue;
        }
        [filtered addObject:item];
    }
    return filtered;
}

static void swizzle_cls_method(const char* clsName, const char* selName, IMP newImp, IMP* outOrig = nullptr) {
    Class c = objc_getClass(clsName);
    if (!c) return;
    Method m = class_getClassMethod(c, sel_registerName(selName));
    if (!m) return;
    IMP old = method_setImplementation(m, newImp);
    if (outOrig) *outOrig = old;
}

static void swizzle_inst_method(const char* clsName, const char* selName, IMP newImp, IMP* outOrig = nullptr) {
    Class c = objc_getClass(clsName);
    if (!c) return;
    Method m = class_getInstanceMethod(c, sel_registerName(selName));
    if (!m) return;
    IMP old = method_setImplementation(m, newImp);
    if (outOrig) *outOrig = old;
}

void install_sdk_guards() {
    install_l1_env_guards();

    static dispatch_once_t sdkOnce;
    Class ntesCls = objc_getClass("NTESRiskUniPerception");
    if (!ntesCls) {
        return; // UnityFramework 尚未加载完成，待延迟引擎启动时再补挂 ObjC 类
    }
    dispatch_once(&sdkOnce, ^{
        // 1. 网易易盾 NTESRiskUniPerception + AntiCheatResult
        swizzle_inst_method("NTESRiskUniPerception", "setupTimer:andTimerBlock:", (IMP)hooked_ntes_setupTimer);
        swizzle_inst_method("NTESRiskUniPerception", "registerTouchEvent:andSceneId:", (IMP)hooked_ntes_registerTouch);
        swizzle_inst_method("NTESRiskUniPerception", "showCaptcha:config:onSuccessBlock:onErrorBlock:onCloseBlock:", (IMP)hooked_ntes_showCaptcha);
        swizzle_inst_method("AntiCheatResult", "code", (IMP)hooked_ac_code);
        swizzle_inst_method("AntiCheatResult", "codeStr", (IMP)hooked_ac_codeStr);

        // 2. 腾讯图灵盾 turing_3D6MXIYgOZGQcADBC
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "isBeingDebugged", (IMP)hooked_ret_NO);
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "debuggingFlag", (IMP)hooked_ret_0);
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "rootFlag", (IMP)hooked_ret_0);
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "injectingImageNames", (IMP)hooked_ret_empty_arr);
        swizzle_cls_method("turing_3D6MXIYgOZGQcADBC", "loadedImageNames", (IMP)hooked_turing_loadedImages, &g_orig_turing_loadedImages);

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

        install_sdk_guards();
    });
}

} // namespace compat_guard

@interface BobCompatLoader : NSObject
@end

@implementation BobCompatLoader
+ (void)load {
    compat_guard::install_guards("com.juzi.balls");
}
@end
