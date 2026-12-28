#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <CommonCrypto/CommonCrypto.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <sys/ioctl.h>
#import <unistd.h>
#import <dirent.h>
#import <errno.h>
#import <dlfcn.h>
#import <vector>
#import <string>
#include "compat_guard.h"
#include "cloud_updater.h"
#include "config_store.h"
#include "orig_sig.h"
#include "fishhook.h"
#include "config_store.h"

static NSString* g_orig_bundle_id = @"com.juzi.balls";
static NSString* g_spoof_version  = @"19.7.6";
static BOOL      g_block_update   = YES;

static IMP g_orig_bundleIdentifier = nullptr;
static IMP g_orig_infoDictionary   = nullptr;
static IMP g_orig_objectForInfoKey = nullptr;
static IMP g_orig_openURLOptions   = nullptr;
static IMP g_orig_fileExists       = nullptr;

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
    if (path) {
        NSString* low = path.lowercaseString;
        if ([low containsString:@"cydia"] ||
            [low containsString:@"substrate"] ||
            [low containsString:@"ellekit"] ||
            [low containsString:@"frida"] ||
            [low containsString:@"libbob_plugin"] ||
            [low isEqualToString:@"/usr/sbin/sshd"] ||
            [low isEqualToString:@"/bin/bash"] ||
            [low isEqualToString:@"/etc/apt"]) {
            return NO;
        }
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

static void hooked_ntes_setupTimer(id self, SEL _cmd, id timer, id block) {
    // 阻断易盾后台定时环境巡检心跳，避免周期性上报重签/dylib状态
}

static void hooked_ntes_registerTouch(id self, SEL _cmd, id event, id sceneId) {
    // 阻断触摸行为序列采集，避免高频吐球/分身触发无触摸异常检测
}

static void hooked_ntes_showCaptcha(id self, SEL _cmd, id view, id config, void (^completion)(id)) {
    // 阻断风控验证码弹窗
    if (completion) {
        completion(nil);
    }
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

static NSString* upper_md5_hex(const void* data, CC_LONG len) {
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(data, len, digest);
    NSMutableString* s = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) {
        [s appendFormat:@"%02X", digest[i]];
    }
    return s;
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
    if (ret == 0 && namelen >= 3 && name[0] == CTL_KERN && name[1] == KERN_PROC && oldp && oldlenp && *oldlenp >= sizeof(struct kinfo_proc)) {
        struct kinfo_proc* kp = (struct kinfo_proc*)oldp;
        kp->kp_proc.p_flag &= ~P_TRACED;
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
static int hooked_ioctl(int fd, unsigned long req, void* argp) {
    if (fd == 1 && req == 0x40087468UL) {
        errno = ENOTTY;
        return -1;
    }
    return orig_ioctl ? orig_ioctl(fd, req, argp) : -1;
}

static BOOL is_jb_cpath(const char* p) {
    if (!p) return NO;
    return strstr(p, "Cydia") || strstr(p, "cydia") ||
           strstr(p, "MobileSubstrate") || strstr(p, "substrate") ||
           strstr(p, "substitute-inserter") || strstr(p, "ellekit") ||
           strstr(p, "/var/jb") || strstr(p, "nekojb") ||
           strstr(p, "jbloader") || strstr(p, "Sileo") ||
           strstr(p, "IntelliScreen") || strstr(p, "clutch") ||
           strstr(p, "overdrive.dylib") || strstr(p, "dream.trans.joy") ||
           strstr(p, "entitlements_afc2d") || strstr(p, "/etc/apt") ||
           strstr(p, "/private/var/lib/apt") || strstr(p, "/usr/bin/ssh") ||
           strstr(p, "/usr/sbin/sshd") || strstr(p, "/bin/bash") ||
           strstr(p, "libbob_plugin") || strstr(p, "frida");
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

void install_sdk_guards() {
    static dispatch_once_t sdkOnce;
    Class ntesCls = objc_getClass("NTESRiskUniPerception");
    if (!ntesCls) {
        return; // UnityFramework 尚未加载完成，待延迟引擎启动时再调用
    }
    dispatch_once(&sdkOnce, ^{
        // 0. L1 环境伪装（fishhook GOT/lazy_symbol_ptr，非越狱零闪退）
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
        };
        rebind_symbols(rebinds, sizeof(rebinds) / sizeof(rebinds[0]));

        // 1. 网易易盾 NTESRiskUniPerception + AntiCheatResult
        swizzle_inst_method("NTESRiskUniPerception", "setupTimer:andTimerBlock:", (IMP)hooked_ntes_setupTimer);
        swizzle_inst_method("NTESRiskUniPerception", "registerTouchEvent:andSceneId:", (IMP)hooked_ntes_registerTouch);
        swizzle_inst_method("NTESRiskUniPerception", "showCaptcha:config:completion:", (IMP)hooked_ntes_showCaptcha);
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

        // 4. 对齐原版 Apple 签名 CMS / Entitlement MD5 基线
        NSString* cmsMd5 = upper_md5_hex(kOrigCmsPayload, sizeof(kOrigCmsPayload));
        NSString* entMd5 = upper_md5_hex(kOrigEntPayload, sizeof(kOrigEntPayload));
        NSUserDefaults* ud = [NSUserDefaults standardUserDefaults];
        [ud setObject:cmsMd5 forKey:@"CurrentCMSBlobMD5"];
        [ud setObject:cmsMd5 forKey:@"HistoricCMSBlobMD5"];
        [ud setObject:entMd5 forKey:@"CurrentEntitlementBlobMD5"];
        [ud setObject:entMd5 forKey:@"HistoricEntitlementBlobMD5"];
        [ud synchronize];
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
