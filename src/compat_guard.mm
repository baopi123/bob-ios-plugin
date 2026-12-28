#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include "compat_guard.h"

static NSString* g_orig_bundle_id = @"com.juzi.balls";
static IMP g_orig_bundleIdentifier = nullptr;
static IMP g_orig_infoDictionary = nullptr;

static NSString* hooked_bundleIdentifier(id self, SEL _cmd) {
    NSString* orig = ((NSString* (*)(id, SEL))g_orig_bundleIdentifier)(self, _cmd);
    if (self == [NSBundle mainBundle] && g_orig_bundle_id.length > 0) {
        return g_orig_bundle_id;
    }
    return orig;
}

static NSDictionary* hooked_infoDictionary(id self, SEL _cmd) {
    NSDictionary* orig = ((NSDictionary* (*)(id, SEL))g_orig_infoDictionary)(self, _cmd);
    if (self == [NSBundle mainBundle] && orig && g_orig_bundle_id.length > 0) {
        NSMutableDictionary* copy = [orig mutableCopy];
        copy[@"CFBundleIdentifier"] = g_orig_bundle_id;
        return copy;
    }
    return orig;
}

namespace compat_guard {

void install_bundle_id_guard(const char* orig_bundle_id) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        if (orig_bundle_id && orig_bundle_id[0]) {
            g_orig_bundle_id = [NSString stringWithUTF8String:orig_bundle_id];
        }
        Class cls = [NSBundle class];
        Method m1 = class_getInstanceMethod(cls, @selector(bundleIdentifier));
        if (m1) {
            g_orig_bundleIdentifier = method_setImplementation(m1, (IMP)hooked_bundleIdentifier);
        }
        Method m2 = class_getInstanceMethod(cls, @selector(infoDictionary));
        if (m2) {
            g_orig_infoDictionary = method_setImplementation(m2, (IMP)hooked_infoDictionary);
        }
    });
}

} // namespace compat_guard

@interface BobCompatLoader : NSObject
@end

@implementation BobCompatLoader
+ (void)load {
    // Runs before UnityAppController initializes
    compat_guard::install_bundle_id_guard("com.juzi.balls");
}
@end
