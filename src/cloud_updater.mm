#import <Foundation/Foundation.h>
#include "cloud_updater.h"
#include "compat_guard.h"

namespace cloud_upd {

static SymbolMap g_sym;

const SymbolMap& symbols() { return g_sym; }

static NSString* cache_path() {
    NSArray<NSString*>* dirs = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
    NSString* dir = dirs.firstObject ?: NSTemporaryDirectory();
    return [dir stringByAppendingPathComponent:@"cloud_manifest.json"];
}

static void apply_json_dict(NSDictionary* d) {
    if (![d isKindOfClass:[NSDictionary class]]) return;
    auto assign_str = [&](NSString* key, std::string& dst) {
        id v = d[key];
        if ([v isKindOfClass:[NSString class]] && ((NSString*)v).length > 0) {
            dst = ((NSString*)v).UTF8String;
        }
    };
    assign_str(@"version",                g_sym.version);
    assign_str(@"spoof_version",          g_sym.spoof_version);
    assign_str(@"notice",                 g_sym.notice);
    assign_str(@"camera_class",           g_sym.camera_class);
    assign_str(@"view_divisor_field",     g_sym.view_divisor_field);
    assign_str(@"core_center_class",      g_sym.core_center_class);
    assign_str(@"joy_dir_field",          g_sym.joy_dir_field);
    assign_str(@"last_nonzero_joy_field", g_sym.last_nonzero_joy_field);
    assign_str(@"send_devide_method",     g_sym.send_devide_method);
    assign_str(@"force_send_move_method", g_sym.force_send_move_method);
    assign_str(@"res_mgr_class",          g_sym.res_mgr_class);
    assign_str(@"disable_skin_field",     g_sym.disable_skin_field);
    assign_str(@"ext_dll_class",          g_sym.ext_dll_class);
    assign_str(@"send_scene_cmd_method",  g_sym.send_scene_cmd_method);
    if ([d[@"spit_cmd_id"] isKindOfClass:[NSNumber class]]) {
        g_sym.spit_cmd_id = [d[@"spit_cmd_id"] intValue];
    }
}

void load_cached() {
    NSData* data = [NSData dataWithContentsOfFile:cache_path()];
    if (!data) return;
    NSDictionary* d = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    apply_json_dict(d);
}

void fetch_async(const char* manifest_url) {
    if (!manifest_url || !manifest_url[0]) return;
    NSURL* url = [NSURL URLWithString:[NSString stringWithUTF8String:manifest_url]];
    if (!url || !url.host.length) return;

    NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:url
                                                       cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                   timeoutInterval:8.0];
    [req setValue:@"bob-ios-plugin/2.0" forHTTPHeaderField:@"User-Agent"];

    NSURLSessionDataTask* task = [[NSURLSession sharedSession] dataTaskWithRequest:req
        completionHandler:^(NSData* data, NSURLResponse* resp, NSError* err) {
            if (err || !data) return;
            NSDictionary* d = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
            if ([d isKindOfClass:[NSDictionary class]]) {
                [data writeToFile:cache_path() atomically:YES];
                dispatch_async(dispatch_get_main_queue(), ^{
                    apply_json_dict(d);
                    if (!g_sym.spoof_version.empty()) {
                        compat_guard::set_spoof_version(g_sym.spoof_version.c_str());
                    }
                });
            }
        }];
    [task resume];
}

} // namespace cloud_upd
