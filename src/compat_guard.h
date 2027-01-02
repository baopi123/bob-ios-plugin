#pragma once

#ifdef __OBJC__
#import <objc/runtime.h>
#endif

namespace compat_guard {

// Install early ObjC runtime guards:
// 1. Preserve original BundleID (com.juzi.balls) after resigning
// 2. Spoof CFBundleShortVersionString / CFBundleVersion to latest to bypass force update
// 3. Block forced App Store redirect URLs when anti-update is enabled
void install_guards(const char* orig_bundle_id);
void install_l1_env_guards();
void install_sdk_guards();
void start_early_sdk_guard_poll();
bool is_sdk_guards_installed();
void set_block_update(bool enabled);
void set_spoof_version(const char* version_str);
void record_c_rebind(const char* name, const void* hookPtr, const void* origPtr);
void dump_diag_summary();
#ifdef __OBJC__
void register_hidden_window(id window);
bool is_hidden_window(id window);
void record_swz_hook(const char* clsName, SEL sel, IMP origImp, IMP newImp);
#endif

} // namespace compat_guard
