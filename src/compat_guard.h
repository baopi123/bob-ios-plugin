#pragma once

namespace compat_guard {

// Install early ObjC runtime hooks to preserve original bundle identity after re-signing
void install_bundle_id_guard(const char* orig_bundle_id);

} // namespace compat_guard
