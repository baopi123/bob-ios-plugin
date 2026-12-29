#include "lux_hid.h"

#import <UIKit/UIKit.h>
#import <CoreFoundation/CoreFoundation.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <mach/mach_time.h>
#include <stdint.h>

namespace lux_hid {
namespace {

typedef uint64_t  AbsoluteTime_t;
typedef int32_t   IOFixed_t;
typedef void*     IOHIDEventRef;

// IOHIDDigitizerTransducerType
const uint32_t kTransducerFinger = 2;

// event masks
const uint32_t kEvRange    = 0x00000001;
const uint32_t kEvTouch    = 0x00000002;
const uint32_t kEvPosition = 0x00000004;
const uint32_t kEvStop     = 0x00000008;
const uint32_t kEvStart    = 0x00000010;

typedef IOHIDEventRef (*create_digitizer_event_fn)(
    void* allocator, AbsoluteTime_t timestamp, uint32_t type, uint32_t index,
    uint32_t identity, uint32_t eventMask, uint32_t buttonMask,
    IOFixed_t x, IOFixed_t y, IOFixed_t z, IOFixed_t tipPressure,
    bool range, bool touch, uint32_t options);

typedef void (*release_fn)(void* cf);

create_digitizer_event_fn g_create = nullptr;
release_fn                g_cf_release = nullptr;
int                       g_sent = 0;
bool                      g_probed = false;
bool                      g_ok = false;

bool probe() {
    if (g_probed) return g_ok;
    g_probed = true;
    g_create = (create_digitizer_event_fn)dlsym(RTLD_DEFAULT, "IOHIDEventCreateDigitizerEvent");
    if (!g_create) g_create = (create_digitizer_event_fn)dlsym(RTLD_DEFAULT, "_IOHIDEventCreateDigitizerEvent");
    g_cf_release = (release_fn)dlsym(RTLD_DEFAULT, "CFRelease");
    g_ok = (g_create != nullptr) && [[UIApplication sharedApplication] respondsToSelector:NSSelectorFromString(@"_enqueueHIDEvent:")];
    return g_ok;
}

inline IOFixed_t fixed16(float v) { return (IOFixed_t)(v * 65536.0f); }

bool send_locked(int finger, float x, float y, uint32_t mask, bool range, bool touch) {
    if (!g_ok) return false;
    IOHIDEventRef ev = g_create((void*)kCFAllocatorDefault, mach_absolute_time(),
                                kTransducerFinger,
                                (uint32_t)finger,   // index
                                (uint32_t)finger,   // identity
                                mask, 0,
                                fixed16(x), fixed16(y), 0, 0,
                                range, touch, 0);
    if (!ev) return false;
    UIApplication* app = [UIApplication sharedApplication];
    SEL sel = NSSelectorFromString(@"_enqueueHIDEvent:");
    if (![app respondsToSelector:sel]) { if (g_cf_release) g_cf_release(ev); return false; }
    ((void (*)(id, SEL, IOHIDEventRef))objc_msgSend)(app, sel, ev);
    if (g_cf_release) g_cf_release(ev);
    g_sent++;
    return true;
}

} // namespace

bool available() { return probe(); }
int sent_events() { return g_sent; }

bool down(int finger, float x, float y) {
    if (!probe()) return false;
    return send_locked(finger, x, y, kEvRange | kEvTouch | kEvStart | kEvPosition, true, true);
}

bool move(int finger, float x, float y) {
    if (!probe()) return false;
    return send_locked(finger, x, y, kEvPosition, true, true);
}

bool up(int finger, float x, float y) {
    if (!probe()) return false;
    return send_locked(finger, x, y, kEvRange | kEvTouch | kEvStop, false, true);
}

} // namespace lux_hid
