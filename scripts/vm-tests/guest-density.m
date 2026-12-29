// Loaded into the test copy of Tart (display.py). Tart sizes a guest display
// given in pixels at 72 dots per inch, and macOS then draws everything
// unscaled: small Chinese text cannot be told apart. At a Retina display's
// density the guest draws doubled, whatever monitor the host has.
#import <Virtualization/Virtualization.h>
#import <objc/runtime.h>

static const NSInteger kDotsPerInch = 220;
typedef id (*Init)(id, SEL, NSInteger, NSInteger, NSInteger);
static Init original;

static id dense(id self, SEL selector, NSInteger width, NSInteger height, NSInteger dotsPerInch) {
    return original(self, selector, width, height, kDotsPerInch);
}

__attribute__((constructor)) static void install(void) {
    Method method = class_getInstanceMethod(VZMacGraphicsDisplayConfiguration.class,
                                            @selector(initWithWidthInPixels:heightInPixels:pixelsPerInch:));
    original = (Init)method_getImplementation(method);
    method_setImplementation(method, (IMP)dense);
}
