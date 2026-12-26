fn main() {
    // Rendering the UI needs more than Windows' 1 MiB main-thread stack; macOS already gives 8 MiB.
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        let msvc = std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|e| e == "msvc");
        println!("cargo:rustc-link-arg-bins={}", if msvc { "/STACK:8388608" } else { "-Wl,--stack,8388608" });
    }
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(target_os = "macos")]
    {
        use std::path::PathBuf;
        use std::process::Command;

        let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
        let src_path = out_dir.join("bon_winbounds.m");
        let dylib_path = out_dir.join("libbon_winbounds.dylib");

        let objc_src = r#"#import <Cocoa/Cocoa.h>
#import <objc/runtime.h>
#include <stdlib.h>
#include <stdio.h>

static BOOL g_bon_setting_frame = NO;
static NSString *g_bon_ws_id = nil;
static NSString *g_bon_active_port_path = nil;
// Docked: the browser keeps rendering at alpha 0 while BonLogin's Live view shows it. The marker file tells BonLogin.
static BOOL g_bon_docked = NO;
static NSString *g_bon_docked_marker = nil;
static char g_bon_saved_key;

static void bon_noop_setMinSize(id self, SEL _cmd, NSSize s) {
    (void)self; (void)_cmd; (void)s;
}

static NSSize bon_small_minSize(id self, SEL _cmd) {
    (void)self; (void)_cmd;
    return NSMakeSize(200.0, 180.0);
}

static IMP g_orig_constrain = NULL;
static NSRect bon_constrainFrame(id self, SEL _cmd, NSRect frameRect, NSScreen *screen) {
    if (g_bon_setting_frame || g_bon_docked) {
        return frameRect;
    }
    if (g_orig_constrain) {
        return ((NSRect (*)(id, SEL, NSRect, NSScreen *))g_orig_constrain)(self, _cmd, frameRect, screen);
    }
    return frameRect;
}

static void bon_swizzle_window_class(Class cls) {
    if (!cls) return;
    class_replaceMethod(cls, @selector(setMinSize:), (IMP)bon_noop_setMinSize, "v@:{CGSize=dd}");
    class_replaceMethod(cls, @selector(setContentMinSize:), (IMP)bon_noop_setMinSize, "v@:{CGSize=dd}");
    class_replaceMethod(cls, @selector(minSize), (IMP)bon_small_minSize, "{CGSize=dd}@:");
    class_replaceMethod(cls, @selector(contentMinSize), (IMP)bon_small_minSize, "{CGSize=dd}@:");
}

// Last path part of the browser WebSocket URL: unlike the port, BonLogin's CDP guard does not change it.
static NSString *bon_ws_id(void) {
    if (g_bon_ws_id || !g_bon_active_port_path) return g_bon_ws_id;
    NSString *contents = [NSString stringWithContentsOfFile:g_bon_active_port_path
                                                   encoding:NSUTF8StringEncoding
                                                      error:nil];
    NSArray<NSString *> *lines = [contents componentsSeparatedByString:@"\n"];
    if ([lines count] >= 2 && [lines[1] length] > 0) g_bon_ws_id = [[lines[1] lastPathComponent] copy];
    return g_bon_ws_id;
}

static BOOL bon_is_browser_window(NSWindow *win) {
    Class nw = NSClassFromString(@"NativeWidgetMacNSWindow");
    NSUInteger mask = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable;
    return nw && [win isKindOfClass:nw] && ([win styleMask] & mask) == mask;
}

static IMP g_orig_alpha = NULL;
static void bon_raw_alpha(NSWindow *win, CGFloat a) {
    ((void (*)(id, SEL, CGFloat))g_orig_alpha)(win, @selector(setAlphaValue:), a);
}
static void bon_setAlpha(id self, SEL _cmd, CGFloat a) {
    (void)_cmd;
    bon_raw_alpha(self, g_bon_docked && bon_is_browser_window(self) ? 0.0 : a);
}

static void bon_apply_dock(NSWindow *win) {
    NSArray *saved = objc_getAssociatedObject(win, &g_bon_saved_key);
    if (g_bon_docked) {
        if (!saved) {
            saved = @[@([win ignoresMouseEvents]), @([win collectionBehavior])];
            objc_setAssociatedObject(win, &g_bon_saved_key, saved, OBJC_ASSOCIATION_RETAIN);
        }
        bon_raw_alpha(win, 0.0);
        [win setIgnoresMouseEvents:YES];
        [win setCollectionBehavior:NSWindowCollectionBehaviorTransient | NSWindowCollectionBehaviorIgnoresCycle];
    } else if (saved) {
        bon_raw_alpha(win, 1.0);
        [win setIgnoresMouseEvents:[saved[0] boolValue]];
        [win setCollectionBehavior:[saved[1] unsignedIntegerValue]];
        objc_setAssociatedObject(win, &g_bon_saved_key, nil, OBJC_ASSOCIATION_RETAIN);
    }
}

static IMP g_orig_order = NULL;
static void bon_orderWindow(id self, SEL _cmd, NSWindowOrderingMode mode, NSInteger rel) {
    if (g_bon_docked && mode != NSWindowOut && bon_is_browser_window(self)) bon_apply_dock(self);
    ((void (*)(id, SEL, NSWindowOrderingMode, NSInteger))g_orig_order)(self, _cmd, mode, rel);
}

// A docked browser must not take the keyboard from BonLogin.
static IMP g_orig_activate_ignoring = NULL, g_orig_activate = NULL, g_orig_activate_opts = NULL;
static void bon_activateIgnoring(id self, SEL _cmd, BOOL flag) {
    if (!g_bon_docked) ((void (*)(id, SEL, BOOL))g_orig_activate_ignoring)(self, _cmd, flag);
}
static void bon_activate(id self, SEL _cmd) {
    if (!g_bon_docked) ((void (*)(id, SEL))g_orig_activate)(self, _cmd);
}
static BOOL bon_activateOpts(id self, SEL _cmd, NSUInteger opts) {
    return g_bon_docked ? NO : ((BOOL (*)(id, SEL, NSUInteger))g_orig_activate_opts)(self, _cmd, opts);
}

static IMP bon_swizzle(Class cls, SEL sel, IMP imp) {
    Method m = class_getInstanceMethod(cls, sel);
    return m ? method_setImplementation(m, imp) : NULL;
}

static void bon_set_docked(BOOL docked) {
    g_bon_docked = docked;
    // Accessory apps have no Dock icon and no Cmd-Tab entry.
    [NSApp setActivationPolicy:docked ? NSApplicationActivationPolicyAccessory : NSApplicationActivationPolicyRegular];
    for (NSWindow *win in [NSApp windows]) {
        if (bon_is_browser_window(win)) bon_apply_dock(win);
    }
    if (docked) {
        [@"" writeToFile:g_bon_docked_marker atomically:NO encoding:NSUTF8StringEncoding error:nil];
    } else {
        [[NSFileManager defaultManager] removeItemAtPath:g_bon_docked_marker error:nil];
    }
}

__attribute__((constructor))
static void bon_winbounds_init(void) {
    @autoreleasepool {
        NSArray<NSString *> *args = [[NSProcessInfo processInfo] arguments];
        for (NSString *arg in args) {
            if ([arg hasPrefix:@"--type="]) {
                return;
            }
        }
        // Strip DYLD_INSERT_LIBRARIES immediately so Renderer/GPU/Utility helpers never load this shim.
        unsetenv("DYLD_INSERT_LIBRARIES");
        BOOL launchDocked = getenv("BONLOGIN_DOCKED") != NULL;
        unsetenv("BONLOGIN_DOCKED");

        for (NSString *arg in args) {
            if ([arg hasPrefix:@"--user-data-dir="]) {
                NSString *dir = [arg substringFromIndex:16];
                g_bon_active_port_path = [[dir stringByAppendingPathComponent:@"DevToolsActivePort"] copy];
                g_bon_docked_marker = [[dir stringByAppendingPathComponent:@"bon_docked"] copy];
                break;
            }
        }

        Method m = class_getInstanceMethod([NSWindow class], @selector(constrainFrameRect:toScreen:));
        if (m && !g_orig_constrain) {
            g_orig_constrain = method_setImplementation(m, (IMP)bon_constrainFrame);
        }
        bon_swizzle_window_class([NSWindow class]);
        g_orig_alpha = bon_swizzle([NSWindow class], @selector(setAlphaValue:), (IMP)bon_setAlpha);
        g_orig_order = bon_swizzle([NSWindow class], @selector(orderWindow:relativeTo:), (IMP)bon_orderWindow);
        g_orig_activate_ignoring = bon_swizzle([NSApplication class], @selector(activateIgnoringOtherApps:), (IMP)bon_activateIgnoring);
        g_orig_activate = bon_swizzle([NSApplication class], NSSelectorFromString(@"activate"), (IMP)bon_activate);
        g_orig_activate_opts = bon_swizzle([NSRunningApplication class], @selector(activateWithOptions:), (IMP)bon_activateOpts);
        if (launchDocked && g_bon_docked_marker) {
            g_bon_docked = YES;
            [[NSNotificationCenter defaultCenter]
                addObserverForName:NSApplicationWillFinishLaunchingNotification
                            object:nil
                             queue:nil
                        usingBlock:^(NSNotification *note) {
                (void)note;
                bon_set_docked(YES);
            }];
        }

        [[NSDistributedNotificationCenter defaultCenter]
            addObserverForName:@"com.bonlogin.dock"
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            if (g_bon_docked_marker && [[note object] isEqual:bon_ws_id()]) bon_set_docked(YES);
        }];
        [[NSDistributedNotificationCenter defaultCenter]
            addObserverForName:@"com.bonlogin.winbounds"
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(NSNotification *note) {
            NSString *spec = [note object];
            if (![spec isKindOfClass:[NSString class]]) return;
            char target[128] = {0};
            int raise = 0;
            double x = 0, y = 0, w = 0, h = 0;
            if (sscanf([spec UTF8String], "%127[^,],%lf,%lf,%lf,%lf,%d", target, &x, &y, &w, &h, &raise) != 6) {
                return;
            }
            if (![@(target) isEqual:bon_ws_id()]) return;
            // Arranging or focusing a browser means the user wants the real window.
            if (g_bon_docked) bon_set_docked(NO);

            Class nw = NSClassFromString(@"NativeWidgetMacNSWindow");
            if (nw) bon_swizzle_window_class(nw);

            NSUInteger reqMask = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable;
            NSMutableArray<NSWindow *> *browserWins = [NSMutableArray array];
            for (NSWindow *win in [NSApp orderedWindows]) {
                if ([win parentWindow] != nil) continue;
                if (([win styleMask] & reqMask) != reqMask) continue;
                if ([win isVisible] || [win isMiniaturized]) {
                    [browserWins addObject:win];
                }
            }
            if ([browserWins count] == 0) {
                for (NSWindow *win in [NSApp windows]) {
                    if ([win parentWindow] == nil && (([win styleMask] & reqMask) == reqMask)) {
                        [browserWins addObject:win];
                        break;
                    }
                }
            }
            if ([browserWins count] == 0) return;

            NSScreen *primary = [[NSScreen screens] firstObject];
            double primaryH = primary ? primary.frame.size.height : 982.0;
            BOOL hasRect = (w >= 200.0 && h >= 180.0);
            NSRect targetRect = NSMakeRect(x, primaryH - (y + h), w, h);

            for (NSWindow *targetWin in browserWins) {
                if ([targetWin isMiniaturized]) {
                    [targetWin deminiaturize:nil];
                }
                [targetWin setMinSize:NSMakeSize(200.0, 180.0)];
                [targetWin setContentMinSize:NSMakeSize(200.0, 180.0)];
                if (hasRect && ([targetWin styleMask] & NSWindowStyleMaskFullScreen) == 0) {
                    g_bon_setting_frame = YES;
                    [targetWin setFrame:targetRect display:YES animate:NO];
                    g_bon_setting_frame = NO;
                }
            }
            if (raise) {
                NSWindow *frontWin = [browserWins firstObject];
                [NSApp activateIgnoringOtherApps:YES];
                [frontWin orderFrontRegardless];
            }
        }];
    }
}
"#;

        std::fs::write(&src_path, objc_src).expect("write bon_winbounds.m");
        let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
            Ok("x86_64") => "x86_64",
            _ => "arm64",
        };
        let status = Command::new("/usr/bin/clang")
            .args([
                "-dynamiclib",
                "-O2",
                "-arch",
                arch,
                "-mmacosx-version-min=13.0",
                "-framework",
                "Cocoa",
                src_path.to_str().unwrap(),
                "-o",
                dylib_path.to_str().unwrap(),
            ])
            .status()
            .expect("invoke clang for libbon_winbounds.dylib");
        assert!(status.success(), "clang failed building libbon_winbounds.dylib");
    }
}
