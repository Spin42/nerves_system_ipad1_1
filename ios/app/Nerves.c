/* SPDX-License-Identifier: GPL-2.0-only */
/* Home-screen launcher for iPad1,1 on iOS 5.1.1: opening it starts Nerves
 * through the root helper, once per run of the app; its button starts it
 * again when a start could not be made.
 *
 * Plain C on the Objective-C runtime: the app delegate class is created at
 * run time, so the binary refers to no Objective-C class symbol, whichever
 * library exports NSObject on this iOS. */
typedef struct objc_object *id;
typedef struct objc_selector *SEL;
typedef struct objc_class *Class;
typedef signed char BOOL;
typedef struct { float x, y, width, height; } Rect;

extern Class objc_getClass(const char *);
extern Class objc_allocateClassPair(Class, const char *, unsigned long);
extern void objc_registerClassPair(Class);
extern BOOL class_addMethod(Class, SEL, void (*)(void), const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void objc_msgSend_stret(void *, id, SEL, ...);
extern int UIApplicationMain(int, char **, id, id);
extern int fork(void);
extern int execve(const char *, char *const[], char *const[]);
extern int waitpid(int, int *, int);
extern void _exit(int);

#define HELPER "/usr/libexec/nerves-ipad1-helper"

static id window, status, button;
static int started;

static SEL sel(const char *s) { return sel_registerName(s); }
static id cls(const char *n) { return (id)objc_getClass(n); }
static id msg(id o, const char *s) { return ((id (*)(id, SEL))objc_msgSend)(o, sel(s)); }
static id msg1(id o, const char *s, id a) { return ((id (*)(id, SEL, id))objc_msgSend)(o, sel(s), a); }
static void msgl(id o, const char *s, long v) { ((void (*)(id, SEL, long))objc_msgSend)(o, sel(s), v); }
static id str(const char *s)
{
    return ((id (*)(id, SEL, const char *))objc_msgSend)(cls("NSString"), sel("stringWithUTF8String:"), s);
}
static id color(float r, float g, float b)
{
    return ((id (*)(id, SEL, float, float, float, float))objc_msgSend)(cls("UIColor"),
                                                                       sel("colorWithRed:green:blue:alpha:"), r, g, b, 1);
}
static id font(const char *which, float size)
{
    return ((id (*)(id, SEL, float))objc_msgSend)(cls("UIFont"), sel(which), size);
}
static id with_frame(const char *class_name, Rect r)
{
    return ((id (*)(id, SEL, Rect))objc_msgSend)(msg(cls(class_name), "alloc"), sel("initWithFrame:"), r);
}
static void set_text(id label, const char *text) { msg1(label, "setText:", str(text)); }
static void set_title(const char *title)
{
    ((void (*)(id, SEL, id, unsigned long))objc_msgSend)(button, sel("setTitle:forState:"), str(title), 0);
}
static void set_enabled(BOOL on) { ((void (*)(id, SEL, BOOL))objc_msgSend)(button, sel("setEnabled:"), on); }

static id label(id view, Rect r, const char *text, id f, long lines, id c)
{
    id l = with_frame("UILabel", r);
    set_text(l, text);
    msg1(l, "setFont:", f);
    msgl(l, "setNumberOfLines:", lines);
    msgl(l, "setTextAlignment:", 1); /* centre */
    msg1(l, "setTextColor:", c);
    msg1(l, "setBackgroundColor:", msg(cls("UIColor"), "clearColor"));
    msg1(view, "addSubview:", l);
    return l;
}

/* The helper's exit status when waited for, 0 once started when not, or -1. */
static int run_helper(const char *mode, int wait)
{
    char *args[] = {"nerves-ipad1-helper", (char *)mode, 0};
    char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", 0};
    int result = 0, child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        execve(HELPER, args, env);
        _exit(127);
    }
    if (!wait)
        return 0;
    if (waitpid(child, &result, 0) != child || (result & 0x7f))
        return -1;
    return (result >> 8) & 0xff;
}

static void boot(id self, SEL _cmd, id sender)
{
    int code;
    (void)self, (void)_cmd, (void)sender;
    started = 1;
    code = run_helper("check", 1);
    if (code == 75) {
        set_text(status, "The Nerves partition is missing.\nInstall Nerves from your computer;\nsee the README.");
        return;
    }
    if (code == 80) {
        set_text(status, "No firmware is installed yet.\nInstall one from your computer;\nsee the README.");
        return;
    }
    if (code == 77) {
        set_text(status, "This iPad's flash is not the one\nthis system supports. Nothing was\nchanged on the iPad.");
        return;
    }
    if (code != 0) {
        set_text(status, "Nerves cannot start.\nRun the helper's check over SSH\nfor the reason.");
        return;
    }
    if (run_helper("boot", 0)) {
        set_text(status, "Could not start the boot helper. Try again.");
        return;
    }
    set_enabled(0);
    set_title("Starting Nerves\xe2\x80\xa6");
    set_text(status, "The screen goes dark while iOS sleeps;\nNerves starts on the next wake.\n"
                     "Restarting Nerves returns to iOS.");
}

static BOOL launched(id self, SEL _cmd, id app, id options)
{
    Rect screen;
    id view, logo, vc;
    float width, top;
    (void)_cmd, (void)app, (void)options;
    ((void (*)(Rect *, id, SEL))objc_msgSend_stret)(&screen, msg(cls("UIScreen"), "mainScreen"), sel("bounds"));
    window = with_frame("UIWindow", screen);
    view = with_frame("UIView", screen);
    msg1(view, "setBackgroundColor:", color(.07f, .13f, .20f));
    width = screen.width;
    top = (screen.height - 490) / 2;
    logo = with_frame("UIImageView", (Rect){(width - 220) / 2, top, 220, 180});
    msg1(logo, "setImage:", msg1(cls("UIImage"), "imageNamed:", str("logo.png")));
    msgl(logo, "setContentMode:", 1); /* aspect fit */
    msg1(view, "addSubview:", logo);
    label(view, (Rect){30, top + 192, width - 60, 52}, "Nerves", font("boldSystemFontOfSize:", 36), 1,
          color(1, 1, 1));
    status = label(view, (Rect){50, top + 254, width - 100, 110},
                   "Nerves on this iPad\nStarts from the internal flash.\nRestarting Nerves returns to iOS.",
                   font("systemFontOfSize:", 20), 4, color(.78f, .84f, .90f));
    button = ((id (*)(id, SEL, long))objc_msgSend)(cls("UIButton"), sel("buttonWithType:"), 0);
    ((void (*)(id, SEL, Rect))objc_msgSend)(button, sel("setFrame:"), (Rect){(width - 300) / 2, top + 390, 300, 60});
    msg1(button, "setBackgroundColor:", color(.16f, .55f, .78f));
    ((void (*)(id, SEL, id, unsigned long))objc_msgSend)(button, sel("setTitleColor:forState:"), color(1, 1, 1), 0);
    set_title("Start Nerves");
    ((void (*)(id, SEL, id, SEL, unsigned long))objc_msgSend)(button, sel("addTarget:action:forControlEvents:"), self,
                                                              sel("boot:"), 1 << 6); /* touch up inside */
    msg1(view, "addSubview:", button);
    vc = msg(msg(cls("UIViewController"), "alloc"), "init");
    msg1(vc, "setView:", view);
    msg1(window, "setRootViewController:", vc);
    msg(window, "makeKeyAndVisible");
    return 1;
}

/* Opening the app, at its launch or back from the background, starts
 * Nerves once the screen has been drawn; once per run of the app. */
static void active(id self, SEL _cmd, id app)
{
    (void)_cmd, (void)app;
    if (started)
        return;
    started = 1;
    ((void (*)(id, SEL, SEL, id, double))objc_msgSend)(self, sel("performSelector:withObject:afterDelay:"),
                                                        sel("boot:"), 0, 1.0);
}

int main(int argc, char **argv)
{
    Class delegate = objc_allocateClassPair(objc_getClass("NSObject"), "NervesLauncherDelegate", 0);
    class_addMethod(delegate, sel("application:didFinishLaunchingWithOptions:"), (void (*)(void))launched, "c@:@@");
    class_addMethod(delegate, sel("boot:"), (void (*)(void))boot, "v@:@");
    class_addMethod(delegate, sel("applicationDidBecomeActive:"), (void (*)(void))active, "v@:@");
    objc_registerClassPair(delegate);
    return UIApplicationMain(argc, argv, 0, str("NervesLauncherDelegate"));
}
