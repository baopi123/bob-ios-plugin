#import <UIKit/UIKit.h>
#include "config_store.h"
#include "cloud_updater.h"
#include "scene_controller.h"
#include "skin_module.h"
#include "split_macro.h"

// 替换为你自己的静态托管地址（GitHub Raw / OSS / 自建 HTTPS），即可免重编译热更新符号表
static const char* kCloudManifestURL = "https://raw.githubusercontent.com/baopi123/bob-ios-plugin/main/cloud_manifest.example.json";

@interface BobOverlayVC : UIViewController
@end

@implementation BobOverlayVC
- (BOOL)prefersStatusBarHidden { return YES; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations { return UIInterfaceOrientationMaskAll; }
@end

@interface BobPassThroughWindow : UIWindow
@end

@implementation BobPassThroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    // Pass touches through to Unity unless hitting our FABs or panel
    if (hit == self || hit == self.rootViewController.view) {
        return nil;
    }
    return hit;
}
@end

@interface BobOverlayController : NSObject
@property (nonatomic, strong) BobPassThroughWindow *overlayWindow;
@property (nonatomic, strong) UIView *rootContainer;
@property (nonatomic, strong) UITextField *antiRecordField;
@property (nonatomic, strong) UIButton *mainFab;
@property (nonatomic, strong) UIButton *spitFab;
@property (nonatomic, strong) UIButton *fovFab;
@property (nonatomic, strong) UIButton *split16Fab;
@property (nonatomic, strong) UIView *panelView;
@property (nonatomic, strong) UISegmentedControl *tabControl;
@property (nonatomic, strong) UIScrollView *contentScroll;
@property (nonatomic, strong) UILabel *statusBar;
+ (instancetype)shared;
- (void)installOnKeyWindow;
@end

@implementation BobOverlayController

+ (instancetype)shared {
    static BobOverlayController *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ inst = [[BobOverlayController alloc] init]; });
    return inst;
}

- (UIWindow *)activeKeyWindow {
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *w in ws.windows) {
                if (w.isKeyWindow) return w;
            }
        }
    }
    return UIApplication.sharedApplication.windows.firstObject;
}

- (UIButton *)makeFab:(NSString *)title frame:(CGRect)frame color:(UIColor *)borderColor {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.frame = frame;
    b.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.72];
    b.layer.cornerRadius = frame.size.width / 2.0;
    b.layer.borderWidth = 1.5;
    b.layer.borderColor = borderColor.CGColor;
    b.titleLabel.font = [UIFont boldSystemFontOfSize:13];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
    [b addGestureRecognizer:pan];
    return b;
}

- (void)installOnKeyWindow {
    UIWindow *win = [self activeKeyWindow];
    if (!win || self.overlayWindow) return;

    // Create dedicated top-most pass-through UIWindow so UnityView never steals touches
    UIWindowScene *activeScene = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            activeScene = (UIWindowScene *)scene;
            break;
        }
    }
    if (activeScene) {
        self.overlayWindow = [[BobPassThroughWindow alloc] initWithWindowScene:activeScene];
    } else {
        self.overlayWindow = [[BobPassThroughWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    }
    self.overlayWindow.frame = win.bounds;
    self.overlayWindow.windowLevel = UIWindowLevelAlert + 100;
    self.overlayWindow.backgroundColor = [UIColor clearColor];
    BobOverlayVC *vc = [[BobOverlayVC alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.overlayWindow.rootViewController = vc;
    self.overlayWindow.hidden = NO;

    UIView *host = vc.view;
    self.rootContainer = host;

    // 2. Main menu FAB
    self.mainFab = [self makeFab:@"菜单" frame:CGRectMake(18, 110, 48, 48) color:[UIColor systemTealColor]];
    [self.mainFab addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    [host addSubview:self.mainFab];

    // 3. Quick Spit FAB (hold to spit continuously)
    self.spitFab = [self makeFab:@"吐球" frame:CGRectMake(win.bounds.size.width - 78, win.bounds.size.height - 210, 56, 56) color:[UIColor systemOrangeColor]];
    [self.spitFab addTarget:self action:@selector(onSpitDown) forControlEvents:UIControlEventTouchDown];
    [self.spitFab addTarget:self action:@selector(onSpitUp) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel];
    self.spitFab.hidden = !bob_cfg::get().show_fab_spit;
    [host addSubview:self.spitFab];

    // 4. Quick Desktop FOV FAB
    self.fovFab = [self makeFab:@"视野" frame:CGRectMake(win.bounds.size.width - 78, win.bounds.size.height - 280, 50, 50) color:[UIColor systemBlueColor]];
    [self.fovFab addTarget:self action:@selector(onToggleDesktopFov) forControlEvents:UIControlEventTouchUpInside];
    self.fovFab.hidden = !bob_cfg::get().show_fab_fov;
    [host addSubview:self.fovFab];

    // 5. Quick 16-Split FAB
    self.split16Fab = [self makeFab:@"16分" frame:CGRectMake(win.bounds.size.width - 142, win.bounds.size.height - 210, 52, 52) color:[UIColor systemPurpleColor]];
    [self.split16Fab addTarget:self action:@selector(onTriggerSplit16) forControlEvents:UIControlEventTouchUpInside];
    self.split16Fab.hidden = !bob_cfg::get().show_fab_split16;
    [host addSubview:self.split16Fab];

    // 6. Main Tabbed Panel (Glassmorphism)
    self.panelView = [[UIView alloc] initWithFrame:CGRectMake(76, 70, 310, 300)];
    self.panelView.layer.cornerRadius = 14;
    self.panelView.clipsToBounds = YES;
    self.panelView.hidden = YES;

    UIVisualEffectView *blur = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleDark]];
    blur.frame = self.panelView.bounds;
    [self.panelView addSubview:blur];

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(14, 10, 220, 22)];
    title.text = @"Bob iOS Pro (19.6.4+)";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont boldSystemFontOfSize:15];
    [self.panelView addSubview:title];

    UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    closeBtn.frame = CGRectMake(268, 6, 32, 30);
    [closeBtn setTitle:@"×" forState:UIControlStateNormal];
    [closeBtn setTitleColor:[UIColor lightGrayColor] forState:UIControlStateNormal];
    closeBtn.titleLabel.font = [UIFont boldSystemFontOfSize:20];
    [closeBtn addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    [self.panelView addSubview:closeBtn];

    self.tabControl = [[UISegmentedControl alloc] initWithItems:@[@"视野", @"吐球", @"分身", @"皮肤", @"系统"]];
    self.tabControl.frame = CGRectMake(12, 38, 286, 28);
    self.tabControl.selectedSegmentIndex = 0;
    [self.tabControl addTarget:self action:@selector(rebuildTabContent) forControlEvents:UIControlEventValueChanged];
    [self.panelView addSubview:self.tabControl];

    self.contentScroll = [[UIScrollView alloc] initWithFrame:CGRectMake(0, 74, 310, 198)];
    [self.panelView addSubview:self.contentScroll];

    self.statusBar = [[UILabel alloc] initWithFrame:CGRectMake(14, 274, 282, 20)];
    self.statusBar.textColor = [UIColor systemTealColor];
    self.statusBar.font = [UIFont systemFontOfSize:11];
    [self.panelView addSubview:self.statusBar];
    [host addSubview:self.panelView];

    [NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer * _Nonnull timer) {
        auto st = scene_ctrl::get_status();
        self.statusBar.text = [NSString stringWithFormat:@"IL2CPP:%d Cam:%d Core:%d | %s",
                               st.il2cpp_ready ? 1 : 0,
                               st.camera_ready ? 1 : 0,
                               st.core_ready ? 1 : 0,
                               cloud_upd::symbols().version.c_str()];
    }];

    [self rebuildTabContent];
}

- (void)addSwitchRow:(NSString *)label y:(CGFloat)y on:(BOOL)on tag:(NSInteger)tag {
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(16, y, 180, 28)];
    lbl.text = label;
    lbl.textColor = [UIColor whiteColor];
    lbl.font = [UIFont systemFontOfSize:14];
    [self.contentScroll addSubview:lbl];

    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(242, y - 2, 51, 31)];
    sw.on = on;
    sw.tag = tag;
    [sw addTarget:self action:@selector(onSwitchChanged:) forControlEvents:UIControlEventValueChanged];
    [self.contentScroll addSubview:sw];
}

- (void)addSliderRow:(NSString *)label y:(CGFloat)y min:(float)min max:(float)max val:(float)val tag:(NSInteger)tag {
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(16, y, 278, 18)];
    lbl.text = label;
    lbl.textColor = [UIColor lightGrayColor];
    lbl.font = [UIFont systemFontOfSize:12];
    lbl.tag = tag + 1000;
    [self.contentScroll addSubview:lbl];

    UISlider *sl = [[UISlider alloc] initWithFrame:CGRectMake(16, y + 18, 278, 28)];
    sl.minimumValue = min;
    sl.maximumValue = max;
    sl.value = val;
    sl.tag = tag;
    [sl addTarget:self action:@selector(onSliderChanged:) forControlEvents:UIControlEventValueChanged];
    [self.contentScroll addSubview:sl];
}

- (void)rebuildTabContent {
    for (UIView *v in self.contentScroll.subviews) [v removeFromSuperview];
    auto &cfg = bob_cfg::get();
    NSInteger tab = self.tabControl.selectedSegmentIndex;
    CGFloat y = 8;

    if (tab == 0) { // 视野
        [self addSwitchRow:@"全局视野开关" y:y on:cfg.view_enabled tag:101]; y += 38;
        [self addSwitchRow:@"一键桌面视野" y:y on:cfg.desktop_view tag:102]; y += 38;
        [self addSliderRow:[NSString stringWithFormat:@"视野倍率: %.2fx", cfg.view_scale] y:y min:0.8f max:3.5f val:cfg.view_scale tag:201]; y += 52;
        [self addSliderRow:[NSString stringWithFormat:@"桌面视野倍率: %.2fx", cfg.desktop_scale] y:y min:1.2f max:4.0f val:cfg.desktop_scale tag:202]; y += 52;
        [self addSwitchRow:@"显示视野快捷球" y:y on:cfg.show_fab_fov tag:108]; y += 38;
    } else if (tab == 1) { // 吐球
        [self addSwitchRow:@"持续自动吐球" y:y on:cfg.spit_enabled tag:103]; y += 38;
        [self addSliderRow:[NSString stringWithFormat:@"吐球间隔: %d ms", cfg.spit_ms] y:y min:15 max:150 val:(float)cfg.spit_ms tag:203]; y += 52;
        [self addSwitchRow:@"分身宏后自动吐球" y:y on:cfg.after_spit tag:104]; y += 38;
        [self addSwitchRow:@"显示吐球快捷球" y:y on:cfg.show_fab_spit tag:107]; y += 38;
    } else if (tab == 2) { // 分身/摇杆
        [self addSwitchRow:@"摇杆灵敏度增强" y:y on:cfg.joy_boost tag:105]; y += 38;
        [self addSliderRow:[NSString stringWithFormat:@"摇杆灵敏度: %.2fx", cfg.joy_sensitivity] y:y min:1.0f max:3.0f val:cfg.joy_sensitivity tag:204]; y += 52;
        [self addSwitchRow:@"推摇杆打断宏" y:y on:cfg.joy_break tag:106]; y += 38;
        [self addSliderRow:[NSString stringWithFormat:@"16分身间隔: %d ms", cfg.split16_ms] y:y min:15 max:100 val:(float)cfg.split16_ms tag:205]; y += 52;
        [self addSwitchRow:@"显示16分快捷球" y:y on:cfg.show_fab_split16 tag:109]; y += 38;
    } else if (tab == 3) { // 皮肤
        [self addSwitchRow:@"内存去皮 (团战提帧)" y:y on:cfg.skinless tag:110]; y += 42;
        UIButton *rstSkin = [UIButton buttonWithType:UIButtonTypeSystem];
        rstSkin.frame = CGRectMake(16, y, 278, 34);
        rstSkin.backgroundColor = [UIColor darkGrayColor];
        rstSkin.layer.cornerRadius = 6;
        [rstSkin setTitle:@"一键还原默认皮肤" forState:UIControlStateNormal];
        [rstSkin setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        [rstSkin addTarget:self action:@selector(onRestoreSkin) forControlEvents:UIControlEventTouchUpInside];
        [self.contentScroll addSubview:rstSkin];
        y += 46;
    } else { // 系统
        [self addSwitchRow:@"防录屏隐藏 (重启生效)" y:y on:cfg.anti_record tag:111]; y += 38;
        [self addSliderRow:[NSString stringWithFormat:@"时间流速: %.2fx", cfg.time_scale] y:y min:0.5f max:2.0f val:cfg.time_scale tag:206]; y += 56;

        UIButton *saveBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        saveBtn.frame = CGRectMake(16, y, 130, 32);
        saveBtn.backgroundColor = [UIColor systemTealColor];
        saveBtn.layer.cornerRadius = 6;
        [saveBtn setTitle:@"保存配置" forState:UIControlStateNormal];
        [saveBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        [saveBtn addTarget:self action:@selector(onSaveConfig) forControlEvents:UIControlEventTouchUpInside];
        [self.contentScroll addSubview:saveBtn];

        UIButton *rstBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        rstBtn.frame = CGRectMake(162, y, 130, 32);
        rstBtn.backgroundColor = [UIColor darkGrayColor];
        rstBtn.layer.cornerRadius = 6;
        [rstBtn setTitle:@"恢复默认" forState:UIControlStateNormal];
        [rstBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        [rstBtn addTarget:self action:@selector(onResetConfig) forControlEvents:UIControlEventTouchUpInside];
        [self.contentScroll addSubview:rstBtn];
        y += 44;
    }
    self.contentScroll.contentSize = CGSizeMake(310, y + 10);
}

- (void)onSwitchChanged:(UISwitch *)sw {
    auto &cfg = bob_cfg::get();
    switch (sw.tag) {
        case 101: cfg.view_enabled = sw.isOn; break;
        case 102: cfg.desktop_view = sw.isOn; break;
        case 103: cfg.spit_enabled = sw.isOn; break;
        case 104: cfg.after_spit = sw.isOn; break;
        case 105: cfg.joy_boost = sw.isOn; break;
        case 106: cfg.joy_break = sw.isOn; break;
        case 107: cfg.show_fab_spit = sw.isOn; self.spitFab.hidden = !sw.isOn; break;
        case 108: cfg.show_fab_fov = sw.isOn; self.fovFab.hidden = !sw.isOn; break;
        case 109: cfg.show_fab_split16 = sw.isOn; self.split16Fab.hidden = !sw.isOn; break;
        case 110: cfg.skinless = sw.isOn; break;
        case 111: cfg.anti_record = sw.isOn; break;
    }
    bob_cfg::save();
}

- (void)onSliderChanged:(UISlider *)sl {
    auto &cfg = bob_cfg::get();
    UILabel *lbl = (UILabel *)[self.contentScroll viewWithTag:sl.tag + 1000];
    switch (sl.tag) {
        case 201: cfg.view_scale = sl.value; lbl.text = [NSString stringWithFormat:@"视野倍率: %.2fx", sl.value]; break;
        case 202: cfg.desktop_scale = sl.value; lbl.text = [NSString stringWithFormat:@"桌面视野倍率: %.2fx", sl.value]; break;
        case 203: cfg.spit_ms = (int)sl.value; lbl.text = [NSString stringWithFormat:@"吐球间隔: %d ms", cfg.spit_ms]; break;
        case 204: cfg.joy_sensitivity = sl.value; lbl.text = [NSString stringWithFormat:@"摇杆灵敏度: %.2fx", sl.value]; break;
        case 205: cfg.split16_ms = (int)sl.value; lbl.text = [NSString stringWithFormat:@"16分身间隔: %d ms", cfg.split16_ms]; break;
        case 206: cfg.time_scale = sl.value; lbl.text = [NSString stringWithFormat:@"时间流速: %.2fx", sl.value]; break;
    }
}

- (void)onSaveConfig  { bob_cfg::save(); }
- (void)onResetConfig { bob_cfg::reset_defaults(); [self rebuildTabContent]; }
- (void)onRestoreSkin { skin_mod::restore_default(); bob_cfg::get().skinless = false; [self rebuildTabContent]; }
- (void)togglePanel   { self.panelView.hidden = !self.panelView.hidden; }
- (void)onSpitDown    { scene_ctrl::set_spit_holding(true); }
- (void)onSpitUp      { scene_ctrl::set_spit_holding(false); }
- (void)onToggleDesktopFov {
    bob_cfg::get().desktop_view = !bob_cfg::get().desktop_view;
    self.fovFab.layer.borderColor = bob_cfg::get().desktop_view ? [UIColor systemGreenColor].CGColor : [UIColor systemBlueColor].CGColor;
}
- (void)onTriggerSplit16 {
    scene_ctrl::trigger_split(4, bob_cfg::get().split16_ms);
}

- (void)handleDrag:(UIPanGestureRecognizer *)gr {
    UIView *v = gr.view;
    CGPoint t = [gr translationInView:v.superview];
    v.center = CGPointMake(v.center.x + t.x, v.center.y + t.y);
    [gr setTranslation:CGPointZero inView:v.superview];
}

@end

__attribute__((constructor))
static void bob_plugin_entry(void) {
    bob_cfg::load();
    cloud_upd::load_cached();
    cloud_upd::fetch_async(kCloudManifestURL);
    // Delay UI & IL2CPP worker until Unity & HybridCLR finish initializing (fixes startup crash)
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [[BobOverlayController shared] installOnKeyWindow];
        scene_ctrl::start_background_loop();
    });
}
