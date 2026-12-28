#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#include "config_store.h"
#include "cloud_updater.h"
#include "compat_guard.h"
#include "scene_controller.h"
#include "skin_module.h"
#include "split_macro.h"
#include <mach/mach_time.h>

static const char* kCloudManifestURL = "https://raw.githubusercontent.com/baopi123/bob-ios-plugin/main/cloud_manifest.example.json";

static uint64_t monotonic_ms() {
    static mach_timebase_info_data_t tb = {0, 0};
    if (tb.denom == 0) mach_timebase_info(&tb);
    return (mach_absolute_time() * tb.numer / tb.denom) / 1000000ULL;
}

@interface BobOverlayVC : UIViewController
@end

@implementation BobOverlayVC
- (BOOL)prefersStatusBarHidden { return YES; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations {
    return UIInterfaceOrientationMaskLandscape | UIInterfaceOrientationMaskAll;
}
@end

@interface BobPassThroughWindow : UIWindow
@end

@implementation BobPassThroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self || hit == self.rootViewController.view) {
        return nil;
    }
    return hit;
}
@end

@interface BobOverlayController : NSObject
@property (nonatomic, strong) BobPassThroughWindow *overlayWindow;
@property (nonatomic, strong) CADisplayLink *displayLink;
@property (nonatomic, strong) UIButton *mainFab;
@property (nonatomic, strong) UIButton *spitFab;
@property (nonatomic, strong) UIButton *fovFab;
@property (nonatomic, strong) UIButton *split16Fab;
@property (nonatomic, strong) UIButton *stayFab;
@property (nonatomic, strong) UIView *joyHudBg;
@property (nonatomic, strong) UIView *joyHudDot;
@property (nonatomic, strong) UIView *panelView;
@property (nonatomic, strong) UISegmentedControl *tabControl;
@property (nonatomic, strong) UIScrollView *contentScroll;
@property (nonatomic, strong) UILabel *statusBar;
@property (nonatomic, strong) UILabel *diagLabel;
@property (nonatomic, assign) BOOL installed;
+ (instancetype)shared;
- (void)installAndStart;
@end

@implementation BobOverlayController

+ (instancetype)shared {
    static BobOverlayController *inst = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{ inst = [[BobOverlayController alloc] init]; });
    return inst;
}

- (UIButton *)makeFab:(NSString *)title frame:(CGRect)frame color:(UIColor *)borderColor {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.frame = frame;
    b.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.75];
    b.layer.cornerRadius = frame.size.width / 2.0;
    b.layer.borderWidth = 1.8;
    b.layer.borderColor = borderColor.CGColor;
    b.titleLabel.font = [UIFont boldSystemFontOfSize:13];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
    pan.cancelsTouchesInView = NO;
    [b addGestureRecognizer:pan];
    return b;
}

- (void)installAndStart {
    if (self.installed) return;
    self.installed = YES;

    CGRect bounds = UIScreen.mainScreen.bounds;
    // Ensure landscape dimensions if bounds not rotated yet
    CGFloat W = MAX(bounds.size.width, bounds.size.height);
    CGFloat H = MIN(bounds.size.width, bounds.size.height);

    UIWindowScene *activeScene = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]] &&
            scene.activationState == UISceneActivationStateForegroundActive) {
            activeScene = (UIWindowScene *)scene;
            break;
        }
    }
    if (activeScene) {
        self.overlayWindow = [[BobPassThroughWindow alloc] initWithWindowScene:activeScene];
        self.overlayWindow.frame = activeScene.coordinateSpace.bounds;
    } else {
        self.overlayWindow = [[BobPassThroughWindow alloc] initWithFrame:bounds];
    }
    self.overlayWindow.windowLevel = UIWindowLevelAlert + 200;
    self.overlayWindow.backgroundColor = [UIColor clearColor];

    BobOverlayVC *vc = [[BobOverlayVC alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.overlayWindow.rootViewController = vc;
    self.overlayWindow.hidden = NO;

    UIView *host = vc.view;
    CGFloat vw = host.bounds.size.width > 100 ? host.bounds.size.width : W;
    CGFloat vh = host.bounds.size.height > 100 ? host.bounds.size.height : H;

    // 1. Floating Action Buttons
    self.mainFab = [self makeFab:@"菜单" frame:CGRectMake(24, 52, 48, 48) color:[UIColor systemTealColor]];
    [self.mainFab addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    [host addSubview:self.mainFab];

    self.spitFab = [self makeFab:@"吐球" frame:CGRectMake(vw - 88, vh - 150, 58, 58) color:[UIColor systemOrangeColor]];
    [self.spitFab addTarget:self action:@selector(onSpitDown) forControlEvents:UIControlEventTouchDown];
    [self.spitFab addTarget:self action:@selector(onSpitUp) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel];
    self.spitFab.hidden = !bob_cfg::get().show_fab_spit;
    [host addSubview:self.spitFab];

    self.fovFab = [self makeFab:@"视野" frame:CGRectMake(vw - 88, vh - 218, 50, 50) color:[UIColor systemBlueColor]];
    [self.fovFab addTarget:self action:@selector(onToggleDesktopFov) forControlEvents:UIControlEventTouchUpInside];
    self.fovFab.hidden = !bob_cfg::get().show_fab_fov;
    [host addSubview:self.fovFab];

    self.split16Fab = [self makeFab:@"16分" frame:CGRectMake(vw - 152, vh - 150, 54, 54) color:[UIColor systemPurpleColor]];
    [self.split16Fab addTarget:self action:@selector(onTriggerSplit16) forControlEvents:UIControlEventTouchUpInside];
    self.split16Fab.hidden = !bob_cfg::get().show_fab_split16;
    [host addSubview:self.split16Fab];

    self.stayFab = [self makeFab:@"原地" frame:CGRectMake(vw - 152, vh - 216, 52, 52) color:[UIColor systemPinkColor]];
    [self.stayFab addTarget:self action:@selector(onTriggerStayMerge) forControlEvents:UIControlEventTouchUpInside];
    self.stayFab.hidden = !bob_cfg::get().show_fab_stay;
    [host addSubview:self.stayFab];

    // Real-time joystick direction HUD disc
    self.joyHudBg = [[UIView alloc] initWithFrame:CGRectMake(86, 52, 52, 52)];
    self.joyHudBg.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.5];
    self.joyHudBg.layer.cornerRadius = 26;
    self.joyHudBg.layer.borderWidth = 1.2;
    self.joyHudBg.layer.borderColor = [UIColor systemTealColor].CGColor;
    self.joyHudBg.userInteractionEnabled = NO;
    self.joyHudDot = [[UIView alloc] initWithFrame:CGRectMake(21, 21, 10, 10)];
    self.joyHudDot.backgroundColor = [UIColor systemTealColor];
    self.joyHudDot.layer.cornerRadius = 5;
    [self.joyHudBg addSubview:self.joyHudDot];
    self.joyHudBg.hidden = !bob_cfg::get().joy_hud;
    [host addSubview:self.joyHudBg];

    // 2. Main Glassmorphism Panel (centered for landscape)
    CGFloat pw = 340, ph = 290;
    self.panelView = [[UIView alloc] initWithFrame:CGRectMake((vw - pw) / 2.0, (vh - ph) / 2.0, pw, ph)];
    self.panelView.layer.cornerRadius = 14;
    self.panelView.layer.borderWidth = 1.0;
    self.panelView.layer.borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.2].CGColor;
    self.panelView.clipsToBounds = YES;
    self.panelView.hidden = YES;

    UIVisualEffectView *blur = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleDark]];
    blur.frame = self.panelView.bounds;
    blur.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.panelView addSubview:blur];

    // Draggable header
    UIView *header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, pw, 36)];
    header.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.06];
    UIPanGestureRecognizer *panelPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePanelDrag:)];
    [header addGestureRecognizer:panelPan];
    [self.panelView addSubview:header];

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(14, 7, 250, 22)];
    title.text = @"Bob iOS Pro v2 (19.6.4+)";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont boldSystemFontOfSize:14];
    [header addSubview:title];

    UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    closeBtn.frame = CGRectMake(pw - 38, 3, 32, 30);
    [closeBtn setTitle:@"×" forState:UIControlStateNormal];
    [closeBtn setTitleColor:[UIColor lightGrayColor] forState:UIControlStateNormal];
    closeBtn.titleLabel.font = [UIFont boldSystemFontOfSize:22];
    [closeBtn addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    [header addSubview:closeBtn];

    self.tabControl = [[UISegmentedControl alloc] initWithItems:@[@"视野", @"吐球", @"分身", @"皮肤", @"系统"]];
    self.tabControl.frame = CGRectMake(12, 42, pw - 24, 28);
    self.tabControl.selectedSegmentIndex = 0;
    [self.tabControl addTarget:self action:@selector(rebuildTabContent) forControlEvents:UIControlEventValueChanged];
    [self.panelView addSubview:self.tabControl];

    self.contentScroll = [[UIScrollView alloc] initWithFrame:CGRectMake(0, 76, pw, ph - 102)];
    self.contentScroll.delaysContentTouches = NO;
    self.contentScroll.canCancelContentTouches = NO;
    [self.panelView addSubview:self.contentScroll];

    self.statusBar = [[UILabel alloc] initWithFrame:CGRectMake(12, ph - 24, pw - 24, 20)];
    self.statusBar.textColor = [UIColor systemTealColor];
    self.statusBar.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightMedium];
    self.statusBar.text = @"初始化中...";
    [self.panelView addSubview:self.statusBar];

    [host addSubview:self.panelView];
    [self rebuildTabContent];

    // 3. Start main-thread CADisplayLink (100% thread-safe with Unity!)
    self.displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onFrameTick:)];
    [self.displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];

    // 4. Refresh live diagnostics bar twice per second
    [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
        auto st = scene_ctrl::get_status();
        self.statusBar.text = [NSString stringWithFormat:@"IL:%d Cam:%d(%.2f) Core:%d Cmd:%d Spit:%u",
                               st.il2cpp_ready ? 1 : 0,
                               st.camera_ready ? 1 : 0,
                               st.cur_view_div,
                               st.core_ready ? 1 : 0,
                               st.spit_cmd_ready ? 1 : 0,
                               st.spit_sent];
        if (self.diagLabel) {
            self.diagLabel.text = [NSString stringWithFormat:
                @"云端版本: %s\nPID: %u | 原版Div: %.3f | 当前Div: %.3f\nIL2CPP:%d Cam:%d Core:%d Cmd:%d Skin:%d",
                cloud_upd::symbols().version.c_str(),
                st.self_pid, st.orig_view_div, st.cur_view_div,
                st.il2cpp_ready ? 1 : 0, st.camera_ready ? 1 : 0,
                st.core_ready ? 1 : 0, st.spit_cmd_ready ? 1 : 0, st.skin_ready ? 1 : 0];
        }
    }];
}

- (void)onFrameTick:(CADisplayLink *)link {
    scene_ctrl::tick_main_thread(monotonic_ms());
    if (!self.joyHudBg.hidden) {
        auto st = scene_ctrl::get_status();
        CGFloat cx = 26.0 + st.joy_x * 18.0;
        CGFloat cy = 26.0 - st.joy_y * 18.0;
        self.joyHudDot.center = CGPointMake(cx, cy);
    }
}

- (void)addSwitchRow:(NSString *)label y:(CGFloat)y on:(BOOL)on tag:(NSInteger)tag {
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(16, y, 210, 28)];
    lbl.text = label;
    lbl.textColor = [UIColor whiteColor];
    lbl.font = [UIFont systemFontOfSize:13.5];
    [self.contentScroll addSubview:lbl];

    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(272, y - 2, 51, 31)];
    sw.on = on;
    sw.tag = tag;
    [sw addTarget:self action:@selector(onSwitchChanged:) forControlEvents:UIControlEventValueChanged];
    [self.contentScroll addSubview:sw];
}

- (void)addSliderRow:(NSString *)label y:(CGFloat)y min:(float)min max:(float)max val:(float)val tag:(NSInteger)tag {
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(16, y, 308, 18)];
    lbl.text = label;
    lbl.textColor = [UIColor lightGrayColor];
    lbl.font = [UIFont systemFontOfSize:12];
    lbl.tag = tag + 1000;
    [self.contentScroll addSubview:lbl];

    UISlider *sl = [[UISlider alloc] initWithFrame:CGRectMake(16, y + 18, 308, 28)];
    sl.minimumValue = min;
    sl.maximumValue = max;
    sl.value = val;
    sl.tag = tag;
    [sl addTarget:self action:@selector(onSliderChanged:) forControlEvents:UIControlEventValueChanged];
    [self.contentScroll addSubview:sl];
}

- (void)rebuildTabContent {
    for (UIView *v in self.contentScroll.subviews) [v removeFromSuperview];
    self.diagLabel = nil;
    auto &cfg = bob_cfg::get();
    NSInteger tab = self.tabControl.selectedSegmentIndex;
    CGFloat y = 6;

    if (tab == 0) { // 视野
        [self addSwitchRow:@"全局视野开关 (关闭自动还原)" y:y on:cfg.view_enabled tag:101]; y += 38;
        [self addSwitchRow:@"一键桌面视野" y:y on:cfg.desktop_view tag:102]; y += 38;
        [self addSliderRow:[NSString stringWithFormat:@"视野倍率: %.2fx (越大越远)", cfg.view_scale] y:y min:0.6f max:3.5f val:cfg.view_scale tag:201]; y += 52;
        [self addSliderRow:[NSString stringWithFormat:@"桌面视野倍率: %.2fx", cfg.desktop_scale] y:y min:1.2f max:4.0f val:cfg.desktop_scale tag:202]; y += 52;
        [self addSwitchRow:@"显示视野快捷球" y:y on:cfg.show_fab_fov tag:108]; y += 38;
    } else if (tab == 1) { // 吐球
        [self addSwitchRow:@"持续自动吐球 (SendSceneCmd=8)" y:y on:cfg.spit_enabled tag:103]; y += 38;
        [self addSliderRow:[NSString stringWithFormat:@"吐球间隔: %d ms", cfg.spit_ms] y:y min:15 max:150 val:(float)cfg.spit_ms tag:203]; y += 52;
        [self addSwitchRow:@"分身宏后自动接吐球" y:y on:cfg.after_spit tag:104]; y += 38;
        [self addSwitchRow:@"显示吐球快捷球 (按住连吐)" y:y on:cfg.show_fab_spit tag:107]; y += 38;
    } else if (tab == 2) { // 分身/摇杆
        [self addSwitchRow:@"摇杆灵敏度增强 + 强发包" y:y on:cfg.joy_boost tag:105]; y += 36;
        [self addSwitchRow:@"超死区瞬间满速转向" y:y on:cfg.joy_instant_full tag:112]; y += 36;
        [self addSwitchRow:@"显示屏幕摇杆向量 HUD" y:y on:cfg.joy_hud tag:113]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"摇杆灵敏度: %.2fx", cfg.joy_sensitivity] y:y min:1.0f max:3.0f val:cfg.joy_sensitivity tag:204]; y += 50;
        [self addSwitchRow:@"推摇杆打断分身宏" y:y on:cfg.joy_break tag:106]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"16分/合球间隔: %d ms", cfg.split16_ms] y:y min:15 max:100 val:(float)cfg.split16_ms tag:205]; y += 50;
        [self addSwitchRow:@"显示 16分 快捷球" y:y on:cfg.show_fab_split16 tag:109]; y += 36;
        [self addSwitchRow:@"显示 原地合球 快捷球" y:y on:cfg.show_fab_stay tag:114]; y += 36;
    } else if (tab == 3) { // 皮肤/动画
        [self addSwitchRow:@"内存去皮 (团战提帧)" y:y on:cfg.skinless tag:110]; y += 38;
        [self addSwitchRow:@"解除语音禁言 (BanVoice=0)" y:y on:cfg.unban_voice tag:115]; y += 38;
        [self addSliderRow:[NSString stringWithFormat:@"合球动画时长: %.3fs (越小越快)", cfg.merge_anim] y:y min:0.01f max:0.15f val:cfg.merge_anim tag:207]; y += 54;
        UIButton *rstSkin = [UIButton buttonWithType:UIButtonTypeSystem];
        rstSkin.frame = CGRectMake(16, y, 308, 32);
        rstSkin.backgroundColor = [UIColor darkGrayColor];
        rstSkin.layer.cornerRadius = 6;
        [rstSkin setTitle:@"一键还原默认皮肤与动画" forState:UIControlStateNormal];
        [rstSkin setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        [rstSkin addTarget:self action:@selector(onRestoreSkin) forControlEvents:UIControlEventTouchUpInside];
        [self.contentScroll addSubview:rstSkin];
        y += 42;
    } else { // 系统/诊断
        [self addSwitchRow:@"去强制更新 (伪装最新版本号)" y:y on:cfg.block_update tag:116]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"时间流速: %.2fx", cfg.time_scale] y:y min:0.5f max:2.0f val:cfg.time_scale tag:206]; y += 52;

        UIButton *saveBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        saveBtn.frame = CGRectMake(16, y, 148, 30);
        saveBtn.backgroundColor = [UIColor systemTealColor];
        saveBtn.layer.cornerRadius = 6;
        [saveBtn setTitle:@"保存配置" forState:UIControlStateNormal];
        [saveBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        [saveBtn addTarget:self action:@selector(onSaveConfig) forControlEvents:UIControlEventTouchUpInside];
        [self.contentScroll addSubview:saveBtn];

        UIButton *rstBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        rstBtn.frame = CGRectMake(176, y, 148, 30);
        rstBtn.backgroundColor = [UIColor darkGrayColor];
        rstBtn.layer.cornerRadius = 6;
        [rstBtn setTitle:@"恢复默认" forState:UIControlStateNormal];
        [rstBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        [rstBtn addTarget:self action:@selector(onResetConfig) forControlEvents:UIControlEventTouchUpInside];
        [self.contentScroll addSubview:rstBtn];
        y += 40;

        self.diagLabel = [[UILabel alloc] initWithFrame:CGRectMake(16, y, 308, 66)];
        self.diagLabel.numberOfLines = 0;
        self.diagLabel.textColor = [UIColor lightGrayColor];
        self.diagLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
        self.diagLabel.text = @"诊断信息加载中...";
        [self.contentScroll addSubview:self.diagLabel];
        y += 72;
    }
    self.contentScroll.contentSize = CGSizeMake(340, y + 10);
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
        case 112: cfg.joy_instant_full = sw.isOn; break;
        case 113: cfg.joy_hud = sw.isOn; self.joyHudBg.hidden = !sw.isOn; break;
        case 114: cfg.show_fab_stay = sw.isOn; self.stayFab.hidden = !sw.isOn; break;
        case 115: cfg.unban_voice = sw.isOn; break;
        case 116: cfg.block_update = sw.isOn; compat_guard::set_block_update(sw.isOn); break;
    }
    bob_cfg::save();
}

- (void)onSliderChanged:(UISlider *)sl {
    auto &cfg = bob_cfg::get();
    UILabel *lbl = (UILabel *)[self.contentScroll viewWithTag:sl.tag + 1000];
    switch (sl.tag) {
        case 201: cfg.view_scale = sl.value; lbl.text = [NSString stringWithFormat:@"视野倍率: %.2fx (越大越远)", sl.value]; break;
        case 202: cfg.desktop_scale = sl.value; lbl.text = [NSString stringWithFormat:@"桌面视野倍率: %.2fx", sl.value]; break;
        case 203: cfg.spit_ms = (int)sl.value; lbl.text = [NSString stringWithFormat:@"吐球间隔: %d ms", cfg.spit_ms]; break;
        case 204: cfg.joy_sensitivity = sl.value; lbl.text = [NSString stringWithFormat:@"摇杆灵敏度: %.2fx", sl.value]; break;
        case 205: cfg.split16_ms = (int)sl.value; lbl.text = [NSString stringWithFormat:@"16分身间隔: %d ms", cfg.split16_ms]; break;
        case 206: cfg.time_scale = sl.value; lbl.text = [NSString stringWithFormat:@"时间流速: %.2fx", sl.value]; break;
        case 207: cfg.merge_anim = sl.value; lbl.text = [NSString stringWithFormat:@"合球动画时长: %.3fs (越小越快)", sl.value]; break;
    }
}

- (void)onSaveConfig  { bob_cfg::save(); }
- (void)onResetConfig { bob_cfg::reset_defaults(); [self rebuildTabContent]; }
- (void)onRestoreSkin {
    skin_mod::restore_default();
    bob_cfg::get().skinless = false;
    bob_cfg::get().merge_anim = 0.15f;
    [self rebuildTabContent];
}
- (void)togglePanel   { self.panelView.hidden = !self.panelView.hidden; }
- (void)onSpitDown    { scene_ctrl::set_spit_holding(true); }
- (void)onSpitUp      { scene_ctrl::set_spit_holding(false); }
- (void)onToggleDesktopFov {
    bob_cfg::get().desktop_view = !bob_cfg::get().desktop_view;
    self.fovFab.layer.borderColor = bob_cfg::get().desktop_view ? [UIColor systemGreenColor].CGColor : [UIColor systemBlueColor].CGColor;
}
- (void)onTriggerSplit16   { scene_ctrl::trigger_macro((int)split_macro::MacroType::Split16); }
- (void)onTriggerStayMerge { scene_ctrl::trigger_macro((int)split_macro::MacroType::StayMerge); }

- (void)handleDrag:(UIPanGestureRecognizer *)gr {
    UIView *v = gr.view;
    CGPoint t = [gr translationInView:v.superview];
    v.center = CGPointMake(v.center.x + t.x, v.center.y + t.y);
    [gr setTranslation:CGPointZero inView:v.superview];
}

- (void)handlePanelDrag:(UIPanGestureRecognizer *)gr {
    CGPoint t = [gr translationInView:self.panelView.superview];
    self.panelView.center = CGPointMake(self.panelView.center.x + t.x, self.panelView.center.y + t.y);
    [gr setTranslation:CGPointZero inView:self.panelView.superview];
}

@end

__attribute__((constructor))
static void bob_plugin_entry(void) {
    bob_cfg::load();
    cloud_upd::load_cached();
    cloud_upd::fetch_async(kCloudManifestURL);

    // Wait until app becomes active + 4s so Unity & HybridCLR finish initializing safely
    __block id obs = nil;
    obs = [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                            object:nil
                                                             queue:[NSOperationQueue mainQueue]
                                                        usingBlock:^(NSNotification * _Nonnull note) {
        if (obs) {
            [[NSNotificationCenter defaultCenter] removeObserver:obs];
            obs = nil;
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [[BobOverlayController shared] installAndStart];
        });
    }];
}
