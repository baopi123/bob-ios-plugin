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
@property (nonatomic, copy) void (^onLayout)(CGSize size);
@end

@implementation BobOverlayVC
- (BOOL)prefersStatusBarHidden { return YES; }
- (BOOL)shouldAutorotate { return YES; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations {
    return UIInterfaceOrientationMaskLandscape;
}
- (UIInterfaceOrientation)preferredInterfaceOrientationForPresentation {
    return UIInterfaceOrientationLandscapeRight;
}
- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    if (self.onLayout) self.onLayout(self.view.bounds.size);
}
@end

@interface BobAntiRecordField : UITextField
@end

@implementation BobAntiRecordField
- (BOOL)canBecomeFirstResponder { return NO; }
- (BOOL)becomeFirstResponder { return NO; }
@end

@interface BobPassThroughWindow : UIWindow
@property (nonatomic, weak) UIView *secureHost;
@property (nonatomic, weak) UIView *antiRecordField;
@end

@implementation BobPassThroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (!hit || hit == self || hit == self.rootViewController.view ||
        hit == self.secureHost || hit == self.antiRecordField) {
        return nil;
    }
    // 放行已弹出的弹窗（如皮肤 ID 输入框）
    if (self.rootViewController.presentedViewController &&
        [hit isDescendantOfView:self.rootViewController.presentedViewController.view]) {
        return hit;
    }
    // 仅屏蔽防录屏 UITextField 自身产生的私有背景子视图，其余菜单/悬浮按钮正常响应
    if (self.antiRecordField && [hit isDescendantOfView:self.antiRecordField]) {
        NSString *clsName = NSStringFromClass([hit class]);
        if ([clsName hasPrefix:@"_UIText"] || [clsName hasPrefix:@"UITextField"]) {
            return nil;
        }
    }
    return hit;
}
@end

@interface BobOverlayController : NSObject
@property (nonatomic, strong) BobPassThroughWindow *overlayWindow;
@property (nonatomic, strong) UITextField *antiRecordField;
@property (nonatomic, strong) UIView *uiHostView;
@property (nonatomic, strong) CADisplayLink *displayLink;
@property (nonatomic, strong) UIButton *mainFab;
@property (nonatomic, strong) UIButton *spitFab;
@property (nonatomic, strong) UIButton *fovFab;
@property (nonatomic, strong) UIButton *split16Fab;
@property (nonatomic, strong) UIButton *comboFab;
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
    b.titleLabel.font = [UIFont boldSystemFontOfSize:12.5];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
    pan.cancelsTouchesInView = NO;
    [b addGestureRecognizer:pan];
    return b;
}

- (void)applyAntiRecordState:(BOOL)enabled {
    if (!self.antiRecordField) return;
    self.antiRecordField.secureTextEntry = enabled;
}

- (void)refreshComboFabTitle {
    auto t = static_cast<split_macro::MacroType>(bob_cfg::get().active_combo);
    [self.comboFab setTitle:[NSString stringWithUTF8String:split_macro::macro_name(t)] forState:UIControlStateNormal];
}

- (void)installAndStart {
    if (self.installed) return;
    self.installed = YES;

    CGRect bounds = UIScreen.mainScreen.bounds;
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

    __weak BobOverlayController *weakSelf = self;
    vc.onLayout = ^(CGSize sz) {
        if (sz.width < 100 || sz.height < 100) return;
        // Keep panel centered when rotating to landscape
        if (weakSelf.panelView && weakSelf.panelView.hidden) {
            CGRect pf = weakSelf.panelView.frame;
            pf.origin.x = (sz.width - pf.size.width) / 2.0;
            pf.origin.y = (sz.height - pf.size.height) / 2.0;
            weakSelf.panelView.frame = pf;
        }
        if (weakSelf.spitFab)    weakSelf.spitFab.frame    = CGRectMake(sz.width - 88,  sz.height - 140, 58, 58);
        if (weakSelf.fovFab)     weakSelf.fovFab.frame     = CGRectMake(sz.width - 88,  sz.height - 206, 50, 50);
        if (weakSelf.split16Fab) weakSelf.split16Fab.frame = CGRectMake(sz.width - 152, sz.height - 140, 54, 54);
        if (weakSelf.comboFab)   weakSelf.comboFab.frame   = CGRectMake(sz.width - 152, sz.height - 206, 52, 52);
    };

    // Hot-toggleable iOS system-level anti-record secure canvas (never becomes first responder / never opens keyboard)
    self.antiRecordField = [[BobAntiRecordField alloc] initWithFrame:vc.view.bounds];
    self.antiRecordField.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.antiRecordField.secureTextEntry = bob_cfg::get().anti_record;
    self.antiRecordField.userInteractionEnabled = YES;
    self.antiRecordField.inputView = [[UIView alloc] initWithFrame:CGRectZero];
    [vc.view addSubview:self.antiRecordField];

    UIView *host = self.antiRecordField.subviews.firstObject ?: vc.view;
    host.userInteractionEnabled = YES;
    host.frame = vc.view.bounds;
    host.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.uiHostView = host;
    self.overlayWindow.secureHost = host;
    self.overlayWindow.antiRecordField = self.antiRecordField;

    CGFloat vw = host.bounds.size.width > 100 ? host.bounds.size.width : W;
    CGFloat vh = host.bounds.size.height > 100 ? host.bounds.size.height : H;

    // 1. Floating Action Buttons
    self.mainFab = [self makeFab:@"菜单" frame:CGRectMake(24, 52, 48, 48) color:[UIColor systemTealColor]];
    [self.mainFab addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    [host addSubview:self.mainFab];

    self.spitFab = [self makeFab:@"吐球" frame:CGRectMake(vw - 88, vh - 150, 58, 58) color:[UIColor systemOrangeColor]];
    [self.spitFab addTarget:self action:@selector(onSpitDown) forControlEvents:UIControlEventTouchDown];
    [self.spitFab addTarget:self action:@selector(onSpitUp) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel];
    [host addSubview:self.spitFab];

    self.fovFab = [self makeFab:@"视野" frame:CGRectMake(vw - 88, vh - 218, 50, 50) color:[UIColor systemBlueColor]];
    [self.fovFab addTarget:self action:@selector(onToggleDesktopFov) forControlEvents:UIControlEventTouchUpInside];
    [host addSubview:self.fovFab];

    self.split16Fab = [self makeFab:@"16分" frame:CGRectMake(vw - 152, vh - 150, 54, 54) color:[UIColor systemPurpleColor]];
    [self.split16Fab addTarget:self action:@selector(onTriggerSplit16) forControlEvents:UIControlEventTouchUpInside];
    [host addSubview:self.split16Fab];

    self.comboFab = [self makeFab:@"原地" frame:CGRectMake(vw - 152, vh - 216, 52, 52) color:[UIColor systemPinkColor]];
    [self.comboFab addTarget:self action:@selector(onTriggerActiveCombo) forControlEvents:UIControlEventTouchUpInside];
    [self refreshComboFabTitle];
    [host addSubview:self.comboFab];

    // 2. Real-time Joystick HUD Disc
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
    [host addSubview:self.joyHudBg];

    // 3. Glassmorphism 5-Tab Main Panel
    CGFloat pw = 356, ph = 300;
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

    UIView *header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, pw, 36)];
    header.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.06];
    UIPanGestureRecognizer *panelPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePanelDrag:)];
    [header addGestureRecognizer:panelPan];
    [self.panelView addSubview:header];

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(14, 7, 260, 22)];
    title.text = @"Bob iOS Ultra v2.4 (19.6.4+)";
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

    self.tabControl = [[UISegmentedControl alloc] initWithItems:@[@"视野", @"吐球", @"分身摇杆", @"去皮美化", @"系统检测"]];
    self.tabControl.frame = CGRectMake(10, 42, pw - 20, 28);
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
    [self updateFabVisibility:NO];

    // 4. Main-thread CADisplayLink
    self.displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onFrameTick:)];
    [self.displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];

    // 5. Diagnostics & visibility refresh
    [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
        auto st = scene_ctrl::get_status();
        [self updateFabVisibility:st.in_match];
        self.statusBar.text = [NSString stringWithFormat:@"IL:%d Cam:%d(%.2f) Core:%d Cmd:%d Spit:%u %s",
                               st.il2cpp_ready ? 1 : 0,
                               st.camera_ready ? 1 : 0,
                               st.cur_view_div,
                               st.core_ready ? 1 : 0,
                               st.spit_cmd_ready ? 1 : 0,
                               st.spit_sent,
                               st.in_match ? "[对局]" : "[大厅]"];
        if (self.diagLabel) {
            self.diagLabel.text = [NSString stringWithFormat:
                @"云端:%s | 伪装版本:%s\nPID:%u | 原Div:%.3f 现Div:%.3f\nIL:%d Cam:%d Core:%d Cmd:%d Skin:%d",
                cloud_upd::symbols().version.c_str(),
                cloud_upd::symbols().spoof_version.c_str(),
                st.self_pid, st.orig_view_div, st.cur_view_div,
                st.il2cpp_ready ? 1 : 0, st.camera_ready ? 1 : 0,
                st.core_ready ? 1 : 0, st.spit_cmd_ready ? 1 : 0, st.skin_ready ? 1 : 0];
        }
    }];
}

- (void)updateFabVisibility:(BOOL)inMatch {
    const auto& cfg = bob_cfg::get();
    BOOL allow = (!cfg.fab_match_only) || inMatch;
    self.spitFab.hidden    = !(allow && cfg.show_fab_spit);
    self.fovFab.hidden     = !(allow && cfg.show_fab_fov);
    self.split16Fab.hidden = !(allow && cfg.show_fab_split16);
    self.comboFab.hidden   = !(allow && cfg.show_fab_combo);
    self.joyHudBg.hidden   = !(allow && cfg.joy_hud);
}

- (void)onFrameTick:(CADisplayLink *)link {
    scene_ctrl::tick_main_thread(monotonic_ms());
    if (!self.joyHudBg.hidden) {
        auto st = scene_ctrl::get_status();
        self.joyHudDot.center = CGPointMake(26.0 + st.joy_x * 18.0, 26.0 - st.joy_y * 18.0);
    }
}

- (void)addSwitchRow:(NSString *)label y:(CGFloat)y on:(BOOL)on tag:(NSInteger)tag {
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 240, 28)];
    lbl.text = label;
    lbl.textColor = [UIColor whiteColor];
    lbl.font = [UIFont systemFontOfSize:13];
    [self.contentScroll addSubview:lbl];

    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(288, y - 2, 51, 31)];
    sw.on = on;
    sw.tag = tag;
    [sw addTarget:self action:@selector(onSwitchChanged:) forControlEvents:UIControlEventValueChanged];
    [self.contentScroll addSubview:sw];
}

- (void)addSliderRow:(NSString *)label y:(CGFloat)y min:(float)min max:(float)max val:(float)val tag:(NSInteger)tag {
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 326, 18)];
    lbl.text = label;
    lbl.textColor = [UIColor lightGrayColor];
    lbl.font = [UIFont systemFontOfSize:12];
    lbl.tag = tag + 1000;
    [self.contentScroll addSubview:lbl];

    UISlider *sl = [[UISlider alloc] initWithFrame:CGRectMake(14, y + 18, 326, 26)];
    sl.minimumValue = min;
    sl.maximumValue = max;
    sl.value = val;
    sl.tag = tag;
    [sl addTarget:self action:@selector(onSliderChanged:) forControlEvents:UIControlEventValueChanged];
    [self.contentScroll addSubview:sl];
}

- (UIButton *)addActionButton:(NSString *)title frame:(CGRect)frame bg:(UIColor *)bg action:(SEL)sel {
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
    btn.frame = frame;
    btn.backgroundColor = bg;
    btn.layer.cornerRadius = 6;
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:12.5];
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [btn addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    [self.contentScroll addSubview:btn];
    return btn;
}

- (void)rebuildTabContent {
    for (UIView *v in self.contentScroll.subviews) [v removeFromSuperview];
    self.diagLabel = nil;
    auto &cfg = bob_cfg::get();
    NSInteger tab = self.tabControl.selectedSegmentIndex;
    CGFloat y = 6;

    if (tab == 0) { // 视野
        [self addSwitchRow:@"全局视野开关 (关闭平滑还原)" y:y on:cfg.view_enabled tag:101]; y += 36;
        [self addSwitchRow:@"一键桌面宽视野" y:y on:cfg.desktop_view tag:102]; y += 36;
        [self addSwitchRow:@"视野平滑过渡 (Smooth Lerp)" y:y on:cfg.view_smooth tag:120]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"视野倍率: %.2fx (越大越远)", cfg.view_scale] y:y min:0.6f max:3.5f val:cfg.view_scale tag:201]; y += 48;
        [self addSliderRow:[NSString stringWithFormat:@"桌面视野倍率: %.2fx", cfg.desktop_scale] y:y min:1.2f max:4.0f val:cfg.desktop_scale tag:202]; y += 48;
        [self addSliderRow:[NSString stringWithFormat:@"大视野名字同步放大: %.2fx", cfg.name_size] y:y min:0.8f max:2.5f val:cfg.name_size tag:208]; y += 48;
        [self addSwitchRow:@"显示视野快捷球" y:y on:cfg.show_fab_fov tag:108]; y += 36;
    } else if (tab == 1) { // 吐球
        [self addSwitchRow:@"持续自动吐球 (SendSceneCmd=8)" y:y on:cfg.spit_enabled tag:103]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"吐球间隔: %d ms", cfg.spit_ms] y:y min:12 max:150 val:(float)cfg.spit_ms tag:203]; y += 48;
        [self addSliderRow:[NSString stringWithFormat:@"防风控微抖动: ±%d ms (防周期检测)", cfg.spit_jitter_ms] y:y min:0 max:10 val:(float)cfg.spit_jitter_ms tag:209]; y += 48;
        [self addSwitchRow:@"分身宏后自动接吐球" y:y on:cfg.after_spit tag:104]; y += 36;
        [self addSwitchRow:@"显示吐球快捷球 (按住连吐)" y:y on:cfg.show_fab_spit tag:107]; y += 36;
        [self addActionButton:@"测试点吐 5 发" frame:CGRectMake(14, y, 326, 30) bg:[UIColor systemOrangeColor] action:@selector(onBurstSpit5)]; y += 38;
    } else if (tab == 2) { // 分身/摇杆
        [self addSwitchRow:@"摇杆手感增强 + 强发包" y:y on:cfg.joy_boost tag:105]; y += 36;
        UISegmentedControl *curve = [[UISegmentedControl alloc] initWithItems:@[@"线性放大", @"指数跟手", @"瞬间满速"]];
        curve.frame = CGRectMake(14, y, 326, 26);
        curve.selectedSegmentIndex = (cfg.joy_curve_mode >= 0 && cfg.joy_curve_mode <= 2) ? cfg.joy_curve_mode : 1;
        curve.tag = 301;
        [curve addTarget:self action:@selector(onSegChanged:) forControlEvents:UIControlEventValueChanged];
        [self.contentScroll addSubview:curve]; y += 34;

        [self addSliderRow:[NSString stringWithFormat:@"摇杆灵敏度: %.2fx", cfg.joy_sensitivity] y:y min:1.0f max:3.0f val:cfg.joy_sensitivity tag:204]; y += 48;
        [self addSliderRow:[NSString stringWithFormat:@"转向强发包阈值: %.1f°", cfg.joy_force_angle] y:y min:1.0f max:10.0f val:cfg.joy_force_angle tag:210]; y += 48;
        [self addSwitchRow:@"屏幕实时摇杆向量 HUD" y:y on:cfg.joy_hud tag:113]; y += 36;
        [self addSwitchRow:@"推摇杆瞬间打断宏" y:y on:cfg.joy_break tag:106]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"16分/合球间隔: %d ms", cfg.split16_ms] y:y min:15 max:100 val:(float)cfg.split16_ms tag:205]; y += 48;

        UILabel *cLbl = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 326, 18)];
        cLbl.text = @"连招快捷球绑定模式 (6大花式):";
        cLbl.textColor = [UIColor lightGrayColor];
        cLbl.font = [UIFont systemFontOfSize:12];
        [self.contentScroll addSubview:cLbl]; y += 20;

        UISegmentedControl *combo = [[UISegmentedControl alloc] initWithItems:@[@"原地", @"拖尾", @"旋转", @"后仰", @"蛇手", @"三角"]];
        combo.frame = CGRectMake(14, y, 326, 26);
        int idx = cfg.active_combo - 3;
        combo.selectedSegmentIndex = (idx >= 0 && idx <= 5) ? idx : 0;
        combo.tag = 302;
        [combo addTarget:self action:@selector(onSegChanged:) forControlEvents:UIControlEventValueChanged];
        [self.contentScroll addSubview:combo]; y += 34;

        [self addSwitchRow:@"显示 16分 快捷球" y:y on:cfg.show_fab_split16 tag:109]; y += 36;
        [self addSwitchRow:@"显示 花式连招 快捷球" y:y on:cfg.show_fab_combo tag:114]; y += 36;
    } else if (tab == 3) { // 去皮/美化
        [self addSwitchRow:@"内存去皮 (团战极速提帧)" y:y on:cfg.skinless tag:110]; y += 36;
        [self addSwitchRow:@"仅对局去皮 (大厅保留原皮肤)" y:y on:cfg.skinless_in_match tag:121]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"合球动画时长: %.3fs (越小越快)", cfg.merge_anim] y:y min:0.01f max:0.15f val:cfg.merge_anim tag:207]; y += 48;
        [self addSwitchRow:@"开启本地实时皮肤美化" y:y on:cfg.skin_override tag:122]; y += 36;
        NSString *skinBtnTitle = [NSString stringWithFormat:@"设置皮肤ID (当前 Icon:%d Morph:%d)", cfg.custom_icon_id, cfg.custom_morph_id];
        [self addActionButton:skinBtnTitle frame:CGRectMake(14, y, 326, 30) bg:[UIColor systemIndigoColor] action:@selector(onPromptSkinID)]; y += 38;
        [self addSwitchRow:@"解除语音禁言 (BanVoice=0)" y:y on:cfg.unban_voice tag:115]; y += 36;
        [self addActionButton:@"一键还原默认皮肤与动画" frame:CGRectMake(14, y, 326, 30) bg:[UIColor darkGrayColor] action:@selector(onRestoreSkin)]; y += 38;
    } else { // 系统/检测
        [self addSwitchRow:@"去强制更新 (云端伪装最新版本号)" y:y on:cfg.block_update tag:116]; y += 36;
        [self addSwitchRow:@"系统级防录屏隐身 (实时热切换)" y:y on:cfg.anti_record tag:111]; y += 36;
        [self addSwitchRow:@"仅对局显示快捷球 (大厅隐身)" y:y on:cfg.fab_match_only tag:123]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"时间流速: %.2fx", cfg.time_scale] y:y min:0.5f max:2.0f val:cfg.time_scale tag:206]; y += 48;

        [self addActionButton:@"保存配置" frame:CGRectMake(14, y, 158, 30) bg:[UIColor systemTealColor] action:@selector(onSaveConfig)];
        [self addActionButton:@"恢复默认" frame:CGRectMake(182, y, 158, 30) bg:[UIColor darkGrayColor] action:@selector(onResetConfig)];
        y += 38;

        self.diagLabel = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 326, 62)];
        self.diagLabel.numberOfLines = 0;
        self.diagLabel.textColor = [UIColor lightGrayColor];
        self.diagLabel.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightRegular];
        self.diagLabel.text = @"诊断信息加载中...";
        [self.contentScroll addSubview:self.diagLabel];
        y += 68;
    }
    self.contentScroll.contentSize = CGSizeMake(356, y + 10);
}

- (void)onSegChanged:(UISegmentedControl *)seg {
    auto &cfg = bob_cfg::get();
    if (seg.tag == 301) {
        cfg.joy_curve_mode = (int)seg.selectedSegmentIndex;
    } else if (seg.tag == 302) {
        cfg.active_combo = (int)seg.selectedSegmentIndex + 3;
        [self refreshComboFabTitle];
    }
    bob_cfg::save();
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
        case 107: cfg.show_fab_spit = sw.isOn; break;
        case 108: cfg.show_fab_fov = sw.isOn; break;
        case 109: cfg.show_fab_split16 = sw.isOn; break;
        case 110: cfg.skinless = sw.isOn; break;
        case 111: cfg.anti_record = sw.isOn; [self applyAntiRecordState:sw.isOn]; break;
        case 113: cfg.joy_hud = sw.isOn; break;
        case 114: cfg.show_fab_combo = sw.isOn; break;
        case 115: cfg.unban_voice = sw.isOn; break;
        case 116: cfg.block_update = sw.isOn; compat_guard::set_block_update(sw.isOn); break;
        case 120: cfg.view_smooth = sw.isOn; break;
        case 121: cfg.skinless_in_match = sw.isOn; break;
        case 122: cfg.skin_override = sw.isOn; break;
        case 123: cfg.fab_match_only = sw.isOn; break;
    }
    [self updateFabVisibility:scene_ctrl::get_status().in_match];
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
        case 205: cfg.split16_ms = (int)sl.value; lbl.text = [NSString stringWithFormat:@"16分/合球间隔: %d ms", cfg.split16_ms]; break;
        case 206: cfg.time_scale = sl.value; lbl.text = [NSString stringWithFormat:@"时间流速: %.2fx", sl.value]; break;
        case 207: cfg.merge_anim = sl.value; lbl.text = [NSString stringWithFormat:@"合球动画时长: %.3fs (越小越快)", sl.value]; break;
        case 208: cfg.name_size = sl.value; lbl.text = [NSString stringWithFormat:@"大视野名字同步放大: %.2fx", sl.value]; break;
        case 209: cfg.spit_jitter_ms = (int)sl.value; lbl.text = [NSString stringWithFormat:@"防风控微抖动: ±%d ms (防周期检测)", cfg.spit_jitter_ms]; break;
        case 210: cfg.joy_force_angle = sl.value; lbl.text = [NSString stringWithFormat:@"转向强发包阈值: %.1f°", sl.value]; break;
    }
}

- (void)onPromptSkinID {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"本地皮肤美化 ID"
                                                                message:@"输入游戏 ShopBaseConfig.Id (填 0 跳过)"
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = @"关键词 IconID (例如 1001)";
        tf.keyboardType = UIKeyboardTypeNumberPad;
        if (bob_cfg::get().custom_icon_id > 0) tf.text = [NSString stringWithFormat:@"%d", bob_cfg::get().custom_icon_id];
    }];
    [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.placeholder = @"多形态 MorphKeySkinID (可选)";
        tf.keyboardType = UIKeyboardTypeNumberPad;
        if (bob_cfg::get().custom_morph_id > 0) tf.text = [NSString stringWithFormat:@"%d", bob_cfg::get().custom_morph_id];
    }];
    [ac addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [ac addAction:[UIAlertAction actionWithTitle:@"立即应用" style:UIAlertActionStyleDefault handler:^(UIAlertAction *a) {
        bob_cfg::get().custom_icon_id  = [ac.textFields[0].text intValue];
        bob_cfg::get().custom_morph_id = [ac.textFields[1].text intValue];
        bob_cfg::get().skin_override   = true;
        bob_cfg::save();
        [self rebuildTabContent];
    }]];
    [self.overlayWindow.rootViewController presentViewController:ac animated:YES completion:nil];
}

- (void)onBurstSpit5  { scene_ctrl::fire_spit_burst(5); }
- (void)onSaveConfig  { bob_cfg::save(); }
- (void)onResetConfig { bob_cfg::reset_defaults(); [self applyAntiRecordState:NO]; [self refreshComboFabTitle]; [self rebuildTabContent]; }
- (void)onRestoreSkin {
    skin_mod::restore_default();
    bob_cfg::get().skinless = false;
    bob_cfg::get().skin_override = false;
    bob_cfg::get().merge_anim = 0.15f;
    bob_cfg::save();
    [self rebuildTabContent];
}
- (void)togglePanel   { self.panelView.hidden = !self.panelView.hidden; }
- (void)onSpitDown    { scene_ctrl::set_spit_holding(true); }
- (void)onSpitUp      { scene_ctrl::set_spit_holding(false); }
- (void)onToggleDesktopFov {
    bob_cfg::get().desktop_view = !bob_cfg::get().desktop_view;
    self.fovFab.layer.borderColor = bob_cfg::get().desktop_view ? [UIColor systemGreenColor].CGColor : [UIColor systemBlueColor].CGColor;
}
- (void)onTriggerSplit16     { scene_ctrl::trigger_macro((int)split_macro::MacroType::Split16); }
- (void)onTriggerActiveCombo { scene_ctrl::trigger_macro(bob_cfg::get().active_combo); }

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
    compat_guard::install_sdk_guards();
    bob_cfg::load();
    cloud_upd::load_cached();
    cloud_upd::fetch_async(kCloudManifestURL);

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
