#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#include "config_store.h"
#include "cloud_updater.h"
#include "compat_guard.h"
#include "scene_controller.h"
#include "skin_module.h"
#include "split_macro.h"
#include "plugin_log.h"
#include <cmath>
#include <mach/mach_time.h>

static const char* kCloudManifestURL = "";

static uint64_t monotonic_ms() {
    static mach_timebase_info_data_t tb = {0, 0};
    if (tb.denom == 0) mach_timebase_info(&tb);
    return (mach_absolute_time() * tb.numer / tb.denom) / 1000000ULL;
}

static CGFloat clampf_ui(CGFloat v, CGFloat lo, CGFloat hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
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

// 纯白名单防录屏容器：绝不成为 FirstResponder，绝不弹键盘，空白处触摸直接返回 nil 穿透给游戏
@interface BobAntiRecordField : UITextField
@property (nonatomic, copy) NSArray<UIView *> *interactiveViews;
@end

@implementation BobAntiRecordField
- (BOOL)canBecomeFirstResponder { return NO; }
- (BOOL)becomeFirstResponder { return NO; }

- (void)layoutSubviews {
    [super layoutSubviews];
    // 防止 UITextField 系统布局将内部安全画布压扁为单行高度而裁剪按钮
    for (UIView *sub in self.subviews) {
        sub.frame = self.bounds;
        sub.clipsToBounds = NO;
        sub.userInteractionEnabled = YES;
    }
}

- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    for (UIView *v in self.interactiveViews) {
        if (!v || v.hidden || !v.userInteractionEnabled || v.alpha < 0.01) continue;
        CGPoint localPt = [self convertPoint:point toView:v];
        UIView *hit = [v hitTest:localPt withEvent:event];
        if (hit) return hit;
    }
    return nil;
}
@end

@interface BobPassThroughWindow : UIWindow
@property (nonatomic, weak) BobAntiRecordField *antiRecordField;
@property (nonatomic, assign) BOOL allowKeyWindow;
@end

@implementation BobPassThroughWindow
- (BOOL)_canBecomeKeyWindow {
    return self.allowKeyWindow || (self.rootViewController.presentedViewController != nil);
}

- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    // 若已弹出系统输入框弹窗（如皮肤 ID 输入框），正常响应弹窗交互
    if (self.rootViewController.presentedViewController) {
        return [super hitTest:point withEvent:event];
    }
    if (self.antiRecordField) {
        CGPoint p = [self convertPoint:point toView:self.antiRecordField];
        return [self.antiRecordField hitTest:p withEvent:event];
    }
    return nil;
}
@end

@interface BobOverlayController : NSObject <UITableViewDataSource, UITableViewDelegate, UITextFieldDelegate> {
    std::vector<skin_mod::SkinEntry> _filteredSkins;
    int _selectedSkinCat;
    uint64_t _spitDownMs;
    BOOL _spitDragged;
    int _lastInMatch;
    uint32_t _toastSeq;
    float _lastHudJoyX;
    float _lastHudJoyY;
    UIImpactFeedbackGenerator *_hapticLight;
    UIImpactFeedbackGenerator *_hapticMedium;
}
@property (nonatomic, strong) BobPassThroughWindow *overlayWindow;
@property (nonatomic, strong) BobAntiRecordField *antiRecordField;
@property (nonatomic, strong) UIView *uiHostView;
@property (nonatomic, strong) CADisplayLink *displayLink;
@property (nonatomic, strong) UIButton *mainFab;
@property (nonatomic, strong) UIButton *spitFab;
@property (nonatomic, strong) UIButton *split16Fab;
@property (nonatomic, strong) UIButton *comboFab;
@property (nonatomic, strong) UIView *joyHudBg;
@property (nonatomic, strong) UIView *joyHudDot;
@property (nonatomic, strong) UIView *panelView;
@property (nonatomic, strong) UISegmentedControl *tabControl;
@property (nonatomic, strong) UIScrollView *contentScroll;
@property (nonatomic, strong) UIView *skinPickerView;
@property (nonatomic, strong) UITextField *skinSearchField;
@property (nonatomic, strong) UIScrollView *skinCatScroll;
@property (nonatomic, strong) UITableView *skinTableView;
@property (nonatomic, strong) UILabel *skinCountLabel;
@property (nonatomic, strong) UILabel *toastLabel;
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

- (void)triggerHaptic:(UIImpactFeedbackStyle)style {
    if (!bob_cfg::get().haptic_feedback) return;
    if (style == UIImpactFeedbackStyleMedium) {
        if (!_hapticMedium) _hapticMedium = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleMedium];
        [_hapticMedium impactOccurred];
    } else {
        if (!_hapticLight) _hapticLight = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
        [_hapticLight impactOccurred];
    }
}

- (void)showToast:(NSString *)msg {
    if (!msg.length || !self.uiHostView) return;
    if (!self.toastLabel) {
        self.toastLabel = [[UILabel alloc] initWithFrame:CGRectZero];
        self.toastLabel.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.82];
        self.toastLabel.textColor = [UIColor whiteColor];
        self.toastLabel.font = [UIFont boldSystemFontOfSize:12.5];
        self.toastLabel.textAlignment = NSTextAlignmentCenter;
        self.toastLabel.layer.cornerRadius = 14;
        self.toastLabel.layer.masksToBounds = YES;
        self.toastLabel.layer.borderWidth = 1.0;
        self.toastLabel.layer.borderColor = [[UIColor systemTealColor] colorWithAlphaComponent:0.75].CGColor;
        self.toastLabel.userInteractionEnabled = NO;
        self.toastLabel.alpha = 0.0;
        [self.uiHostView addSubview:self.toastLabel];
    }
    uint32_t seq = ++_toastSeq;
    self.toastLabel.text = [NSString stringWithFormat:@"  %@  ", msg];
    [self.toastLabel sizeToFit];
    CGSize sz = self.uiHostView.bounds.size;
    CGFloat w = MAX(120.0, MIN(sz.width - 60.0, self.toastLabel.bounds.size.width + 20.0));
    self.toastLabel.frame = CGRectMake((sz.width - w) / 2.0, 18.0, w, 28.0);
    [self.uiHostView bringSubviewToFront:self.toastLabel];
    [UIView animateWithDuration:0.12 animations:^{ self.toastLabel.alpha = 1.0; }];
    __weak BobOverlayController *weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.25 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        BobOverlayController *strongSelf = weakSelf;
        if (!strongSelf || strongSelf->_toastSeq != seq) return;
        [UIView animateWithDuration:0.22 animations:^{ strongSelf.toastLabel.alpha = 0.0; }];
    });
}

- (void)applyFabAlpha {
    CGFloat a = clampf_ui(bob_cfg::get().fab_alpha, 0.25f, 1.0f);
    UIButton *fabs[4] = { self.mainFab, self.spitFab, self.split16Fab, self.comboFab };
    for (int i = 0; i < 4; i++) {
        if (fabs[i]) fabs[i].alpha = a;
    }
}

- (void)onFabPressDown:(UIButton *)b {
    [self triggerHaptic:UIImpactFeedbackStyleLight];
    [UIView animateWithDuration:0.08 animations:^{
        b.transform = CGAffineTransformMakeScale(0.90, 0.90);
    }];
}

- (void)onFabPressUp:(UIButton *)b {
    [UIView animateWithDuration:0.10 animations:^{
        b.transform = CGAffineTransformIdentity;
    }];
}

- (UIButton *)makeFab:(NSString *)title baseSize:(CGFloat)baseSize color:(UIColor *)borderColor tag:(NSInteger)tag {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.tag = tag;
    b.frame = CGRectMake(0, 0, baseSize, baseSize);
    b.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.76];
    b.alpha = clampf_ui(bob_cfg::get().fab_alpha, 0.25f, 1.0f);
    b.layer.cornerRadius = baseSize / 2.0;
    b.layer.borderWidth = 1.8;
    b.layer.borderColor = borderColor.CGColor;
    b.titleLabel.font = [UIFont boldSystemFontOfSize:12.5];
    b.titleLabel.adjustsFontSizeToFitWidth = YES;
    b.titleLabel.minimumScaleFactor = 0.6;
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [b addTarget:self action:@selector(onFabPressDown:) forControlEvents:UIControlEventTouchDown];
    [b addTarget:self action:@selector(onFabPressUp:) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel];
    UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handleDrag:)];
    pan.cancelsTouchesInView = YES;
    pan.enabled = !bob_cfg::get().fab_lock_pos;
    [b addGestureRecognizer:pan];
    return b;
}

- (void)applyFabLockState {
    BOOL canDrag = !bob_cfg::get().fab_lock_pos;
    UIButton *fabs[4] = { self.mainFab, self.spitFab, self.split16Fab, self.comboFab };
    for (int i = 0; i < 4; i++) {
        UIButton *b = fabs[i];
        if (!b) continue;
        for (UIGestureRecognizer *gr in b.gestureRecognizers) {
            if ([gr isKindOfClass:[UIPanGestureRecognizer class]]) {
                gr.enabled = canDrag;
            }
        }
    }
}

- (void)applyFab:(UIButton *)btn baseSize:(CGFloat)baseSize rx:(float)rx ry:(float)ry defX:(CGFloat)defX defY:(CGFloat)defY container:(CGSize)sz {
    if (!btn || sz.width < 100 || sz.height < 100) return;
    float scale = clampf_ui(bob_cfg::get().fab_scale, 0.65f, 1.65f);
    CGFloat d = round(baseSize * scale);
    CGFloat cx = (rx >= 0.0f && rx <= 1.0f) ? (rx * sz.width) : defX;
    CGFloat cy = (ry >= 0.0f && ry <= 1.0f) ? (ry * sz.height) : defY;
    CGFloat half = d / 2.0;
    cx = clampf_ui(cx, half + 6.0, sz.width - half - 6.0);
    cy = clampf_ui(cy, half + 6.0, sz.height - half - 6.0);
    btn.bounds = CGRectMake(0, 0, d, d);
    btn.center = CGPointMake(cx, cy);
    btn.layer.cornerRadius = half;
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:clampf_ui(12.5 * scale, 9.5, 19.0)];
}

- (void)applyAllFabGeometry:(CGSize)sz {
    if (sz.width < 100 || sz.height < 100) return;
    const auto& cfg = bob_cfg::get();
    [self applyFab:self.mainFab    baseSize:48.0 rx:cfg.fab_main_rx    ry:cfg.fab_main_ry    defX:48.0            defY:68.0             container:sz];
    [self applyFab:self.spitFab    baseSize:58.0 rx:cfg.fab_spit_rx    ry:cfg.fab_spit_ry    defX:sz.width - 58.0 defY:sz.height - 115.0 container:sz];
    [self applyFab:self.split16Fab baseSize:54.0 rx:cfg.fab_split16_rx ry:cfg.fab_split16_ry defX:sz.width - 126.0 defY:sz.height - 115.0 container:sz];
    [self applyFab:self.comboFab   baseSize:52.0 rx:cfg.fab_combo_rx   ry:cfg.fab_combo_ry   defX:sz.width - 126.0 defY:sz.height - 182.0 container:sz];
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
        self.overlayWindow.frame = CGRectMake(0, 0, W, H);
    } else {
        self.overlayWindow = [[BobPassThroughWindow alloc] initWithFrame:CGRectMake(0, 0, W, H)];
    }
    self.overlayWindow.windowLevel = UIWindowLevelAlert + 200;
    self.overlayWindow.backgroundColor = [UIColor clearColor];
    self.overlayWindow.allowKeyWindow = NO;
    compat_guard::register_hidden_window(self.overlayWindow);

    BobOverlayVC *vc = [[BobOverlayVC alloc] init];
    vc.view.backgroundColor = [UIColor clearColor];
    self.overlayWindow.rootViewController = vc;
    self.overlayWindow.hidden = NO;

    __weak BobOverlayController *weakSelf = self;
    vc.onLayout = ^(CGSize sz) {
        if (sz.width < 100 || sz.height < 100) return;
        if (weakSelf.panelView && weakSelf.panelView.hidden) {
            CGRect pf = weakSelf.panelView.frame;
            pf.origin.x = (sz.width - pf.size.width) / 2.0;
            pf.origin.y = (sz.height - pf.size.height) / 2.0;
            weakSelf.panelView.frame = pf;
        }
        [weakSelf applyAllFabGeometry:sz];
    };

    // 防录屏画布（先设为 YES 确保系统创建安全子层，拿完 host 再恢复用户配置；永久禁键盘 + 白名单穿透）
    self.antiRecordField = [[BobAntiRecordField alloc] initWithFrame:vc.view.bounds];
    self.antiRecordField.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.antiRecordField.secureTextEntry = YES;
    self.antiRecordField.userInteractionEnabled = YES;
    self.antiRecordField.inputView = [[UIView alloc] initWithFrame:CGRectZero];
    for (UIGestureRecognizer *gr in self.antiRecordField.gestureRecognizers) {
        gr.enabled = NO;
    }
    [vc.view addSubview:self.antiRecordField];
    [self.antiRecordField layoutIfNeeded];

    UIView *host = self.antiRecordField.subviews.firstObject ?: vc.view;
    host.clipsToBounds = NO;
    self.antiRecordField.secureTextEntry = bob_cfg::get().anti_record;
    host.userInteractionEnabled = YES;
    host.frame = vc.view.bounds;
    host.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.uiHostView = host;
    self.overlayWindow.antiRecordField = self.antiRecordField;

    CGFloat vw = host.bounds.size.width > 100 ? host.bounds.size.width : W;
    CGFloat vh = host.bounds.size.height > 100 ? host.bounds.size.height : H;

    // 1. 4 个可拖动、可调大小、持久化记忆的悬浮快捷按钮（长按菜单球一键秒切全图侦查，不增加多余按钮）
    self.mainFab = [self makeFab:@"菜单" baseSize:48.0 color:[UIColor systemTealColor] tag:901];
    [self.mainFab addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    UILongPressGestureRecognizer *mainLP = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(onMainFabLongPress:)];
    mainLP.minimumPressDuration = 0.36;
    [self.mainFab addGestureRecognizer:mainLP];
    [host addSubview:self.mainFab];

    self.spitFab = [self makeFab:@"吐球" baseSize:58.0 color:[UIColor systemOrangeColor] tag:902];
    [self.spitFab addTarget:self action:@selector(onSpitDown) forControlEvents:UIControlEventTouchDown];
    [self.spitFab addTarget:self action:@selector(onSpitUp) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside];
    [self.spitFab addTarget:self action:@selector(onSpitCancel) forControlEvents:UIControlEventTouchCancel];
    [host addSubview:self.spitFab];

    self.split16Fab = [self makeFab:@"16分" baseSize:54.0 color:[UIColor systemPurpleColor] tag:903];
    [self.split16Fab addTarget:self action:@selector(onTriggerSplit16) forControlEvents:UIControlEventTouchUpInside];
    [host addSubview:self.split16Fab];

    self.comboFab = [self makeFab:@"原地" baseSize:52.0 color:[UIColor systemPinkColor] tag:904];
    [self.comboFab addTarget:self action:@selector(onTriggerActiveCombo) forControlEvents:UIControlEventTouchUpInside];
    UILongPressGestureRecognizer *comboLP = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(onComboLongPress:)];
    comboLP.minimumPressDuration = 0.42;
    [self.comboFab addGestureRecognizer:comboLP];
    [self refreshComboFabTitle];
    [host addSubview:self.comboFab];

    [self applyAllFabGeometry:CGSizeMake(vw, vh)];

    // 2. 实时摇杆向量 HUD（纯展示，不拦截触摸）
    self.joyHudBg = [[UIView alloc] initWithFrame:CGRectMake(86, 52, 52, 52)];
    self.joyHudBg.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.5];
    self.joyHudBg.layer.cornerRadius = 26;
    self.joyHudBg.layer.borderWidth = 1.2;
    self.joyHudBg.layer.borderColor = [UIColor systemTealColor].CGColor;
    self.joyHudBg.userInteractionEnabled = NO;
    self.joyHudDot = [[UIView alloc] initWithFrame:CGRectMake(21, 21, 10, 10)];
    self.joyHudDot.backgroundColor = [UIColor systemTealColor];
    self.joyHudDot.layer.cornerRadius = 5;
    self.joyHudDot.userInteractionEnabled = NO;
    [self.joyHudBg addSubview:self.joyHudDot];
    [host addSubview:self.joyHudBg];

    // 3. 毛玻璃 5-Tab 主悬浮窗 (380x316 横屏黄金比例)
    CGFloat pw = 380, ph = 316;
    self.panelView = [[UIView alloc] initWithFrame:CGRectMake((vw - pw) / 2.0, (vh - ph) / 2.0, pw, ph)];
    self.panelView.layer.cornerRadius = 14;
    self.panelView.layer.borderWidth = 1.0;
    self.panelView.layer.borderColor = [[UIColor whiteColor] colorWithAlphaComponent:0.22].CGColor;
    self.panelView.clipsToBounds = YES;
    self.panelView.hidden = YES;

    UIVisualEffectView *blur = [[UIVisualEffectView alloc] initWithEffect:[UIBlurEffect effectWithStyle:UIBlurEffectStyleDark]];
    blur.frame = self.panelView.bounds;
    blur.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.panelView addSubview:blur];

    UIView *header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, pw, 38)];
    header.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.07];
    UIPanGestureRecognizer *panelPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePanelDrag:)];
    [header addGestureRecognizer:panelPan];
    [self.panelView addSubview:header];

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(14, 8, 280, 22)];
    title.text = @"Bob iOS Ultra v3.8 Pro (19.6.4+)";
    title.textColor = [UIColor whiteColor];
    title.font = [UIFont boldSystemFontOfSize:14];
    [header addSubview:title];

    UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    closeBtn.frame = CGRectMake(pw - 44, 3, 38, 32);
    closeBtn.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.10];
    closeBtn.layer.cornerRadius = 8;
    [closeBtn setTitle:@"×" forState:UIControlStateNormal];
    [closeBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    closeBtn.titleLabel.font = [UIFont boldSystemFontOfSize:20];
    [closeBtn addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    [header addSubview:closeBtn];

    self.tabControl = [[UISegmentedControl alloc] initWithItems:@[@"视野", @"吐球", @"分身摇杆", @"去皮美化", @"系统按钮"]];
    self.tabControl.frame = CGRectMake(10, 44, pw - 20, 28);
    int savedTab = bob_cfg::get().last_tab;
    self.tabControl.selectedSegmentIndex = (savedTab >= 0 && savedTab <= 4) ? savedTab : 0;
    self.tabControl.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.12];
    if (@available(iOS 13.0, *)) {
        self.tabControl.selectedSegmentTintColor = [UIColor systemTealColor];
    }
    [self.tabControl setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor], NSFontAttributeName: [UIFont systemFontOfSize:12 weight:UIFontWeightMedium]} forState:UIControlStateNormal];
    [self.tabControl setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor], NSFontAttributeName: [UIFont boldSystemFontOfSize:12]} forState:UIControlStateSelected];
    [self.tabControl addTarget:self action:@selector(onMainTabChanged) forControlEvents:UIControlEventValueChanged];
    [self.panelView addSubview:self.tabControl];

    self.contentScroll = [[UIScrollView alloc] initWithFrame:CGRectMake(0, 78, pw, ph - 104)];
    self.contentScroll.delaysContentTouches = NO;
    self.contentScroll.canCancelContentTouches = NO;
    [self.panelView addSubview:self.contentScroll];

    self.statusBar = [[UILabel alloc] initWithFrame:CGRectMake(12, ph - 24, pw - 24, 20)];
    self.statusBar.textColor = [UIColor systemTealColor];
    self.statusBar.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightMedium];
    self.statusBar.text = @"初始化中...";
    [self.panelView addSubview:self.statusBar];

    [host addSubview:self.panelView];

    // 注册白名单交互视图（面板优先于悬浮球，其余一切空白穿透给游戏）
    self.antiRecordField.interactiveViews = @[self.panelView, self.mainFab, self.spitFab, self.split16Fab, self.comboFab];

    _lastInMatch = -1;
    [self rebuildTabContent];
    [self updateFabVisibility:NO];

    // 4. Main-thread CADisplayLink (NSDefaultRunLoopMode prevents nested-runloop spin during crash handlers)
    self.displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onFrameTick:)];
    [self applyDisplayLinkFps];
    [self.displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSDefaultRunLoopMode];

    // 5. Diagnostics & visibility refresh (对局中面板隐藏时零多余 UIKit 写入)
    [NSTimer scheduledTimerWithTimeInterval:0.5 repeats:YES block:^(NSTimer * _Nonnull timer) {
        auto st = scene_ctrl::get_status();
        int curMatch = st.in_match ? 1 : 0;
        if (curMatch != _lastInMatch) {
            _lastInMatch = curMatch;
            [self updateFabVisibility:st.in_match];
        }
        if (!self.panelView.hidden) {
            self.statusBar.text = [NSString stringWithFormat:@"IL:%d Cam:%d(%.2f->%.2f) Spit:%u(%s/Mgr:%d) %@",
                                   st.il2cpp_ready ? 1 : 0,
                                   st.camera_ready ? 1 : 0,
                                   st.orig_view_div,
                                   st.cur_view_div,
                                   st.spit_sent,
                                   st.spit_mode ? st.spit_mode : "-",
                                   st.spit_cd_cnt,
                                   st.in_match ? @"[对局]" : @"[大厅]"];
            if (self.diagLabel) {
                self.diagLabel.text = [NSString stringWithFormat:
                    @"云端:%s | 伪装版本:%s\nPID:%u | 原Div:%.3f 现Div:%.3f | Mgr:%d\nIL:%d Cam:%d Core:%d Spit:%d Skin:%d",
                    cloud_upd::symbols().version.c_str(),
                    cloud_upd::symbols().spoof_version.c_str(),
                    st.self_pid, st.orig_view_div, st.cur_view_div, st.spit_cd_cnt,
                    st.il2cpp_ready ? 1 : 0, st.camera_ready ? 1 : 0,
                    st.core_ready ? 1 : 0, st.spit_cmd_ready ? 1 : 0, st.skin_ready ? 1 : 0];
            }
        }
    }];
}

- (void)updateFabVisibility:(BOOL)inMatch {
    const auto& cfg = bob_cfg::get();
    BOOL allow = (!cfg.fab_match_only) || inMatch;
    self.spitFab.hidden    = !(allow && cfg.show_fab_spit);
    self.split16Fab.hidden = !(allow && cfg.show_fab_split16);
    self.comboFab.hidden   = !(allow && cfg.show_fab_combo);
    self.joyHudBg.hidden   = !(allow && cfg.joy_hud);
}

- (void)applyDisplayLinkFps {
    if (!self.displayLink) return;
    int fps = bob_cfg::get().target_fps;
    if (@available(iOS 15.0, *)) {
        if (fps > 0) {
            float f = (float)(fps > 240 ? 240 : fps);
            float minF = (f >= 120.0f) ? 60.0f : f;
            self.displayLink.preferredFrameRateRange = CAFrameRateRangeMake(minF, f, f);
        } else {
            self.displayLink.preferredFrameRateRange = CAFrameRateRangeDefault;
        }
    } else {
        self.displayLink.preferredFramesPerSecond = (fps > 0) ? (fps > 120 ? 120 : fps) : 0;
    }
}

- (void)onFrameTick:(CADisplayLink *)link {
    static bool s_in_frame_tick = false;
    if (s_in_frame_tick) {
        // Re-entered inside a nested CFRunLoop (e.g. signal/exception handler): stop link to avoid 80% CPU freeze
        [link invalidate];
        if (self.displayLink == link) self.displayLink = nil;
        return;
    }
    s_in_frame_tick = true;
    @try {
        scene_ctrl::tick_main_thread(monotonic_ms());
        if (!self.joyHudBg.hidden) {
            auto st = scene_ctrl::get_status();
            if (fabsf(st.joy_x - _lastHudJoyX) > 0.005f || fabsf(st.joy_y - _lastHudJoyY) > 0.005f) {
                _lastHudJoyX = st.joy_x;
                _lastHudJoyY = st.joy_y;
                float cx = clampf_ui(st.joy_x, -1.0f, 1.0f);
                float cy = clampf_ui(st.joy_y, -1.0f, 1.0f);
                self.joyHudDot.center = CGPointMake(26.0 + cx * 18.0, 26.0 - cy * 18.0);
            }
        }
    } @catch (NSException *ex) {
        bob_log_ns(@"[onFrameTick] caught NSException: %@ - %@", ex.name, ex.reason);
    }
    s_in_frame_tick = false;
}

- (void)addSwitchRow:(NSString *)label y:(CGFloat)y on:(BOOL)on tag:(NSInteger)tag {
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 270, 28)];
    lbl.text = label;
    lbl.textColor = [UIColor whiteColor];
    lbl.font = [UIFont systemFontOfSize:13];
    [self.contentScroll addSubview:lbl];

    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(312, y - 2, 51, 31)];
    sw.on = on;
    sw.tag = tag;
    [sw addTarget:self action:@selector(onSwitchChanged:) forControlEvents:UIControlEventValueChanged];
    [self.contentScroll addSubview:sw];
}

- (void)addSliderRow:(NSString *)label y:(CGFloat)y min:(float)min max:(float)max val:(float)val tag:(NSInteger)tag {
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 352, 18)];
    lbl.text = label;
    lbl.textColor = [UIColor lightGrayColor];
    lbl.font = [UIFont systemFontOfSize:12];
    lbl.tag = tag + 1000;
    [self.contentScroll addSubview:lbl];

    UISlider *sl = [[UISlider alloc] initWithFrame:CGRectMake(14, y + 18, 352, 26)];
    sl.minimumValue = min;
    sl.maximumValue = max;
    sl.value = clampf_ui(val, min, max);
    sl.tag = tag;
    [sl addTarget:self action:@selector(onSliderChanged:) forControlEvents:UIControlEventValueChanged];
    [sl addTarget:self action:@selector(onSliderSave) forControlEvents:UIControlEventTouchUpInside | UIControlEventTouchUpOutside | UIControlEventTouchCancel];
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

    if (tab == 0) { // 无痕视野（1.00x~2.50x 可调，divisor 上限 4.80）
        [self addSwitchRow:@"无痕视野开关 (关闭恢复原生)" y:y on:cfg.view_enabled tag:101]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"视野倍率: %.2fx (1.00~2.50x)", cfg.view_scale] y:y min:1.00f max:2.50f val:cfg.view_scale tag:201]; y += 48;

        NSArray<NSString *> *presetTitles = @[@"1.35x 舒适", @"1.65x 宽阔", @"2.00x 广角", @"2.40x 极限"];
        CGFloat bw = 82.0, gap = 8.0;
        for (int i = 0; i < 4; i++) {
            UIButton *pb = [self addActionButton:presetTitles[i]
                                           frame:CGRectMake(14 + i * (bw + gap), y, bw, 28)
                                              bg:[[UIColor systemBlueColor] colorWithAlphaComponent:0.75]
                                          action:@selector(onFovPreset:)];
            pb.tag = 400 + i;
        }
        y += 36;

        [self addSwitchRow:@"一键满屏宽视野 (长按菜单球秒切)" y:y on:cfg.desktop_view tag:102]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"满屏视野倍率: %.2fx (1.20~2.50x)", cfg.desktop_scale] y:y min:1.20f max:2.50f val:cfg.desktop_scale tag:202]; y += 48;
        [self addSwitchRow:@"视野平滑阻尼 (Smooth Lerp)" y:y on:cfg.view_smooth tag:120]; y += 36;
        [self addSwitchRow:@"球名实时排名显示 (#1 前缀)" y:y on:cfg.name_rank tag:118]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"大视野名字同步放大: %.2fx", cfg.name_size] y:y min:0.80f max:2.50f val:cfg.name_size tag:208]; y += 48;
    } else if (tab == 1) { // 吐球
        [self addSwitchRow:@"持续自动吐球 (按间隔脉冲触发)" y:y on:cfg.spit_enabled tag:103]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"吐球间隔: %d ms (越小越快 · 12~150ms)", cfg.spit_ms] y:y min:12 max:150 val:(float)cfg.spit_ms tag:203]; y += 48;
        [self addSliderRow:[NSString stringWithFormat:@"防风控微抖动: ±%d ms (防周期检测)", cfg.spit_jitter_ms] y:y min:0 max:10 val:(float)cfg.spit_jitter_ms tag:209]; y += 48;
        [self addSwitchRow:@"吐球键短按点吐 3 发 (长按连吐)" y:y on:cfg.spit_tap_burst tag:126]; y += 36;
        [self addSwitchRow:@"分身宏后自动接吐球" y:y on:cfg.after_spit tag:104]; y += 36;
        [self addSwitchRow:@"显示吐球快捷球 (按住连吐)" y:y on:cfg.show_fab_spit tag:107]; y += 36;
        [self addActionButton:@"测试点吐 5 发" frame:CGRectMake(14, y, 326, 30) bg:[UIColor systemOrangeColor] action:@selector(onBurstSpit5)]; y += 38;
    } else if (tab == 2) { // 分身/摇杆
        [self addSwitchRow:@"摇杆手感增强 + 强发包" y:y on:cfg.joy_boost tag:105]; y += 36;
        UISegmentedControl *curve = [[UISegmentedControl alloc] initWithItems:@[@"线性放大", @"指数跟手", @"瞬间满速"]];
        curve.frame = CGRectMake(14, y, 326, 26);
        curve.selectedSegmentIndex = (cfg.joy_curve_mode >= 0 && cfg.joy_curve_mode <= 2) ? cfg.joy_curve_mode : 1;
        curve.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.12];
        if (@available(iOS 13.0, *)) curve.selectedSegmentTintColor = [UIColor systemTealColor];
        [curve setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor]} forState:UIControlStateNormal];
        [curve setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor]} forState:UIControlStateSelected];
        curve.tag = 301;
        [curve addTarget:self action:@selector(onSegChanged:) forControlEvents:UIControlEventValueChanged];
        [self.contentScroll addSubview:curve]; y += 34;

        [self addSliderRow:[NSString stringWithFormat:@"摇杆灵敏度: %.2fx", cfg.joy_sensitivity] y:y min:1.0f max:2.5f val:cfg.joy_sensitivity tag:204]; y += 48;
        [self addSliderRow:[NSString stringWithFormat:@"急转弯强发包阈值: %.0f°", cfg.joy_force_angle] y:y min:5.0f max:30.0f val:cfg.joy_force_angle tag:210]; y += 48;
        [self addSwitchRow:@"屏幕实时摇杆向量 HUD" y:y on:cfg.joy_hud tag:113]; y += 36;
        [self addSwitchRow:@"推摇杆瞬间打断宏" y:y on:cfg.joy_break tag:106]; y += 36;
        [self addSliderRow:[NSString stringWithFormat:@"16分/合球间隔: %d ms", cfg.split16_ms] y:y min:25 max:100 val:(float)cfg.split16_ms tag:205]; y += 48;

        UILabel *cLbl = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 352, 18)];
        cLbl.text = @"连招快捷球绑定 (8大花式 · 运行中再点即停):";
        cLbl.textColor = [UIColor lightGrayColor];
        cLbl.font = [UIFont systemFontOfSize:12];
        [self.contentScroll addSubview:cLbl]; y += 20;

        UISegmentedControl *combo = [[UISegmentedControl alloc] initWithItems:@[@"原地", @"拖尾", @"旋转", @"后仰", @"蛇手", @"三角", @"中吐", @"四合"]];
        combo.frame = CGRectMake(14, y, 352, 26);
        int idx = cfg.active_combo - 3;
        combo.selectedSegmentIndex = (idx >= 0 && idx <= 7) ? idx : 0;
        combo.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.12];
        if (@available(iOS 13.0, *)) combo.selectedSegmentTintColor = [UIColor systemPinkColor];
        [combo setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor], NSFontAttributeName: [UIFont systemFontOfSize:11]} forState:UIControlStateNormal];
        [combo setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor], NSFontAttributeName: [UIFont boldSystemFontOfSize:11]} forState:UIControlStateSelected];
        combo.tag = 302;
        [combo addTarget:self action:@selector(onSegChanged:) forControlEvents:UIControlEventValueChanged];
        [self.contentScroll addSubview:combo]; y += 34;

        [self addSwitchRow:@"显示 16分 快捷球" y:y on:cfg.show_fab_split16 tag:109]; y += 36;
        [self addSwitchRow:@"显示 花式连招 快捷球" y:y on:cfg.show_fab_combo tag:114]; y += 36;
    } else if (tab == 3) { // 去皮/美化（天枢同款分类皮肤列表 + 炫彩箭头 + 局内音效包）
        [self addSwitchRow:@"内存去皮 (开启立刻刷新场上球)" y:y on:cfg.skinless tag:110]; y += 36;
        [self addSwitchRow:@"仅对局去皮 (大厅保留原皮肤)" y:y on:cfg.skinless_in_match tag:121]; y += 36;
        [self addSwitchRow:@"开启本地实时皮肤美化" y:y on:cfg.skin_override tag:122]; y += 36;

        size_t catCount = skin_mod::get_catalog().size();
        NSString *pickerTitle = catCount > 0
            ? [NSString stringWithFormat:@"打开美化分类库 (皮肤/箭头/音效共 %zu 项)", catCount]
            : [NSString stringWithFormat:@"打开美化分类库 (点击载入皮肤/箭头/音效)"];
        [self addActionButton:pickerTitle frame:CGRectMake(14, y, 352, 34) bg:[UIColor systemTealColor] action:@selector(onOpenSkinPicker)]; y += 40;

        [self addActionButton:@"炫彩箭头" frame:CGRectMake(14,  y, 170, 28) bg:[[UIColor systemBlueColor] colorWithAlphaComponent:0.85] action:@selector(onOpenArrowPicker)];
        [self addActionButton:@"局内音效包" frame:CGRectMake(196, y, 170, 28) bg:[[UIColor systemPinkColor] colorWithAlphaComponent:0.85] action:@selector(onOpenAudioPicker)];
        y += 36;

        [self addActionButton:@"随机换肤" frame:CGRectMake(14,  y, 112, 30) bg:[UIColor systemPurpleColor] action:@selector(onRandomSkin)];
        [self addActionButton:@"手输ID"   frame:CGRectMake(134, y, 112, 30) bg:[UIColor systemIndigoColor] action:@selector(onPromptSkinID)];
        [self addActionButton:@"还原原皮" frame:CGRectMake(254, y, 112, 30) bg:[UIColor darkGrayColor] action:@selector(onRestoreSkin)];
        y += 38;
        [self addSwitchRow:@"解除语音禁言 (BanVoice=0)" y:y on:cfg.unban_voice tag:115]; y += 36;
    } else { // 系统/按钮布局（一键场景预设 + 透明度 + 震动 + 持久化）
        UILabel *pLbl = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 352, 16)];
        pLbl.text = @"一键战斗场景预设 (点击自动配齐全部参数):";
        pLbl.textColor = [UIColor systemTealColor];
        pLbl.font = [UIFont boldSystemFontOfSize:11.5];
        [self.contentScroll addSubview:pLbl]; y += 20;

        [self addActionButton:@"团战冲分" frame:CGRectMake(14,  y, 112, 28) bg:[UIColor systemOrangeColor] action:@selector(onPresetTeamRush)];
        [self addActionButton:@"无痕演戏" frame:CGRectMake(134, y, 112, 28) bg:[UIColor systemBlueColor] action:@selector(onPresetStealth)];
        [self addActionButton:@"主播隐身" frame:CGRectMake(254, y, 112, 28) bg:[UIColor systemPurpleColor] action:@selector(onPresetStreamer)];
        y += 36;

        [self addSliderRow:[NSString stringWithFormat:@"悬浮按钮大小: %.0f%% (拖动自动记位置)", cfg.fab_scale * 100.0f] y:y min:0.65f max:1.65f val:cfg.fab_scale tag:211]; y += 48;
        [self addSliderRow:[NSString stringWithFormat:@"悬浮按钮透明度: %.0f%% (越低越隐形)", cfg.fab_alpha * 100.0f] y:y min:0.25f max:1.00f val:cfg.fab_alpha tag:212]; y += 48;
        [self addSwitchRow:@"锁定悬浮按钮位置 (防激战误拖)" y:y on:cfg.fab_lock_pos tag:124]; y += 36;
        [self addSwitchRow:@"按键轻触震动反馈 (盲按手感)" y:y on:cfg.haptic_feedback tag:125]; y += 36;
        [self addSwitchRow:@"去强制更新 (云端伪装最新版本号)" y:y on:cfg.block_update tag:116]; y += 36;
        [self addSwitchRow:@"系统级防录屏隐身 (实时热切换)" y:y on:cfg.anti_record tag:111]; y += 36;
        [self addSwitchRow:@"仅对局显示快捷球 (大厅隐身)" y:y on:cfg.fab_match_only tag:123]; y += 36;

        UILabel *fpsLbl = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 352, 16)];
        fpsLbl.text = @"游戏原生帧率上限解锁 (最高 240Hz · 走游戏内 FPS 显示):";
        fpsLbl.textColor = [UIColor systemTealColor];
        fpsLbl.font = [UIFont boldSystemFontOfSize:11.5];
        [self.contentScroll addSubview:fpsLbl]; y += 20;

        UISegmentedControl *fpsSeg = [[UISegmentedControl alloc] initWithItems:@[@"原生", @"60", @"90", @"120", @"240"]];
        fpsSeg.frame = CGRectMake(14, y, 352, 26);
        int fIdx = 0;
        if (cfg.target_fps == 60) fIdx = 1;
        else if (cfg.target_fps == 90) fIdx = 2;
        else if (cfg.target_fps == 120) fIdx = 3;
        else if (cfg.target_fps >= 144) fIdx = 4;
        fpsSeg.selectedSegmentIndex = fIdx;
        fpsSeg.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.12];
        if (@available(iOS 13.0, *)) fpsSeg.selectedSegmentTintColor = [UIColor systemGreenColor];
        [fpsSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor]} forState:UIControlStateNormal];
        [fpsSeg setTitleTextAttributes:@{NSForegroundColorAttributeName: [UIColor whiteColor]} forState:UIControlStateSelected];
        fpsSeg.tag = 303;
        [fpsSeg addTarget:self action:@selector(onSegChanged:) forControlEvents:UIControlEventValueChanged];
        [self.contentScroll addSubview:fpsSeg]; y += 34;

        [self addSliderRow:[NSString stringWithFormat:@"时间流速: %.2fx", cfg.time_scale] y:y min:0.5f max:2.0f val:cfg.time_scale tag:206]; y += 48;

        [self addActionButton:@"重置按钮位置/大小" frame:CGRectMake(14, y, 170, 30) bg:[UIColor systemTealColor] action:@selector(onResetFabLayout)];
        [self addActionButton:@"恢复全部默认" frame:CGRectMake(196, y, 170, 30) bg:[UIColor darkGrayColor] action:@selector(onResetConfig)];
        y += 38;

        [self addActionButton:@"一键导出运行/崩溃日志 (Documents)" frame:CGRectMake(14, y, 352, 30) bg:[UIColor systemIndigoColor] action:@selector(onExportLog)];
        y += 38;

        self.diagLabel = [[UILabel alloc] initWithFrame:CGRectMake(14, y, 352, 62)];
        self.diagLabel.numberOfLines = 0;
        self.diagLabel.textColor = [UIColor lightGrayColor];
        self.diagLabel.font = [UIFont monospacedSystemFontOfSize:10.5 weight:UIFontWeightRegular];
        self.diagLabel.text = @"诊断信息加载中...";
        [self.contentScroll addSubview:self.diagLabel];
        y += 68;
    }
    self.contentScroll.contentSize = CGSizeMake(380, y + 10);
}

- (void)onMainTabChanged {
    bob_cfg::get().last_tab = (int)self.tabControl.selectedSegmentIndex;
    bob_cfg::save();
    [self rebuildTabContent];
}

- (void)onPresetTeamRush {
    auto &cfg = bob_cfg::get();
    cfg.view_enabled = true; cfg.desktop_view = false; cfg.view_scale = 1.45f; cfg.view_smooth = true;
    cfg.skinless = true; cfg.skinless_in_match = false;
    cfg.joy_boost = false; cfg.joy_curve_mode = 1; cfg.joy_sensitivity = 1.35f; cfg.joy_force_angle = 12.0f;
    cfg.spit_ms = 35; cfg.spit_jitter_ms = 4; cfg.show_fab_spit = true; cfg.show_fab_split16 = true; cfg.show_fab_combo = true;
    bob_cfg::save();
    [self updateFabVisibility:scene_ctrl::get_status().in_match];
    [self triggerHaptic:UIImpactFeedbackStyleMedium];
    [self showToast:@"已应用「团战冲分」方案 (1.45x+去皮+35ms吐球)"];
    [self rebuildTabContent];
}

- (void)onPresetStealth {
    auto &cfg = bob_cfg::get();
    cfg.view_enabled = true; cfg.desktop_view = false; cfg.view_scale = 1.35f; cfg.view_smooth = true;
    cfg.joy_boost = false; cfg.joy_curve_mode = 1; cfg.joy_sensitivity = 1.25f; cfg.joy_force_angle = 12.0f;
    cfg.spit_ms = 48; cfg.spit_jitter_ms = 6; cfg.fab_match_only = true; cfg.fab_alpha = 0.55f;
    bob_cfg::save();
    [self applyFabAlpha];
    [self updateFabVisibility:scene_ctrl::get_status().in_match];
    [self triggerHaptic:UIImpactFeedbackStyleMedium];
    [self showToast:@"已应用「无痕演戏」方案 (1.35x+随机抖动)"];
    [self rebuildTabContent];
}

- (void)onPresetStreamer {
    auto &cfg = bob_cfg::get();
    cfg.anti_record = true; cfg.fab_alpha = 0.30f; cfg.fab_lock_pos = true;
    bob_cfg::save();
    [self applyAntiRecordState:YES];
    [self applyFabAlpha];
    [self applyFabLockState];
    [self triggerHaptic:UIImpactFeedbackStyleMedium];
    [self showToast:@"已应用「主播隐身」方案 (防录屏+30%透明+锁定)"];
    [self rebuildTabContent];
}

- (void)onMainFabLongPress:(UILongPressGestureRecognizer *)gr {
    if (gr.state != UIGestureRecognizerStateBegan) return;
    auto &cfg = bob_cfg::get();
    cfg.desktop_view = !cfg.desktop_view;
    bob_cfg::save();
    [self triggerHaptic:UIImpactFeedbackStyleMedium];
    [self showToast:cfg.desktop_view ? @"全图侦查视野: 已开启" : @"全图侦查视野: 已切回常规"];
    if (!self.panelView.hidden && self.tabControl.selectedSegmentIndex == 0) {
        [self rebuildTabContent];
    }
}

- (void)onComboLongPress:(UILongPressGestureRecognizer *)gr {
    if (gr.state != UIGestureRecognizerStateBegan) return;
    auto &cfg = bob_cfg::get();
    int next = cfg.active_combo + 1;
    if (next < 3 || next > 10) next = 3;
    cfg.active_combo = next;
    bob_cfg::save();
    [self refreshComboFabTitle];
    [self triggerHaptic:UIImpactFeedbackStyleMedium];
    NSString *nm = [NSString stringWithUTF8String:split_macro::macro_name(static_cast<split_macro::MacroType>(next))];
    [self showToast:[NSString stringWithFormat:@"连招已切换: %@合球", nm]];
}

- (void)onFovPreset:(UIButton *)btn {
    static const float kPresets[4] = { 1.35f, 1.65f, 2.00f, 2.40f };
    NSInteger idx = btn.tag - 400;
    if (idx < 0 || idx > 3) return;
    auto &cfg = bob_cfg::get();
    cfg.view_scale = kPresets[idx];
    cfg.view_enabled = true;
    cfg.desktop_view = false;
    bob_cfg::save();
    [self rebuildTabContent];
}

// ============================================================================
// 天枢同款：皮肤分类列表 + 搜索 + 点击实时换肤
// ============================================================================
- (void)ensureSkinPickerBuilt {
    if (self.skinPickerView) return;
    _selectedSkinCat = -1;
    CGRect f = CGRectMake(0, 36, self.panelView.bounds.size.width, self.panelView.bounds.size.height - 60);
    self.skinPickerView = [[UIView alloc] initWithFrame:f];
    self.skinPickerView.backgroundColor = [[UIColor colorWithRed:0.08 green:0.09 blue:0.12 alpha:0.96] copy];
    self.skinPickerView.hidden = YES;

    UIButton *backBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    backBtn.frame = CGRectMake(8, 6, 52, 28);
    backBtn.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.14];
    backBtn.layer.cornerRadius = 6;
    backBtn.titleLabel.font = [UIFont boldSystemFontOfSize:12];
    [backBtn setTitle:@"← 返回" forState:UIControlStateNormal];
    [backBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [backBtn addTarget:self action:@selector(onCloseSkinPicker) forControlEvents:UIControlEventTouchUpInside];
    [self.skinPickerView addSubview:backBtn];

    self.skinSearchField = [[UITextField alloc] initWithFrame:CGRectMake(66, 6, 198, 28)];
    self.skinSearchField.backgroundColor = [[UIColor whiteColor] colorWithAlphaComponent:0.12];
    self.skinSearchField.textColor = [UIColor whiteColor];
    self.skinSearchField.font = [UIFont systemFontOfSize:12];
    self.skinSearchField.layer.cornerRadius = 6;
    self.skinSearchField.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 8, 28)];
    self.skinSearchField.leftViewMode = UITextFieldViewModeAlways;
    self.skinSearchField.clearButtonMode = UITextFieldViewModeWhileEditing;
    self.skinSearchField.returnKeyType = UIReturnKeyDone;
    self.skinSearchField.delegate = self;
    self.skinSearchField.attributedPlaceholder = [[NSAttributedString alloc] initWithString:@"搜索皮肤名或 ID..."
                                                                                attributes:@{NSForegroundColorAttributeName: [UIColor lightGrayColor]}];
    [self.skinSearchField addTarget:self action:@selector(onSkinSearchChanged) forControlEvents:UIControlEventEditingChanged];
    [self.skinPickerView addSubview:self.skinSearchField];

    UIButton *rndBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    rndBtn.frame = CGRectMake(270, 6, 48, 28);
    rndBtn.backgroundColor = [UIColor systemPurpleColor];
    rndBtn.layer.cornerRadius = 6;
    rndBtn.titleLabel.font = [UIFont boldSystemFontOfSize:12];
    [rndBtn setTitle:@"随机" forState:UIControlStateNormal];
    [rndBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [rndBtn addTarget:self action:@selector(onRandomSkin) forControlEvents:UIControlEventTouchUpInside];
    [self.skinPickerView addSubview:rndBtn];

    UIButton *refBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    refBtn.frame = CGRectMake(324, 6, 48, 28);
    refBtn.backgroundColor = [UIColor systemTealColor];
    refBtn.layer.cornerRadius = 6;
    refBtn.titleLabel.font = [UIFont boldSystemFontOfSize:12];
    [refBtn setTitle:@"刷新" forState:UIControlStateNormal];
    [refBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    [refBtn addTarget:self action:@selector(onRefreshSkinCatalog) forControlEvents:UIControlEventTouchUpInside];
    [self.skinPickerView addSubview:refBtn];

    self.skinCatScroll = [[UIScrollView alloc] initWithFrame:CGRectMake(8, 38, f.size.width - 16, 28)];
    self.skinCatScroll.showsHorizontalScrollIndicator = NO;
    [self.skinPickerView addSubview:self.skinCatScroll];

    self.skinCountLabel = [[UILabel alloc] initWithFrame:CGRectMake(10, 68, f.size.width - 20, 16)];
    self.skinCountLabel.textColor = [UIColor systemTealColor];
    self.skinCountLabel.font = [UIFont systemFontOfSize:11];
    [self.skinPickerView addSubview:self.skinCountLabel];

    self.skinTableView = [[UITableView alloc] initWithFrame:CGRectMake(6, 86, f.size.width - 12, f.size.height - 90) style:UITableViewStylePlain];
    self.skinTableView.backgroundColor = [UIColor clearColor];
    self.skinTableView.separatorColor = [[UIColor whiteColor] colorWithAlphaComponent:0.12];
    self.skinTableView.rowHeight = 34;
    self.skinTableView.dataSource = self;
    self.skinTableView.delegate = self;
    [self.skinPickerView addSubview:self.skinTableView];

    [self.panelView addSubview:self.skinPickerView];
}

- (void)rebuildSkinCategoryChips {
    for (UIView *v in self.skinCatScroll.subviews) [v removeFromSuperview];
    std::vector<int> cats = skin_mod::get_categories();
    __block CGFloat x = 0;

    auto addChip = ^(NSString *title, int catVal) {
        BOOL sel = (_selectedSkinCat == catVal);
        UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
        CGFloat w = MAX(46.0, title.length * 13.0 + 18.0);
        b.frame = CGRectMake(x, 1, w, 24);
        b.layer.cornerRadius = 12;
        b.backgroundColor = sel ? [UIColor systemTealColor] : [[UIColor whiteColor] colorWithAlphaComponent:0.14];
        b.titleLabel.font = [UIFont boldSystemFontOfSize:11.5];
        [b setTitle:title forState:UIControlStateNormal];
        [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        b.tag = 5000 + catVal;
        [b addTarget:self action:@selector(onSelectSkinCategory:) forControlEvents:UIControlEventTouchUpInside];
        [self.skinCatScroll addSubview:b];
        x += w + 6.0;
    };

    addChip(@"全部", -1);
    addChip(@"★收藏", -2);
    for (int c : cats) {
        std::string cname = skin_mod::category_name(c);
        addChip([NSString stringWithUTF8String:cname.c_str()], c);
    }
    self.skinCatScroll.contentSize = CGSizeMake(x + 4, 26);
}

- (void)reloadFilteredSkins {
    _filteredSkins.clear();
    const auto &all = skin_mod::get_catalog();
    NSString *q = self.skinSearchField.text ? [self.skinSearchField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]].lowercaseString : @"";
    std::string qstr = q.length > 0 ? std::string(q.UTF8String) : std::string();

    for (const auto &e : all) {
        if (_selectedSkinCat == -2) {
            if (!skin_mod::is_favorite(e.id)) continue;
        } else if (_selectedSkinCat >= 0 && e.equip_type != _selectedSkinCat) {
            continue;
        }
        if (!qstr.empty()) {
            std::string idStr = std::to_string(e.id);
            NSString *nLow = [NSString stringWithUTF8String:e.name.c_str()].lowercaseString;
            bool matchName = (nLow && [nLow containsString:q]);
            bool matchId   = (idStr.find(qstr) != std::string::npos);
            if (!matchName && !matchId) continue;
        }
        _filteredSkins.push_back(e);
    }
    if (all.empty()) {
        self.skinCountLabel.text = @"未载入到皮肤表，请进入游戏大厅/对局后点右上角「刷新」";
    } else {
        const auto &cfg = bob_cfg::get();
        self.skinCountLabel.text = [NSString stringWithFormat:@"匹配 %zu 项 · 皮肤:%d | 音效:%d | 箭头:%s",
                                    _filteredSkins.size(), cfg.custom_icon_id, cfg.custom_audio_id,
                                    cfg.custom_arrow_fx.empty() ? "无" : "已选"];
    }
    [self.skinTableView reloadData];
}

- (void)onOpenSkinPicker {
    [self ensureSkinPickerBuilt];
    if (skin_mod::get_catalog().size() <= 300) {
        skin_mod::refresh_catalog();
    }
    _selectedSkinCat = -1;
    [self rebuildSkinCategoryChips];
    [self reloadFilteredSkins];
    self.skinPickerView.hidden = NO;
    [self.panelView bringSubviewToFront:self.skinPickerView];
}

- (void)onOpenArrowPicker {
    [self ensureSkinPickerBuilt];
    if (skin_mod::get_catalog().empty()) skin_mod::refresh_catalog();
    _selectedSkinCat = 901;
    [self rebuildSkinCategoryChips];
    [self reloadFilteredSkins];
    self.skinPickerView.hidden = NO;
    [self.panelView bringSubviewToFront:self.skinPickerView];
}

- (void)onOpenAudioPicker {
    [self ensureSkinPickerBuilt];
    if (skin_mod::get_catalog().empty()) skin_mod::refresh_catalog();
    _selectedSkinCat = 123;
    [self rebuildSkinCategoryChips];
    [self reloadFilteredSkins];
    self.skinPickerView.hidden = NO;
    [self.panelView bringSubviewToFront:self.skinPickerView];
}

- (void)onCloseSkinPicker {
    [self.skinSearchField resignFirstResponder];
    self.skinPickerView.hidden = YES;
    [self rebuildTabContent];
}

- (void)onRefreshSkinCatalog {
    [self.skinSearchField resignFirstResponder];
    skin_mod::refresh_catalog();
    [self rebuildSkinCategoryChips];
    [self reloadFilteredSkins];
}

- (void)onSelectSkinCategory:(UIButton *)btn {
    _selectedSkinCat = (int)(btn.tag - 5000);
    [self rebuildSkinCategoryChips];
    [self reloadFilteredSkins];
}

- (void)onSkinSearchChanged {
    [self reloadFilteredSkins];
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    return YES;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return (NSInteger)_filteredSkins.size();
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *cid = @"BobSkinCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cid];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:cid];
        cell.backgroundColor = [UIColor clearColor];
        cell.textLabel.font = [UIFont systemFontOfSize:12.5];
        cell.detailTextLabel.font = [UIFont systemFontOfSize:11];
        cell.selectionStyle = UITableViewCellSelectionStyleGray;
        UIButton *star = [UIButton buttonWithType:UIButtonTypeSystem];
        star.frame = CGRectMake(0, 0, 30, 30);
        star.titleLabel.font = [UIFont systemFontOfSize:16];
        [star addTarget:self action:@selector(onToggleFavSkin:) forControlEvents:UIControlEventTouchUpInside];
        cell.accessoryView = star;
    }
    size_t idx = (size_t)indexPath.row;
    if (idx < _filteredSkins.size()) {
        const auto &e = _filteredSkins[idx];
        const auto &cfg = bob_cfg::get();
        BOOL active = NO;
        if (cfg.skin_override) {
            if (e.equip_type == 123)      active = (e.aux_int > 0 && cfg.custom_audio_id == e.aux_int);
            else if (e.equip_type == 901) active = (!e.aux_str.empty() && cfg.custom_arrow_fx == e.aux_str);
            else                          active = (cfg.custom_icon_id == e.id);
        }
        NSString *nm = [NSString stringWithUTF8String:e.name.c_str()] ?: @"未知皮肤";
        std::string cn = skin_mod::category_name(e.equip_type);
        cell.textLabel.text = [NSString stringWithFormat:@"%@[%d] %@", active ? @"✓ " : @"", e.id, nm];
        cell.textLabel.textColor = active ? [UIColor systemGreenColor] : [UIColor whiteColor];
        cell.detailTextLabel.text = [NSString stringWithUTF8String:cn.c_str()];
        cell.detailTextLabel.textColor = active ? [UIColor systemTealColor] : [UIColor lightGrayColor];

        BOOL fav = skin_mod::is_favorite(e.id);
        UIButton *star = (UIButton *)cell.accessoryView;
        if ([star isKindOfClass:[UIButton class]]) {
            star.tag = e.id;
            [star setTitle:fav ? @"★" : @"☆" forState:UIControlStateNormal];
            [star setTitleColor:fav ? [UIColor systemYellowColor] : [UIColor grayColor] forState:UIControlStateNormal];
        }
    }
    return cell;
}

- (void)onToggleFavSkin:(UIButton *)btn {
    int sid = (int)btn.tag;
    skin_mod::toggle_favorite(sid);
    [self triggerHaptic:UIImpactFeedbackStyleLight];
    [self reloadFilteredSkins];
}

- (void)onRandomSkin {
    skin_mod::SkinEntry picked;
    int filter = (self.skinPickerView && !self.skinPickerView.hidden) ? _selectedSkinCat : -1;
    if (skin_mod::pick_random_skin(filter, &picked)) {
        [self triggerHaptic:UIImpactFeedbackStyleMedium];
        NSString *nm = [NSString stringWithUTF8String:picked.name.c_str()] ?: @"未知";
        [self showToast:[NSString stringWithFormat:@"已随机换装: [%d] %@", picked.id, nm]];
        if (self.skinPickerView && !self.skinPickerView.hidden) {
            [self reloadFilteredSkins];
        } else {
            [self rebuildTabContent];
        }
    } else {
        [self showToast:@"皮肤库尚未载入，请进大厅/对局后重试"];
    }
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    [self.skinSearchField resignFirstResponder];
    size_t idx = (size_t)indexPath.row;
    if (idx < _filteredSkins.size()) {
        const auto &e = _filteredSkins[idx];
        skin_mod::select_skin(e.id, e.equip_type);
        [self triggerHaptic:UIImpactFeedbackStyleMedium];
        NSString *nm = [NSString stringWithUTF8String:e.name.c_str()] ?: @"皮肤";
        [self showToast:[NSString stringWithFormat:@"已换装: %@", nm]];
        [self reloadFilteredSkins];
    }
}

- (void)onSegChanged:(UISegmentedControl *)seg {
    auto &cfg = bob_cfg::get();
    if (seg.tag == 301) {
        cfg.joy_curve_mode = (int)seg.selectedSegmentIndex;
    } else if (seg.tag == 302) {
        cfg.active_combo = (int)seg.selectedSegmentIndex + 3;
        [self refreshComboFabTitle];
    } else if (seg.tag == 303) {
        static const int kFpsOpts[5] = { 0, 60, 90, 120, 240 };
        NSInteger idx = seg.selectedSegmentIndex;
        if (idx >= 0 && idx < 5) {
            cfg.target_fps = kFpsOpts[idx];
            [self applyDisplayLinkFps];
            NSString *msg = cfg.target_fps > 0
                ? [NSString stringWithFormat:@"游戏原生帧率上限已解锁至 %dHz", cfg.target_fps]
                : @"已恢复游戏原生默认帧率";
            [self showToast:msg];
        }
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
        case 109: cfg.show_fab_split16 = sw.isOn; break;
        case 110: cfg.skinless = sw.isOn; break;
        case 111: cfg.anti_record = sw.isOn; [self applyAntiRecordState:sw.isOn]; break;
        case 113: cfg.joy_hud = sw.isOn; break;
        case 114: cfg.show_fab_combo = sw.isOn; break;
        case 115: cfg.unban_voice = sw.isOn; break;
        case 116: cfg.block_update = sw.isOn; compat_guard::set_block_update(sw.isOn); break;
        case 118: cfg.name_rank = sw.isOn; break;
        case 120: cfg.view_smooth = sw.isOn; break;
        case 121: cfg.skinless_in_match = sw.isOn; break;
        case 122: cfg.skin_override = sw.isOn; break;
        case 123: cfg.fab_match_only = sw.isOn; break;
        case 124: cfg.fab_lock_pos = sw.isOn; [self applyFabLockState]; break;
        case 125: cfg.haptic_feedback = sw.isOn; break;
        case 126: cfg.spit_tap_burst = sw.isOn; break;
    }
    [self triggerHaptic:UIImpactFeedbackStyleLight];
    [self updateFabVisibility:scene_ctrl::get_status().in_match];
    bob_cfg::save();
}

- (void)onSliderChanged:(UISlider *)sl {
    auto &cfg = bob_cfg::get();
    UILabel *lbl = (UILabel *)[self.contentScroll viewWithTag:sl.tag + 1000];
    switch (sl.tag) {
        case 201:
            cfg.view_scale = sl.value;
            if (cfg.desktop_view) {
                cfg.desktop_view = false;
                UISwitch *dsw = (UISwitch *)[self.contentScroll viewWithTag:102];
                if ([dsw isKindOfClass:[UISwitch class]]) dsw.on = NO;
            }
            if (!cfg.view_enabled && sl.value > 1.02f) {
                cfg.view_enabled = true;
                UISwitch *sw = (UISwitch *)[self.contentScroll viewWithTag:101];
                if ([sw isKindOfClass:[UISwitch class]]) sw.on = YES;
            }
            lbl.text = [NSString stringWithFormat:@"视野倍率: %.2fx (1.00~2.50x)", sl.value];
            break;
        case 202:
            cfg.desktop_scale = sl.value;
            if (!cfg.desktop_view && sl.value > 1.25f) {
                cfg.desktop_view = true;
                UISwitch *sw = (UISwitch *)[self.contentScroll viewWithTag:102];
                if ([sw isKindOfClass:[UISwitch class]]) sw.on = YES;
            }
            lbl.text = [NSString stringWithFormat:@"满屏视野倍率: %.2fx (1.20~2.50x)", sl.value];
            break;
        case 203: cfg.spit_ms = (int)sl.value; lbl.text = [NSString stringWithFormat:@"吐球间隔: %d ms (越小越快 · 12~150ms)", cfg.spit_ms]; break;
        case 204: cfg.joy_sensitivity = sl.value; lbl.text = [NSString stringWithFormat:@"摇杆灵敏度: %.2fx", sl.value]; break;
        case 205: cfg.split16_ms = (int)sl.value; lbl.text = [NSString stringWithFormat:@"16分/合球间隔: %d ms", cfg.split16_ms]; break;
        case 206: cfg.time_scale = sl.value; lbl.text = [NSString stringWithFormat:@"时间流速: %.2fx", sl.value]; break;
        case 208: cfg.name_size = sl.value; lbl.text = [NSString stringWithFormat:@"大视野名字同步放大: %.2fx", sl.value]; break;
        case 209: cfg.spit_jitter_ms = (int)sl.value; lbl.text = [NSString stringWithFormat:@"防风控微抖动: ±%d ms (防周期检测)", cfg.spit_jitter_ms]; break;
        case 210: cfg.joy_force_angle = sl.value; lbl.text = [NSString stringWithFormat:@"急转弯强发包阈值: %.0f°", sl.value]; break;
        case 211:
            cfg.fab_scale = sl.value;
            lbl.text = [NSString stringWithFormat:@"悬浮按钮大小: %.0f%% (拖动自动记位置)", sl.value * 100.0f];
            [self applyAllFabGeometry:self.uiHostView.bounds.size];
            break;
        case 212:
            cfg.fab_alpha = sl.value;
            lbl.text = [NSString stringWithFormat:@"悬浮按钮透明度: %.0f%% (越低越隐形)", sl.value * 100.0f];
            [self applyFabAlpha];
            break;
    }
}

- (void)onSliderSave {
    bob_cfg::save();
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

- (void)onExportLog {
    const auto& cfg = bob_cfg::get();
    auto st = scene_ctrl::get_status();
    bob_log::logf("[EXPORT-SNAP] in_match=%d pid=%u il2cpp=%d cam=%d core=%d spit=%d skin=%d orig_div=%.2f cur_div=%.2f",
                  st.in_match ? 1 : 0, st.self_pid, st.il2cpp_ready ? 1 : 0, st.camera_ready ? 1 : 0,
                  st.core_ready ? 1 : 0, st.spit_cmd_ready ? 1 : 0, st.skin_ready ? 1 : 0,
                  st.orig_view_div, st.cur_view_div);
    bob_log::logf("[EXPORT-CFG] view=%d(%.2f) desk=%d(%.2f) spit=%d(%dms/jit=%d) sent=%u mode=%s mgr=%d skinless=%d blkUpd=%d fps=%d ts=%.2f",
                  cfg.view_enabled ? 1 : 0, cfg.view_scale, cfg.desktop_view ? 1 : 0, cfg.desktop_scale,
                  cfg.spit_enabled ? 1 : 0, cfg.spit_ms, cfg.spit_jitter_ms, st.spit_sent,
                  st.spit_mode ? st.spit_mode : "-", st.spit_cd_cnt,
                  cfg.skinless ? 1 : 0, cfg.block_update ? 1 : 0, cfg.target_fps, cfg.time_scale);
#if ENABLE_SDK_DIAG
    compat_guard::dump_diag_summary();
#endif
    bob_log::dump_image_table();
    bob_log::dump_open_fds();
    bob_log::dump_ui_snapshot();
    bob_log::flush_sync();

    NSString *path = bob_log_path_ns();
    if (!path.length || !self.overlayWindow.rootViewController) {
        [self showToast:@"日志路径未就绪"];
        return;
    }
    NSMutableArray *items = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    if ([fm fileExistsAtPath:path]) {
        [items addObject:[NSURL fileURLWithPath:path]];
    }
    NSString *rotPath = [path stringByAppendingString:@".1"];
    if ([fm fileExistsAtPath:rotPath]) {
        [items addObject:[NSURL fileURLWithPath:rotPath]];
    }
    if (items.count == 0) {
        [self showToast:@"暂无可导出日志"];
        return;
    }
    UIActivityViewController *avc = [[UIActivityViewController alloc] initWithActivityItems:items applicationActivities:nil];
    if (avc.popoverPresentationController) {
        avc.popoverPresentationController.sourceView = self.panelView;
        avc.popoverPresentationController.sourceRect = CGRectMake(self.panelView.bounds.size.width * 0.5, self.panelView.bounds.size.height * 0.5, 1, 1);
    }
    [self.overlayWindow.rootViewController presentViewController:avc animated:YES completion:nil];
}

- (void)onResetFabLayout {
    auto &cfg = bob_cfg::get();
    cfg.fab_scale = 1.00f;
    cfg.fab_alpha = 0.78f;
    cfg.fab_lock_pos = false;
    cfg.fab_main_rx = cfg.fab_main_ry = -1.0f;
    cfg.fab_spit_rx = cfg.fab_spit_ry = -1.0f;
    cfg.fab_split16_rx = cfg.fab_split16_ry = -1.0f;
    cfg.fab_combo_rx = cfg.fab_combo_ry = -1.0f;
    bob_cfg::save();
    [self applyFabLockState];
    [self applyFabAlpha];
    [self applyAllFabGeometry:self.uiHostView.bounds.size];
    [self showToast:@"悬浮按钮位置与大小已重置"];
    [self rebuildTabContent];
}

- (void)onResetConfig {
    bob_cfg::reset_defaults();
    compat_guard::set_block_update(bob_cfg::get().block_update);
    [self applyAntiRecordState:NO];
    [self applyDisplayLinkFps];
    [self refreshComboFabTitle];
    [self applyFabLockState];
    [self applyFabAlpha];
    [self applyAllFabGeometry:self.uiHostView.bounds.size];
    [self updateFabVisibility:scene_ctrl::get_status().in_match];
    [self showToast:@"全部设置已恢复默认"];
    [self rebuildTabContent];
}

- (void)onRestoreSkin {
    skin_mod::restore_default();
    bob_cfg::get().skinless = false;
    bob_cfg::get().skin_override = false;
    bob_cfg::get().custom_audio_id = 0;
    bob_cfg::get().custom_arrow_fx = "";
    bob_cfg::save();
    [self rebuildTabContent];
}

- (void)releaseKeyWindowToHostIfNeeded {
    if (!self.overlayWindow) return;
    self.overlayWindow.allowKeyWindow = NO;
    if (!self.overlayWindow.isKeyWindow) return;
    UIWindowScene *scene = self.overlayWindow.windowScene;
    NSArray<UIWindow *> *wins = scene ? scene.windows : UIApplication.sharedApplication.windows;
    UIWindow *bestHost = nil;
    for (UIWindow *w in wins) {
        if (!w || w == self.overlayWindow || w.hidden || compat_guard::is_hidden_window(w)) continue;
        if (!bestHost || w.windowLevel < bestHost.windowLevel) {
            bestHost = w;
        }
    }
    if (bestHost) {
        [bestHost makeKeyWindow];
    }
}

- (void)togglePanel {
    if (!self.panelView.hidden) {
        [self.skinSearchField resignFirstResponder];
        self.panelView.hidden = YES;
        [self releaseKeyWindowToHostIfNeeded];
        return;
    }
    self.overlayWindow.allowKeyWindow = YES;
    // 每次打开弹窗时按当前可见安全区重新居中夹取，避免被灵动岛/边缘裁切导致关不掉
    UIView *sup = self.panelView.superview;
    if (sup && sup.bounds.size.width > 100 && sup.bounds.size.height > 100) {
        CGSize sz = sup.bounds.size;
        CGFloat pw = MIN(380.0, sz.width - 24.0);
        CGFloat ph = MIN(316.0, sz.height - 20.0);
        self.panelView.frame = CGRectMake((sz.width - pw) * 0.5, (sz.height - ph) * 0.5, pw, ph);
    }
    self.panelView.hidden = NO;
}
- (void)onSpitDown {
    _spitDownMs = monotonic_ms();
    _spitDragged = NO;
    scene_ctrl::set_spit_holding(true);
    self.spitFab.backgroundColor = [[UIColor systemOrangeColor] colorWithAlphaComponent:0.82];
    self.spitFab.transform = CGAffineTransformMakeScale(0.92, 0.92);
}
- (void)onSpitUp {
    uint64_t held = (_spitDownMs > 0) ? (monotonic_ms() - _spitDownMs) : 999;
    scene_ctrl::set_spit_holding(false);
    if (bob_cfg::get().spit_tap_burst && !_spitDragged && held < 150) {
        scene_ctrl::fire_spit_burst(3);
    }
    _spitDragged = NO;
    self.spitFab.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.76];
    self.spitFab.transform = CGAffineTransformIdentity;
}
- (void)onSpitCancel {
    _spitDragged = YES;
    scene_ctrl::set_spit_holding(false);
    self.spitFab.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.76];
    self.spitFab.transform = CGAffineTransformIdentity;
}
- (void)onTriggerSplit16 {
    if (scene_ctrl::is_macro_active()) {
        scene_ctrl::cancel_active_macro();
        [self showToast:@"已中断当前连招"];
        return;
    }
    scene_ctrl::trigger_macro((int)split_macro::MacroType::Split16);
}
- (void)onTriggerActiveCombo {
    if (scene_ctrl::is_macro_active()) {
        scene_ctrl::cancel_active_macro();
        [self showToast:@"已中断当前连招"];
        return;
    }
    scene_ctrl::trigger_macro(bob_cfg::get().active_combo);
}

- (void)handleDrag:(UIPanGestureRecognizer *)gr {
    auto &cfg = bob_cfg::get();
    if (cfg.fab_lock_pos) return;
    UIView *v = gr.view;
    UIView *sup = v.superview;
    if (!v || !sup || sup.bounds.size.width < 100 || sup.bounds.size.height < 100) return;

    if (v == self.spitFab && gr.state == UIGestureRecognizerStateBegan) {
        _spitDragged = YES;
        scene_ctrl::set_spit_holding(false);
        self.spitFab.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.76];
        self.spitFab.transform = CGAffineTransformIdentity;
    }

    CGPoint t = [gr translationInView:sup];
    CGFloat halfW = v.bounds.size.width / 2.0;
    CGFloat halfH = v.bounds.size.height / 2.0;
    CGFloat nx = clampf_ui(v.center.x + t.x, halfW + 6.0, sup.bounds.size.width - halfW - 6.0);
    CGFloat ny = clampf_ui(v.center.y + t.y, halfH + 6.0, sup.bounds.size.height - halfH - 6.0);
    v.center = CGPointMake(nx, ny);
    [gr setTranslation:CGPointZero inView:sup];

    if (gr.state == UIGestureRecognizerStateEnded || gr.state == UIGestureRecognizerStateCancelled) {
        float rx = (float)(nx / sup.bounds.size.width);
        float ry = (float)(ny / sup.bounds.size.height);
        switch (v.tag) {
            case 901: cfg.fab_main_rx    = rx; cfg.fab_main_ry    = ry; break;
            case 902: cfg.fab_spit_rx    = rx; cfg.fab_spit_ry    = ry; break;
            case 903: cfg.fab_split16_rx = rx; cfg.fab_split16_ry = ry; break;
            case 904: cfg.fab_combo_rx   = rx; cfg.fab_combo_ry   = ry; break;
        }
        bob_cfg::save();
    }
}

- (void)handlePanelDrag:(UIPanGestureRecognizer *)gr {
    UIView *sup = self.panelView.superview;
    if (!sup) return;
    CGPoint t = [gr translationInView:sup];
    CGFloat halfW = self.panelView.bounds.size.width / 2.0;
    CGFloat halfH = self.panelView.bounds.size.height / 2.0;
    CGFloat nx = clampf_ui(self.panelView.center.x + t.x, halfW, sup.bounds.size.width - halfW);
    CGFloat ny = clampf_ui(self.panelView.center.y + t.y, halfH, sup.bounds.size.height - halfH);
    self.panelView.center = CGPointMake(nx, ny);
    [gr setTranslation:CGPointZero inView:sup];
}

@end

__attribute__((constructor))
static void bob_plugin_entry(void) {
    bob_log::install_crash_handlers();
#if ENABLE_FULL_LOG
    bob_log::install_full_capture();
#endif
    bob_log::logf("bob_plugin v3.8 Pro loaded | log=%s", bob_log::log_path());
    bob_cfg::load();
    compat_guard::set_block_update(bob_cfg::get().block_update);
    compat_guard::install_sdk_guards();
    compat_guard::start_early_sdk_guard_poll();
    cloud_upd::load_cached();
    cloud_upd::fetch_async(kCloudManifestURL);

    [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationWillResignActiveNotification
                                                    object:nil
                                                     queue:[NSOperationQueue mainQueue]
                                                usingBlock:^(NSNotification * _Nonnull note) {
        scene_ctrl::on_app_background();
    }];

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
