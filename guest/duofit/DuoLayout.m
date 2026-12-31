// SPDX-License-Identifier: GPL-3.0-or-later
#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// SpringBoardHome layout adapter for iPhone Duo (D77, screenType 32) on shorter unfolded
// foldables (e.g. Galaxy Z Fold6 2007x2334 = 669x778 pt).
// Keeps Duo's native 2-page side-by-side (4+4) layout, native 4x6 icon model (drag-and-drop,
// Today View, and page control all untouched and 100% native), and scales D77's icon and
// widget dimensions (~80%) to fit cleanly inside 778 pt beside a compact 1x4 vertical Dock.
// Supports live tuning via /private/var/idroid/duo-layout.conf without rebuilding the APK.

static const NSUInteger kDuoInnerScreenType = 32;  // iPhone XX (D77)
static const CGFloat kNativeInnerLongPt = 951.0;

typedef struct {
  CGSize size;
  CGFloat scale;
  CGFloat continuousCornerRadius;
} DuoIconImageInfo;

typedef struct {
  double iconScale;
  double widgetScale;
  double smallWScale;
  double dockScale;
  double ltop, lleft, lbottom, lright;
  double ttop, tleft, tbottom, tright;
  double ptop, pleft, pbottom, pright;
  double pdockBgLeft, pdockBgBottom;
  int dockCols;
  int dockRows;
  double dockTop, dockLeft, dockBottom, dockRight;
  double dockWidth;
  double dockBgTop, dockBgLeft, dockBgBottom, dockBgRight;
  double dockListTop, dockListLeft, dockListBottom, dockListRight;
  double dockListH;
  double dockRadius;
  double clipRight;
} DuoLayoutConf;

static DuoLayoutConf gConf = {
  .iconScale = 0.86,
  .widgetScale = 0.86,
  .smallWScale = 0.97,
  .dockScale = 0.80,
  .ltop = 84.0,
  .lleft = 60.0,
  .lbottom = 108.0,
  .lright = -24.0,
  .ttop = 84.0,
  .tleft = 26.0,
  .tbottom = 132.0,
  .tright = 26.0,
  .ptop = 135.0,
  .pleft = 148.0,
  .pbottom = 260.0,
  .pright = 148.0,
  .pdockBgLeft = 178.0,
  .pdockBgBottom = 8.0,
  .dockCols = 1,
  .dockRows = 4,
  .dockTop = 10.0,
  .dockLeft = 8.0,
  .dockBottom = 10.0,
  .dockRight = 8.0,
  .dockWidth = 84.0,
  .dockBgTop = 0.0,
  .dockBgLeft = 152.0,
  .dockBgBottom = 16.0,
  .dockBgRight = 245.0,
  .dockListTop = 0.0,
  .dockListLeft = 0.0,
  .dockListBottom = 16.0,
  .dockListRight = 0.0,
  .dockListH = 272.0,
  .dockRadius = 24.0,
  .clipRight = 90.0,
};

static IMP gOrigLayoutForLocation = NULL;
static IMP gOrigGridInfoForClassOrient = NULL;
static IMP gOrigGridInfoForClass = NULL;
static IMP gOrigRootLayoutSubviews = NULL;
static IMP gOrigFolderScrollDidScroll = NULL;
static IMP gOrigDockViewLayoutSubviews = NULL;
static IMP gOrigDockListLayoutSubviews = NULL;
static IMP gOrigBackdropLayoutSubviews = NULL;
static IMP gOrigLibSearchLayout = NULL;
static IMP gOrigLibSearchSetActiveAnim = NULL;
static IMP gOrigLibSearchSetActive = NULL;
static IMP gOrigLibSearchCancel = NULL;
static IMP gOrigSearchFieldBecome = NULL;
static IMP gOrigSearchFieldResign = NULL;
static IMP gOrigSearchBarSetFrame = NULL;
static IMP gOrigSearchBarSetBounds = NULL;
static IMP gOrigSearchBarSetCenter = NULL;
static IMP gOrigStatusBarLayoutSubviews = NULL;
static IMP gOrigClassicModeFromSupportedTypes = NULL;
static IMP gOrigAppSupportsVerticalBars = NULL;
static IMP gOrigSetSysProvidesVBars = NULL;
static IMP gOrigSetBarPosResolver = NULL;
static BOOL gLibSearchActive = NO;
static CFTimeInterval gLastSearchActivateTime = 0.0;
static const void *kAdjustedKey = &kAdjustedKey;
static const void *kWidgetLoggedKey = &kWidgetLoggedKey;
static const void *kScrollMaskKey = &kScrollMaskKey;

static void duoLog(NSString *line) {
  static FILE *fp = NULL;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    fp = fopen("/private/var/idroid/duo-layout.log", "a");
  });
  if (!fp) return;
  fprintf(fp, "%s\n", line.UTF8String);
  fflush(fp);
}

static void loadConf(void) {
  FILE *fp = fopen("/private/var/idroid/duo-layout.conf", "r");
  if (!fp) return;
  char line[256];
  while (fgets(line, sizeof(line), fp)) {
    char key[64];
    double val = 0;
    if (sscanf(line, " %63[^= \t] = %lf", key, &val) != 2) continue;
    if (strcmp(key, "icon_scale") == 0) gConf.iconScale = val;
    else if (strcmp(key, "widget_scale") == 0) gConf.widgetScale = val;
    else if (strcmp(key, "small_w_scale") == 0) gConf.smallWScale = val;
    else if (strcmp(key, "dock_scale") == 0) gConf.dockScale = val;
    else if (strcmp(key, "ltop") == 0) gConf.ltop = val;
    else if (strcmp(key, "lleft") == 0) gConf.lleft = val;
    else if (strcmp(key, "lbottom") == 0) gConf.lbottom = val;
    else if (strcmp(key, "lright") == 0) gConf.lright = val;
    else if (strcmp(key, "ttop") == 0) gConf.ttop = val;
    else if (strcmp(key, "tleft") == 0) gConf.tleft = val;
    else if (strcmp(key, "tbottom") == 0) gConf.tbottom = val;
    else if (strcmp(key, "tright") == 0) gConf.tright = val;
    else if (strcmp(key, "ptop") == 0) gConf.ptop = val;
    else if (strcmp(key, "pleft") == 0) gConf.pleft = val;
    else if (strcmp(key, "pbottom") == 0) gConf.pbottom = val;
    else if (strcmp(key, "pright") == 0) gConf.pright = val;
    else if (strcmp(key, "pdock_bg_left") == 0) gConf.pdockBgLeft = val;
    else if (strcmp(key, "pdock_bg_bottom") == 0) gConf.pdockBgBottom = val;
    else if (strcmp(key, "dock_cols") == 0) gConf.dockCols = (int)val;
    else if (strcmp(key, "dock_rows") == 0) gConf.dockRows = (int)val;
    else if (strcmp(key, "dock_top") == 0) gConf.dockTop = val;
    else if (strcmp(key, "dock_left") == 0) gConf.dockLeft = val;
    else if (strcmp(key, "dock_bottom") == 0) gConf.dockBottom = val;
    else if (strcmp(key, "dock_right") == 0) gConf.dockRight = val;
    else if (strcmp(key, "dock_width") == 0) gConf.dockWidth = val;
    else if (strcmp(key, "dock_bg_top") == 0) gConf.dockBgTop = val;
    else if (strcmp(key, "dock_bg_left") == 0) gConf.dockBgLeft = val;
    else if (strcmp(key, "dock_bg_bottom") == 0) gConf.dockBgBottom = val;
    else if (strcmp(key, "dock_bg_right") == 0) gConf.dockBgRight = val;
    else if (strcmp(key, "dock_list_top") == 0) gConf.dockListTop = val;
    else if (strcmp(key, "dock_list_left") == 0) gConf.dockListLeft = val;
    else if (strcmp(key, "dock_list_bottom") == 0) gConf.dockListBottom = val;
    else if (strcmp(key, "dock_list_right") == 0) gConf.dockListRight = val;
    else if (strcmp(key, "dock_list_h") == 0) gConf.dockListH = val;
    else if (strcmp(key, "dock_radius") == 0) gConf.dockRadius = val;
    else if (strcmp(key, "clip_right") == 0) gConf.clipRight = val;
  }
  fclose(fp);
}

static BOOL innerIsShorterThanNative(CGFloat *outShortPt, CGFloat *outLongPt) {
  CGFloat bestShort = 0, bestLong = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  NSArray<UIScreen *> *screens = [UIScreen screens];
#pragma clang diagnostic pop
  for (UIScreen *s in screens) {
    CGRect nb = s.nativeBounds;
    CGFloat scale = s.nativeScale > 0 ? s.nativeScale : 3.0;
    CGFloat w = nb.size.width / scale;
    CGFloat h = nb.size.height / scale;
    CGFloat sh = MIN(w, h);
    CGFloat lo = MAX(w, h);
    if (sh >= 600.0 && lo > bestLong) {
      bestShort = sh;
      bestLong = lo;
    }
  }
  if (outShortPt) *outShortPt = bestShort;
  if (outLongPt) *outLongPt = bestLong;
  return bestLong > 0 && bestLong < kNativeInnerLongPt - 30.0;
}

static NSUInteger callUInt(id obj, SEL sel) {
  return ((NSUInteger (*)(id, SEL))objc_msgSend)(obj, sel);
}

static void callSetUInt(id obj, SEL sel, NSUInteger val) {
  ((void (*)(id, SEL, NSUInteger))objc_msgSend)(obj, sel, val);
}

static UIEdgeInsets callGetInsets(id obj, SEL sel) {
  return ((UIEdgeInsets (*)(id, SEL))objc_msgSend)(obj, sel);
}

static void callSetInsets(id obj, SEL sel, UIEdgeInsets val) {
  ((void (*)(id, SEL, UIEdgeInsets))objc_msgSend)(obj, sel, val);
}

static double callGetDouble(id obj, SEL sel) {
  return ((double (*)(id, SEL))objc_msgSend)(obj, sel);
}

static void callSetDouble(id obj, SEL sel, double val) {
  ((void (*)(id, SEL, double))objc_msgSend)(obj, sel, val);
}

static void scaleIconImageInfo(id cfg, double iconFactor, NSString *tag) {
  if (!(iconFactor > 0.4 && iconFactor < 1.2)) return;
  SEL getSel = sel_registerName("iconImageInfo");
  SEL setSel = sel_registerName("setIconImageInfo:");
  if (![cfg respondsToSelector:getSel] || ![cfg respondsToSelector:setSel]) return;
  Method gm = class_getInstanceMethod(object_getClass(cfg), getSel);
  const char *enc = gm ? method_getTypeEncoding(gm) : NULL;
  if (!enc || !strstr(enc, "dd}dd")) return;

  DuoIconImageInfo info = ((DuoIconImageInfo (*)(id, SEL))objc_msgSend)(cfg, getSel);
  if (info.size.width <= 0 || info.size.height <= 0) return;
  DuoIconImageInfo next = info;
  next.size.width = floor(info.size.width * iconFactor);
  next.size.height = floor(info.size.height * iconFactor);
  next.continuousCornerRadius = floor(info.continuousCornerRadius * iconFactor);
  ((void (*)(id, SEL, DuoIconImageInfo))objc_msgSend)(cfg, setSel, next);
  duoLog([NSString stringWithFormat:@"  -> %@ iconInfo %.1fx%.1f (r=%.1f) -> %.1fx%.1f (r=%.1f)",
      tag, info.size.width, info.size.height, info.continuousCornerRadius,
      next.size.width, next.size.height, next.continuousCornerRadius]);
}

static BOOL isAdjustedDuoLayout(id layout) {
  SEL cfgSel = sel_registerName("layoutConfiguration");
  if (![layout respondsToSelector:cfgSel]) return NO;
  id cfg = ((id (*)(id, SEL))objc_msgSend)(layout, cfgSel);
  return cfg && objc_getAssociatedObject(cfg, kAdjustedKey) != nil;
}

static DuoIconImageInfo maybeScaleWidgetInfo(id layout, id gsc, DuoIconImageInfo info, const char *src) {
  if (!isAdjustedDuoLayout(layout)) return info;
  if (!(gConf.widgetScale > 0.4 && gConf.widgetScale < 1.2)) return info;
  // Regular app icons are <= 72pt; widgets (2x2, 4x2, 4x4, ...) are > 90pt.
  if (info.size.width <= 90.0 || info.size.height <= 90.0) return info;

  double wFactor = gConf.widgetScale;
  double hFactor = gConf.widgetScale;
  // TodayView clips the 2-column Small (2x2) row to Medium (4x2)'s width, while the
  // inter-column gap stays unscaled (~24pt). Trim Small width slightly so 2*Small + gap <= Medium
  // while keeping Small the exact same height as Medium (matching native Duo).
  if ([gsc isKindOfClass:[NSString class]] &&
      [(NSString *)gsc isEqualToString:@"SBHIconGridSizeClassSmall"] &&
      info.size.width < 170.0 && gConf.smallWScale > 0.7 && gConf.smallWScale <= 1.0) {
    wFactor *= gConf.smallWScale;
  }

  DuoIconImageInfo next = info;
  next.size.width = floor(info.size.width * wFactor);
  next.size.height = floor(info.size.height * hFactor);
  next.continuousCornerRadius = floor(info.continuousCornerRadius * hFactor);

  NSMutableSet *logged = objc_getAssociatedObject(layout, kWidgetLoggedKey);
  if (!logged) {
    logged = [NSMutableSet set];
    objc_setAssociatedObject(layout, kWidgetLoggedKey, logged, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
  }
  NSString *key = [NSString stringWithFormat:@"%s:%@:%.0fx%.0f", src, gsc ?: @"?", info.size.width, info.size.height];
  if (![logged containsObject:key]) {
    [logged addObject:key];
    duoLog([NSString stringWithFormat:@"  -> widget[%s %@] %.1fx%.1f -> %.1fx%.1f",
        src, gsc ?: @"?", info.size.width, info.size.height, next.size.width, next.size.height]);
  }
  return next;
}

static DuoIconImageInfo hookedGridInfoForClassOrient(id self, SEL _cmd, id gsc, NSInteger orient) {
  DuoIconImageInfo info = ((DuoIconImageInfo (*)(id, SEL, id, NSInteger))gOrigGridInfoForClassOrient)(
      self, _cmd, gsc, orient);
  return maybeScaleWidgetInfo(self, gsc, info, "orient");
}

static DuoIconImageInfo hookedGridInfoForClass(id self, SEL _cmd, id gsc) {
  DuoIconImageInfo info = ((DuoIconImageInfo (*)(id, SEL, id))gOrigGridInfoForClass)(self, _cmd, gsc);
  return maybeScaleWidgetInfo(self, gsc, info, "plain");
}

static void syncScrollMask(UIScrollView *sv, CGFloat fallbackWidth) {
  CALayer *mask = objc_getAssociatedObject(sv, kScrollMaskKey);
  if (!mask) return;
  CGRect sb = sv.bounds;
  UIWindow *win = sv.window;
  CGFloat screenW = (win && win.bounds.size.width > 200.0) ? win.bounds.size.width : fallbackWidth;
  CGFloat clip = (CGFloat)gConf.clipRight;
  CGFloat maxX = sv.contentSize.width - sb.size.width;
  if (maxX > 100.0) {
    CGFloat distToEnd = maxX - sb.origin.x;
    CGFloat fadeSpan = screenW * 0.45;
    if (distToEnd <= 40.0) {
      clip = 0.0;
    } else if (distToEnd < fadeSpan) {
      clip = clip * ((distToEnd - 40.0) / (fadeSpan - 40.0));
    }
  }
  CGFloat visW = screenW - clip;
  if (visW < 200.0) visW = screenW;
  CGRect targetFrame;
  if (win && win.bounds.size.width > 200.0) {
    CGRect visInWin = CGRectMake(0.0, 0.0, visW, win.bounds.size.height);
    targetFrame = [sv convertRect:visInWin fromView:win];
    targetFrame.origin.y = sb.origin.y;
    targetFrame.size.height = sb.size.height;
  } else {
    targetFrame = CGRectMake(sb.origin.x, sb.origin.y, visW, sb.size.height);
  }
  [CATransaction begin];
  [CATransaction setDisableActions:YES];
  mask.frame = targetFrame;
  [CATransaction commit];
}

static void centerPageControl(id folderView, CGSize rootSize) {
  SEL pcSel = sel_registerName("pageControl");
  if (![folderView respondsToSelector:pcSel]) return;
  UIView *pc = ((id (*)(id, SEL))objc_msgSend)(folderView, pcSel);
  if (![pc isKindOfClass:[UIView class]] || !pc.superview) return;
  UIView *targetView = pc;
  // PageControl lives inside a tight SBFolderScrollAccessoryView wrapper; move the wrapper itself.
  if (pc.superview.superview && pc.superview.bounds.size.width < rootSize.width * 0.5) {
    targetView = pc.superview;
  }
  UIView *fv = (UIView *)folderView;
  CGPoint targetInRoot = CGPointMake((rootSize.width - (CGFloat)gConf.dockWidth) * 0.5, rootSize.height - 22.0);
  CGPoint targetInSup = [targetView.superview convertPoint:targetInRoot fromView:fv];
  if (fabs(targetView.center.x - targetInSup.x) > 4.0) {
    targetView.center = CGPointMake(targetInSup.x, targetView.center.y);
  }
}

static CGFloat targetSearchBarWidth(void) {
  CGFloat w = floor(328.0 * gConf.widgetScale);
  return (w >= 210.0 && w <= 310.0) ? w : 269.0;
}

// Equivalent to upstream #4460 (fullScreenApps in tools/fwprep/cache.go) for iPhone Duo:
// when the adapted Fold6 screen size (669x778 inner / 390x958 outer) is not in SpringBoard's
// built-in Apple screen table (_supportedTypeForClassicModeNone == 0), modern apps with a
// launch storyboard and iOS 11+ safe-area support (type 0x40) should fill the Duo screen
// natively (-1) instead of being forced into a classic straight-phone compatibility frame.
static NSInteger hookedClassicModeFromSupportedTypes(id self, SEL _cmd) {
  NSInteger orig = gOrigClassicModeFromSupportedTypes
      ? ((NSInteger (*)(id, SEL))gOrigClassicModeFromSupportedTypes)(self, _cmd)
      : -1;
  if (orig <= 0) return orig;

  SEL infoSel = sel_registerName("info");
  SEL usesSBSel = sel_registerName("usesSplashBoard");
  SEL typeNoneSel = sel_registerName("_supportedTypeForClassicModeNone");
  SEL supportsSel = sel_registerName("_supportsApplicationType:");
  if (![self respondsToSelector:infoSel] ||
      ![self respondsToSelector:typeNoneSel] ||
      ![self respondsToSelector:supportsSel]) {
    return orig;
  }
  id info = ((id (*)(id, SEL))objc_msgSend)(self, infoSel);
  if (!info || ![info respondsToSelector:usesSBSel]) return orig;
  BOOL usesSB = ((BOOL (*)(id, SEL))objc_msgSend)(info, usesSBSel);
  if (!usesSB) return orig;
  NSUInteger screenType = ((NSUInteger (*)(id, SEL))objc_msgSend)(self, typeNoneSel);
  if (screenType != 0) return orig;
  BOOL supportsModern = ((BOOL (*)(id, SEL, NSUInteger))objc_msgSend)(self, supportsSel, 0x40);
  if (!supportsModern) return orig;

  NSString *bid = @"?";
  SEL bidSel = sel_registerName("bundleIdentifier");
  if ([self respondsToSelector:bidSel]) {
    id b = ((id (*)(id, SEL))objc_msgSend)(self, bidSel);
    if ([b isKindOfClass:[NSString class]]) bid = (NSString *)b;
  }
  duoLog([NSString stringWithFormat:@"  -> fullScreenApp %@ classicMode %ld -> -1", bid, (long)orig]);
  return -1;
}

static BOOL hookedAppSupportsVerticalBars(id self, SEL _cmd) {
  BOOL r = gOrigAppSupportsVerticalBars
      ? ((BOOL (*)(id, SEL))gOrigAppSupportsVerticalBars)(self, _cmd)
      : NO;
  static NSMutableSet<NSString *> *logged = nil;
  if (!logged) logged = [NSMutableSet set];
  NSString *bid = @"?";
  SEL bidSel = sel_registerName("bundleIdentifier");
  if ([self respondsToSelector:bidSel]) {
    id b = ((id (*)(id, SEL))objc_msgSend)(self, bidSel);
    if ([b isKindOfClass:[NSString class]]) bid = (NSString *)b;
  }
  NSString *key = [NSString stringWithFormat:@"%@:%d", bid, (int)r];
  if (![logged containsObject:key]) {
    [logged addObject:key];
    duoLog([NSString stringWithFormat:@"  -> [vbar] app=%@ supportsVerticalBars=%d", bid, (int)r]);
  }
  return r;
}

static void hookedSetSysProvidesVBars(id self, SEL _cmd, BOOL v) {
  if (gOrigSetSysProvidesVBars) {
    ((void (*)(id, SEL, BOOL))gOrigSetSysProvidesVBars)(self, _cmd, v);
  }
  static int cnt = 0;
  if (cnt++ < 40) {
    duoLog([NSString stringWithFormat:@"  -> [vbar] %@ setSystemProvidesVerticalBars:%d",
        NSStringFromClass([self class]), (int)v]);
  }
}

static void hookedSetBarPosResolver(id self, SEL _cmd, id resolver) {
  if (gOrigSetBarPosResolver) {
    ((void (*)(id, SEL, id))gOrigSetBarPosResolver)(self, _cmd, resolver);
  }
  static int cnt = 0;
  if (cnt++ < 40) {
    NSInteger p1 = -1, p3 = -1, p4 = -1;
    SEL prefSel = sel_registerName("preferredBarPositionForOrientation:");
    if (resolver && [resolver respondsToSelector:prefSel]) {
      p1 = ((NSInteger (*)(id, SEL, NSInteger))objc_msgSend)(resolver, prefSel, 1);
      p3 = ((NSInteger (*)(id, SEL, NSInteger))objc_msgSend)(resolver, prefSel, 3);
      p4 = ((NSInteger (*)(id, SEL, NSInteger))objc_msgSend)(resolver, prefSel, 4);
    }
    duoLog([NSString stringWithFormat:@"  -> [vbar] %@ setBarPositionResolver:%@ (o1=%ld o3=%ld o4=%ld)",
        NSStringFromClass([self class]), resolver ? [resolver description] : @"nil",
        (long)p1, (long)p3, (long)p4]);
  }
}

static void hookedStatusBarLayoutSubviews(id self, SEL _cmd) {
  if (gOrigStatusBarLayoutSubviews) {
    ((void (*)(id, SEL))gOrigStatusBarLayoutSubviews)(self, _cmd);
  }
  UIView *sb = (UIView *)self;
  UIWindow *win = sb.window;
  if (!win) return;
  CGFloat ww = win.bounds.size.width;
  CGFloat wh = win.bounds.size.height;
  // Only adjust on narrow cover screen portrait (e.g. Fold6 outer 390x958 pt).
  if (!(ww > 300.0 && ww < 450.0 && wh > 700.0)) return;

  CGRect f = sb.frame;
  static BOOL loggedOuterSB = NO;
  if (!loggedOuterSB && f.size.width > 50.0) {
    loggedOuterSB = YES;
    NSString *vpName = @"?";
    SEL vpSel = sel_registerName("visualProvider");
    if ([sb respondsToSelector:vpSel]) {
      id vp = ((id (*)(id, SEL))objc_msgSend)(sb, vpSel);
      if (vp) vpName = NSStringFromClass([vp class]);
    }
    NSMutableArray<NSString *> *subs = [NSMutableArray array];
    for (UIView *sub in sb.subviews) {
      if (sub.hidden || sub.alpha < 0.01) continue;
      [subs addObject:[NSString stringWithFormat:@"%@(%.0f,%.0f,%.0fx%.0f)",
          NSStringFromClass([sub class]),
          sub.frame.origin.x, sub.frame.origin.y, sub.frame.size.width, sub.frame.size.height]];
    }
    duoLog([NSString stringWithFormat:@"  -> outer _UIStatusBar win=%.0fx%.0f frame=(%.1f,%.1f,%.1f,%.1f) vp=%@ subs=[%@]",
        ww, wh, f.origin.x, f.origin.y, f.size.width, f.size.height, vpName,
        [subs componentsJoinedByString:@", "]]);
  }
  // If status bar was laid out wider than the 390pt cover screen (or shifted right),
  // clamp it cleanly into [0..ww] so trailing Wi-Fi and battery icons remain visible.
  if (f.size.width > ww + 4.0 || fabs(f.origin.x) > 4.0) {
    sb.frame = CGRectMake(0.0, f.origin.y, ww, f.size.height);
  }
  // Also ensure its container subview (e.g. foregroundView) is clamped to ww.
  for (UIView *sub in sb.subviews) {
    CGRect sf = sub.frame;
    if (sf.size.width > ww + 4.0 || sf.origin.x > 4.0) {
      sub.frame = CGRectMake(0.0, sf.origin.y, ww, sf.size.height);
    }
  }
}

static BOOL viewHasFirstResponder(UIView *v) {
  if (!v) return NO;
  if (v.isFirstResponder) return YES;
  for (UIView *sub in v.subviews) {
    if (viewHasFirstResponder(sub)) return YES;
  }
  return NO;
}

static void hookedSearchBarSetCenter(id self, SEL _cmd, CGPoint c) {
  UIView *tf = (UIView *)self;
  UIWindow *win = tf.window;
  if (!gLibSearchActive && !viewHasFirstResponder(tf) &&
      win && win.bounds.size.width > win.bounds.size.height && win.bounds.size.width >= 700.0 &&
      innerIsShorterThanNative(NULL, NULL) && tf.superview) {
    CGFloat targetW = targetSearchBarWidth();
    CGFloat shift = (334.0 - targetW) * 0.5;
    CGFloat supMid = tf.superview.bounds.size.width * 0.5;
    if (shift > 5.0 && c.x < supMid + shift * 0.5) {
      c.x += shift;
    }
  }
  if (gOrigSearchBarSetCenter) {
    ((void (*)(id, SEL, CGPoint))gOrigSearchBarSetCenter)(self, _cmd, c);
  }
}

static void hookedSearchBarSetBounds(id self, SEL _cmd, CGRect b) {
  UIView *tf = (UIView *)self;
  UIWindow *win = tf.window;
  if (!gLibSearchActive && !viewHasFirstResponder(tf) &&
      win && win.bounds.size.width > win.bounds.size.height && win.bounds.size.width >= 700.0 &&
      innerIsShorterThanNative(NULL, NULL)) {
    CGFloat targetW = targetSearchBarWidth();
    if (b.size.width > targetW + 10.0 && b.size.height < 80.0) {
      static BOOL loggedSB = NO;
      if (!loggedSB) {
        loggedSB = YES;
        duoLog([NSString stringWithFormat:@"  -> SBHSearchTextField setBounds %.1fx%.1f -> %.1fx%.1f",
            b.size.width, b.size.height, targetW, b.size.height]);
      }
      b.size.width = targetW;
    }
  }
  if (gOrigSearchBarSetBounds) {
    ((void (*)(id, SEL, CGRect))gOrigSearchBarSetBounds)(self, _cmd, b);
  }
}

static void hookedSearchBarSetFrame(id self, SEL _cmd, CGRect f) {
  UIView *tf = (UIView *)self;
  UIWindow *win = tf.window;
  if (!gLibSearchActive && !viewHasFirstResponder(tf) &&
      win && win.bounds.size.width > win.bounds.size.height && win.bounds.size.width >= 700.0 &&
      innerIsShorterThanNative(NULL, NULL)) {
    CGFloat targetW = targetSearchBarWidth();
    if (f.size.width > targetW + 10.0 && f.size.height < 80.0) {
      CGFloat dx = f.size.width - targetW;
      f = CGRectMake(f.origin.x + dx, f.origin.y, targetW, f.size.height);
    }
  }
  if (gOrigSearchBarSetFrame) {
    ((void (*)(id, SEL, CGRect))gOrigSearchBarSetFrame)(self, _cmd, f);
  }
}

static void logShortStack(NSString *prefix) {
  NSArray<NSString *> *syms = [NSThread callStackSymbols];
  NSMutableString *s = [NSMutableString stringWithString:prefix];
  NSUInteger limit = MIN(syms.count, (NSUInteger)8);
  for (NSUInteger i = 1; i < limit; i++) {
    [s appendFormat:@"\n    %@", syms[i]];
  }
  duoLog(s);
}

static void hookedLibSearchCancel(id self, SEL _cmd, id searchBar) {
  gLastSearchActivateTime = 0.0;
  if (gOrigLibSearchCancel) {
    ((void (*)(id, SEL, id))gOrigLibSearchCancel)(self, _cmd, searchBar);
  }
}

static void hookedLibSearchSetActiveAnim(id self, SEL _cmd, BOOL active, BOOL animated) {
  if (innerIsShorterThanNative(NULL, NULL)) {
    CFTimeInterval now = CACurrentMediaTime();
    if (active) {
      gLastSearchActivateTime = now;
      gLibSearchActive = YES;
      duoLog([NSString stringWithFormat:@"  -> [libSearch] setActive:YES animated:%d", (int)animated]);
    } else {
      CFTimeInterval dt = now - gLastSearchActivateTime;
      if (gLastSearchActivateTime > 0.0 && dt >= 0.0 && dt < 0.9) {
        logShortStack([NSString stringWithFormat:
            @"  -> [libSearch] BLOCKED premature setActive:NO animated:%d (dt=%.3fs)",
            (int)animated, dt]);
        return;
      }
      gLibSearchActive = NO;
      gLastSearchActivateTime = 0.0;
    }
  }
  if (gOrigLibSearchSetActiveAnim) {
    ((void (*)(id, SEL, BOOL, BOOL))gOrigLibSearchSetActiveAnim)(self, _cmd, active, animated);
  }
}

static void hookedLibSearchSetActive(id self, SEL _cmd, BOOL active) {
  if (innerIsShorterThanNative(NULL, NULL)) {
    CFTimeInterval now = CACurrentMediaTime();
    if (active) {
      gLastSearchActivateTime = now;
      gLibSearchActive = YES;
      duoLog(@"  -> [libSearch] setActive:YES");
    } else {
      CFTimeInterval dt = now - gLastSearchActivateTime;
      if (gLastSearchActivateTime > 0.0 && dt >= 0.0 && dt < 0.9) {
        logShortStack([NSString stringWithFormat:
            @"  -> [libSearch] BLOCKED premature setActive:NO (dt=%.3fs)", dt]);
        return;
      }
      gLibSearchActive = NO;
      gLastSearchActivateTime = 0.0;
    }
  }
  if (gOrigLibSearchSetActive) {
    ((void (*)(id, SEL, BOOL))gOrigLibSearchSetActive)(self, _cmd, active);
  }
}

static BOOL hookedSearchFieldBecome(id self, SEL _cmd) {
  BOOL ok = gOrigSearchFieldBecome ? ((BOOL (*)(id, SEL))gOrigSearchFieldBecome)(self, _cmd) : NO;
  UIView *tf = (UIView *)self;
  UIWindow *win = tf.window;
  if (ok && win && win.bounds.size.width > win.bounds.size.height && win.bounds.size.width >= 700.0 &&
      innerIsShorterThanNative(NULL, NULL)) {
    gLastSearchActivateTime = CACurrentMediaTime();
    gLibSearchActive = YES;
    duoLog(@"  -> [libSearch] SBHSearchTextField becomeFirstResponder OK");
  }
  return ok;
}

static BOOL hookedSearchFieldResign(id self, SEL _cmd) {
  UIView *tf = (UIView *)self;
  UIWindow *win = tf.window;
  if (win && win.bounds.size.width > win.bounds.size.height && win.bounds.size.width >= 700.0 &&
      innerIsShorterThanNative(NULL, NULL)) {
    CFTimeInterval dt = CACurrentMediaTime() - gLastSearchActivateTime;
    if (gLastSearchActivateTime > 0.0 && dt >= 0.0 && dt < 0.9) {
      logShortStack([NSString stringWithFormat:
          @"  -> [libSearch] BLOCKED premature SBHSearchTextField resignFirstResponder (dt=%.3fs)", dt]);
      return NO;
    }
  }
  return gOrigSearchFieldResign ? ((BOOL (*)(id, SEL))gOrigSearchFieldResign)(self, _cmd) : YES;
}

static void hookedLibSearchViewDidLayoutSubviews(id self, SEL _cmd) {
  if (gOrigLibSearchLayout) {
    ((void (*)(id, SEL))gOrigLibSearchLayout)(self, _cmd);
  }
  UIViewController *vc = (UIViewController *)self;
  UIView *v = vc.view;
  UIWindow *win = v.window;
  if (!win || win.bounds.size.width <= win.bounds.size.height || win.bounds.size.width < 700.0) return;
  if (!innerIsShorterThanNative(NULL, NULL)) return;
  // Do not touch constraints while search is active, otherwise SpringBoard
  // dismisses the keyboard and resigns first responder immediately.
  SEL activeSel = sel_registerName("isActive");
  BOOL isAct = ([self respondsToSelector:activeSel] &&
                ((BOOL (*)(id, SEL))objc_msgSend)(self, activeSel));
  if (!isAct) isAct = viewHasFirstResponder(v);
  gLibSearchActive = isAct;
  if (isAct) return;
  SEL sbSel = sel_registerName("searchBar");
  if (![self respondsToSelector:sbSel]) return;
  UIView *sb = ((id (*)(id, SEL))objc_msgSend)(self, sbSel);
  if (![sb isKindOfClass:[UIView class]]) return;

  CGFloat targetW = targetSearchBarWidth();
  Class tfCls = objc_lookUpClass("SBHSearchTextField");
  for (UIView *sub in sb.subviews) {
    if (tfCls && ![sub isKindOfClass:tfCls]) continue;
    if (viewHasFirstResponder(sub)) continue;
    CGRect sf = sub.frame;
    if (sf.size.width > targetW + 10.0) {
      CGFloat dx = sf.size.width - targetW;
      sub.frame = CGRectMake(sf.origin.x + dx, sf.origin.y, targetW, sf.size.height);
    }
    for (NSLayoutConstraint *c in sub.constraints) {
      if (c.firstItem == sub && c.firstAttribute == NSLayoutAttributeWidth && c.constant > targetW + 10.0) {
        c.constant = targetW;
      }
    }
  }
}

static void syncAppLibraryDockAndBackdrop(id folderView, UIScrollView *sv) {
  UIWindow *win = sv.window;
  if (!win || win.bounds.size.width <= win.bounds.size.height || win.bounds.size.width < 700.0) return;
  CGFloat maxX = sv.contentSize.width - sv.bounds.size.width;
  if (maxX <= 100.0) return;
  CGFloat distToEnd = maxX - sv.bounds.origin.x;
  CGFloat fadeSpan = win.bounds.size.width * 0.45;
  CGFloat progress = 0.0;
  if (distToEnd <= 40.0) progress = 1.0;
  else if (distToEnd < fadeSpan) progress = 1.0 - (distToEnd - 40.0) / (fadeSpan - 40.0);

  static BOOL gDimmedDock = NO;
  SEL dvSel = sel_registerName("dockView");
  UIView *dv = [folderView respondsToSelector:dvSel] ? ((id (*)(id, SEL))objc_msgSend)(folderView, dvSel) : nil;
  if ([dv isKindOfClass:[UIView class]]) {
    if (progress > 0.01) {
      // Gently dim dock to subtle translucent state on App Library (rather than vanishing completely).
      CGFloat targetAlpha = 1.0 - progress * 0.72;
      if (targetAlpha < 0.28) targetAlpha = 0.28;
      if (fabs(dv.alpha - targetAlpha) > 0.01) dv.alpha = targetAlpha;
      gDimmedDock = YES;
    } else if (gDimmedDock) {
      if (dv.alpha < 0.99) dv.alpha = 1.0;
      gDimmedDock = NO;
    }
  }
}

static void hookedFolderScrollViewDidScroll(id self, SEL _cmd, id scrollView) {
  if (gOrigFolderScrollDidScroll) {
    ((void (*)(id, SEL, id))gOrigFolderScrollDidScroll)(self, _cmd, scrollView);
  }
  if (![scrollView isKindOfClass:[UIScrollView class]]) return;
  UIScrollView *sv = (UIScrollView *)scrollView;
  if (objc_getAssociatedObject(sv, kScrollMaskKey)) {
    syncScrollMask(sv, sv.bounds.size.width);
    syncAppLibraryDockAndBackdrop(self, sv);
    centerPageControl(self, sv.bounds.size);
  } else if (sv.window && sv.window.bounds.size.width > sv.window.bounds.size.height &&
             sv.window.bounds.size.width >= 700.0) {
    centerPageControl(self, sv.window.bounds.size);
  }
}

static NSUInteger arrangeDockIconsInView(UIView *dlv) {
  Class iconViewCls = objc_lookUpClass("SBIconView");
  if (!iconViewCls) return 0;
  NSMutableArray<UIView *> *icons = [NSMutableArray array];
  for (UIView *sub in dlv.subviews) {
    if ([sub isKindOfClass:iconViewCls] && !sub.hidden && sub.alpha > 0.01) {
      [icons addObject:sub];
    }
  }
  NSUInteger n = icons.count;
  if (n == 0) return 0;

  CGRect db = dlv.bounds;
  BOOL isVertical = (db.size.height >= db.size.width);
  CGFloat pad = 12.0;
  CGFloat longSpan = (isVertical ? db.size.height : db.size.width) - 2.0 * pad;
  CGFloat shortMid = (isVertical ? db.size.width : db.size.height) * 0.5;
  if (longSpan < 100.0) return n;
  CGFloat slot = longSpan / (CGFloat)n;

  for (NSUInteger i = 0; i < n; i++) {
    UIView *iv = icons[i];
    CGFloat pos = pad + slot * ((CGFloat)i + 0.5);
    CGPoint nc = isVertical ? CGPointMake(shortMid, pos) : CGPointMake(pos, shortMid);
    if (fabs(iv.center.x - nc.x) > 0.5 || fabs(iv.center.y - nc.y) > 0.5) {
      iv.center = nc;
    }
  }
  return n;
}

static void hookedBackdropLayoutSubviews(id self, SEL _cmd) {
  if (gOrigBackdropLayoutSubviews) {
    ((void (*)(id, SEL))gOrigBackdropLayoutSubviews)(self, _cmd);
  }
  if (gLibSearchActive) return;
  UIView *v = (UIView *)self;
  UIWindow *win = v.window;
  if (!win || win.bounds.size.width <= win.bounds.size.height || win.bounds.size.width < 700.0) return;
  if (!innerIsShorterThanNative(NULL, NULL)) return;
  // Only widen the App Library page backdrop inside SBIconScrollView; never touch the
  // active-search backdrop inside SBFTouchPassThroughView (which dismisses keyboard on change).
  Class iconScrollCls = objc_lookUpClass("SBIconScrollView");
  if (!iconScrollCls || ![v.superview isKindOfClass:iconScrollCls]) return;
  CGRect inWin = [win convertRect:v.bounds fromView:v];
  CGFloat rightEdge = CGRectGetMaxX(inWin);
  CGFloat winW = win.bounds.size.width;
  if (inWin.size.height >= win.bounds.size.height - 20.0 &&
      rightEdge >= winW - 140.0 && rightEdge < winW - 1.0) {
    // Keep SBSearchBackdropView's own bounds/center untouched so search transitions and
    // keyboard presentation stay native; only widen its inner MTMaterialView child to cover the right 39pt.
    if (v.clipsToBounds) v.clipsToBounds = NO;
    CGFloat deficit = (winW + 30.0) - rightEdge;
    CGRect b = v.bounds;
    CGFloat wantW = b.size.width + deficit;
    for (UIView *sub in v.subviews) {
      if (sub.bounds.size.height >= b.size.height - 10.0 &&
          fabs(sub.frame.size.width - wantW) > 1.0) {
        sub.frame = CGRectMake(b.origin.x, b.origin.y, wantW, b.size.height);
      }
    }
  }
}

static void hookedDockViewLayoutSubviews(id self, SEL _cmd) {
  if (gOrigDockViewLayoutSubviews) {
    ((void (*)(id, SEL))gOrigDockViewLayoutSubviews)(self, _cmd);
  }
  UIView *dv = (UIView *)self;
  UIWindow *win = dv.window;
  if (!win || !innerIsShorterThanNative(NULL, NULL)) return;
  CGFloat ww = win.bounds.size.width;
  CGFloat wh = win.bounds.size.height;
  SEL bgSel = sel_registerName("backgroundView");
  SEL dlSel = sel_registerName("dockListView");
  UIView *bg = [dv respondsToSelector:bgSel] ? ((id (*)(id, SEL))objc_msgSend)(dv, bgSel) : nil;
  UIView *dlv = [dv respondsToSelector:dlSel] ? ((id (*)(id, SEL))objc_msgSend)(dv, dlSel) : nil;

  // Inner-screen landscape (778x669): enforce the exact 68x272pt pill frame AFTER SBDockView
  // lays itself out, so all 4 icons appear centered immediately on boot without needing a swipe.
  if (ww > wh && ww >= 700.0) {
    if ([bg isKindOfClass:[UIView class]] && (bg.hidden || bg.alpha < 0.05)) return;
    if ([dlv isKindOfClass:[UIView class]] && dlv.superview) {
      CGFloat pillX = ww - (CGFloat)gConf.dockWidth + (CGFloat)gConf.dockBgTop;
      CGFloat pillW = (CGFloat)gConf.dockWidth - (CGFloat)gConf.dockBgTop - (CGFloat)gConf.dockBgBottom;
      CGFloat pillY = (CGFloat)gConf.dockBgRight;
      CGFloat pillH = wh - (CGFloat)gConf.dockBgRight - (CGFloat)gConf.dockBgLeft;
      if (pillW >= 40.0 && pillH >= 180.0) {
        CGRect pillInWin = CGRectMake(pillX, pillY, pillW, pillH);
        CGRect pillInSup = [dlv.superview convertRect:pillInWin fromView:win];
        if (pillInSup.size.width > 20.0 && pillInSup.size.height > 20.0) {
          if (fabs(dlv.frame.origin.x - pillInSup.origin.x) > 0.5 ||
              fabs(dlv.frame.origin.y - pillInSup.origin.y) > 0.5 ||
              fabs(dlv.frame.size.width - pillInSup.size.width) > 0.5 ||
              fabs(dlv.frame.size.height - pillInSup.size.height) > 0.5) {
            dlv.frame = pillInSup;
          }
          arrangeDockIconsInView(dlv);
        }
      }
    }
    return;
  }

  // Inner-screen portrait (669x778): run AFTER SBDockView finishes its own layout so our
  // compact native-Duo pill (313x76pt) is not overwritten back to ~400x68pt.
  if (!(wh > ww && ww >= 600.0 && gConf.pdockBgLeft > 50.0)) return;
  CGFloat targetW = ww - 2.0 * (CGFloat)gConf.pdockBgLeft;
  CGFloat targetH = 76.0;
  if (targetW < 240.0 || targetW > 380.0 || ![bg isKindOfClass:[UIView class]]) return;
  CGRect bf = bg.frame;
  if (bf.size.width < 100.0) return;
  CGFloat cx = CGRectGetMidX(bf);
  CGFloat bot = CGRectGetMaxY(bf);
  CGRect nbf = CGRectMake(floor(cx - targetW * 0.5), floor(bot - targetH), targetW, targetH);
  bg.frame = nbf;
  if (gConf.dockRadius > 1.0) {
    CGFloat targetR = MIN((CGFloat)gConf.dockRadius, targetH * 0.5);
    SEL setCR = sel_registerName("_setContinuousCornerRadius:");
    if ([bg respondsToSelector:setCR]) {
      ((void (*)(id, SEL, CGFloat))objc_msgSend)(bg, setCR, targetR);
    } else {
      bg.layer.cornerRadius = targetR;
      bg.layer.cornerCurve = kCACornerCurveContinuous;
    }
  }
  if ([dlv isKindOfClass:[UIView class]] && dlv.superview) {
    CGRect dlTarget = (dlv.superview == bg.superview)
        ? nbf
        : [dlv.superview convertRect:nbf fromView:bg.superview];
    dlv.frame = dlTarget;
    arrangeDockIconsInView(dlv);
  }
  static BOOL loggedPDock = NO;
  if (!loggedPDock) {
    loggedPDock = YES;
    duoLog([NSString stringWithFormat:@"  -> portrait SBDockView bg=(%.1f,%.1f,%.1f,%.1f) -> (%.1f,%.1f,%.1f,%.1f)",
        bf.origin.x, bf.origin.y, bf.size.width, bf.size.height,
        nbf.origin.x, nbf.origin.y, nbf.size.width, nbf.size.height]);
  }
}

static void hookedDockListLayoutSubviews(id self, SEL _cmd) {
  if (gOrigDockListLayoutSubviews) {
    ((void (*)(id, SEL))gOrigDockListLayoutSubviews)(self, _cmd);
  }
  UIView *dlv = (UIView *)self;
  UIWindow *win = dlv.window;
  if (!win || !innerIsShorterThanNative(NULL, NULL)) return;
  CGFloat w = win.bounds.size.width;
  CGFloat h = win.bounds.size.height;
  if (w > h && w >= 700.0) {
    arrangeDockIconsInView(dlv);
  } else if (h > w && w >= 600.0 && dlv.bounds.size.width <= 350.0 && dlv.bounds.size.width >= 240.0) {
    arrangeDockIconsInView(dlv);
  }
}

static void compactDockListFrame(id rootFolderView, CGSize rootSize) {
  SEL dlSel = sel_registerName("dockListView");
  if (![rootFolderView respondsToSelector:dlSel]) return;
  UIView *dlv = ((id (*)(id, SEL))objc_msgSend)(rootFolderView, dlSel);
  if (![dlv isKindOfClass:[UIView class]] || !dlv.superview) return;

  UIView *rfv = (UIView *)rootFolderView;
  UIView *bg = nil;
  SEL dvSel = sel_registerName("dockView");
  if ([rootFolderView respondsToSelector:dvSel]) {
    UIView *dv = ((id (*)(id, SEL))objc_msgSend)(rootFolderView, dvSel);
    SEL bgSel = sel_registerName("backgroundView");
    if ([dv isKindOfClass:[UIView class]] && [dv respondsToSelector:bgSel]) {
      UIView *cand = ((id (*)(id, SEL))objc_msgSend)(dv, bgSel);
      if ([cand isKindOfClass:[UIView class]]) bg = cand;
    }
  }

  // Enforce capsule corner radius on the dock background view (native Duo uses a full pill).
  if (bg && gConf.dockRadius > 1.0) {
    CGFloat maxR = MIN(bg.bounds.size.width, bg.bounds.size.height) * 0.5;
    CGFloat targetR = maxR > 1.0 ? MIN((CGFloat)gConf.dockRadius, maxR) : (CGFloat)gConf.dockRadius;
    SEL setCR = sel_registerName("_setContinuousCornerRadius:");
    if ([bg respondsToSelector:setCR]) {
      ((void (*)(id, SEL, CGFloat))objc_msgSend)(bg, setCR, targetR);
    } else {
      bg.layer.cornerRadius = targetR;
      bg.layer.cornerCurve = kCACornerCurveContinuous;
    }
    if (!bg.clipsToBounds) bg.clipsToBounds = YES;
    static BOOL loggedBg = NO;
    if (!loggedBg && bg.bounds.size.width > 10.0) {
      loggedBg = YES;
      duoLog([NSString stringWithFormat:@"  -> dockBg %@ bounds=%.1fx%.1f r=%.1f",
          NSStringFromClass([bg class]), bg.bounds.size.width, bg.bounds.size.height, targetR]);
    }
  }

  // If SpringBoard hid/faded the dock pill (e.g. App Library A-Z search list), do not pull icons back.
  if (bg && (bg.hidden || bg.alpha < 0.05)) return;

  // Use the exact visible pill frame in root coordinates (68x272pt, respecting asymmetric
  // dockBgLeft=152 vs dockBgRight=245) so all 4 icons sit centered inside the pill immediately.
  CGFloat pillX = rootSize.width - (CGFloat)gConf.dockWidth + (CGFloat)gConf.dockBgTop;
  CGFloat pillW = (CGFloat)gConf.dockWidth - (CGFloat)gConf.dockBgTop - (CGFloat)gConf.dockBgBottom;
  CGFloat pillY = (CGFloat)gConf.dockBgRight;
  CGFloat pillH = rootSize.height - (CGFloat)gConf.dockBgRight - (CGFloat)gConf.dockBgLeft;
  if (pillW < 40.0 || pillH < 180.0) return;

  CGRect pillInRoot = CGRectMake(pillX, pillY, pillW, pillH);
  CGRect pillInSup = [dlv.superview convertRect:pillInRoot fromView:rfv];
  if (pillInSup.size.width > 20.0 && pillInSup.size.height > 20.0) {
    if (fabs(dlv.frame.origin.x - pillInSup.origin.x) > 0.5 ||
        fabs(dlv.frame.origin.y - pillInSup.origin.y) > 0.5 ||
        fabs(dlv.frame.size.width - pillInSup.size.width) > 0.5 ||
        fabs(dlv.frame.size.height - pillInSup.size.height) > 0.5) {
      dlv.frame = pillInSup;
    }
  }

  NSUInteger n = arrangeDockIconsInView(dlv);

  static BOOL loggedDL = NO;
  if (!loggedDL && n > 0) {
    loggedDL = YES;
    duoLog([NSString stringWithFormat:@"  -> dockListView aligned frame=(%.1f,%.1f,%.1f,%.1f) icons=%lu",
        dlv.frame.origin.x, dlv.frame.origin.y, dlv.frame.size.width, dlv.frame.size.height,
        (unsigned long)n]);
  }
}

static void unclipIconListViews(id folderView) {
  SEL ilvSel = sel_registerName("iconListViews");
  if (![folderView respondsToSelector:ilvSel]) return;
  NSArray *listViews = ((id (*)(id, SEL))objc_msgSend)(folderView, ilvSel);
  if (![listViews isKindOfClass:[NSArray class]]) return;
  static BOOL loggedLV = NO;
  for (NSUInteger i = 0; i < listViews.count; i++) {
    UIView *lv = listViews[i];
    if (![lv isKindOfClass:[UIView class]]) continue;
    if (!loggedLV && i < 3) {
      duoLog([NSString stringWithFormat:@"  -> listView[%lu] frame=(%.1f,%.1f,%.1f,%.1f) clips=%d sup=%@(%.1f) supClips=%d",
          (unsigned long)i, lv.frame.origin.x, lv.frame.origin.y, lv.frame.size.width, lv.frame.size.height,
          (int)lv.clipsToBounds, NSStringFromClass([lv.superview class]),
          lv.superview ? lv.superview.frame.size.width : 0.0,
          lv.superview ? (int)lv.superview.clipsToBounds : 0]);
    }
    if (lv.clipsToBounds) lv.clipsToBounds = NO;
    // Also unclip tight single-page wrapper if present (never touch UIScrollView itself).
    UIView *sup = lv.superview;
    if (sup && ![sup isKindOfClass:[UIScrollView class]] && sup.frame.size.width < 420.0 && sup.clipsToBounds) {
      sup.clipsToBounds = NO;
    }
  }
  if (listViews.count > 0) loggedLV = YES;
}

static void hookedRootLayoutSubviews(id self, SEL _cmd) {
  if (gOrigRootLayoutSubviews) {
    ((void (*)(id, SEL))gOrigRootLayoutSubviews)(self, _cmd);
  }
  SEL svSel = sel_registerName("scrollView");
  if (![self respondsToSelector:svSel]) return;
  UIScrollView *sv = ((id (*)(id, SEL))objc_msgSend)(self, svSel);
  if (![sv isKindOfClass:[UIScrollView class]]) return;

  UIView *v = (UIView *)self;
  CGRect b = v.bounds;
  BOOL isInnerShort = innerIsShorterThanNative(NULL, NULL);
  BOOL shouldClip = (b.size.width > b.size.height && b.size.width >= 700.0 &&
                     gConf.clipRight > 0.0 && isInnerShort);
  if (!shouldClip) {
    if (objc_getAssociatedObject(sv, kScrollMaskKey)) {
      sv.layer.mask = nil;
      objc_setAssociatedObject(sv, kScrollMaskKey, nil, OBJC_ASSOCIATION_ASSIGN);
    }
    // Inner-screen portrait (669x778): compact bottom dock to native Duo proportions (~313x76pt).
    if (isInnerShort && b.size.height > b.size.width && b.size.width >= 600.0 &&
        gConf.pdockBgLeft > 50.0) {
      SEL dvSel = sel_registerName("dockView");
      SEL dlSel = sel_registerName("dockListView");
      UIView *dv = [self respondsToSelector:dvSel] ? ((id (*)(id, SEL))objc_msgSend)(self, dvSel) : nil;
      UIView *dlv = [self respondsToSelector:dlSel] ? ((id (*)(id, SEL))objc_msgSend)(self, dlSel) : nil;
      SEL bgSel = sel_registerName("backgroundView");
      UIView *bg = ([dv isKindOfClass:[UIView class]] && [dv respondsToSelector:bgSel])
          ? ((id (*)(id, SEL))objc_msgSend)(dv, bgSel) : nil;
      CGFloat targetW = b.size.width - 2.0 * (CGFloat)gConf.pdockBgLeft;
      CGFloat targetH = 76.0;
      if (targetW >= 240.0 && targetW <= 350.0 &&
          [bg isKindOfClass:[UIView class]] && bg.superview &&
          [dlv isKindOfClass:[UIView class]] && dlv.superview) {
        CGRect bf = bg.frame;
        CGFloat cx = CGRectGetMidX(bf);
        CGFloat bot = CGRectGetMaxY(bf);
        CGRect nbf = CGRectMake(floor(cx - targetW * 0.5), floor(bot - targetH), targetW, targetH);
        if (fabs(bf.origin.x - nbf.origin.x) > 0.5 || fabs(bf.size.width - nbf.size.width) > 0.5 ||
            fabs(bf.size.height - nbf.size.height) > 0.5) {
          bg.frame = nbf;
        }
        if (gConf.dockRadius > 1.0) {
          CGFloat targetR = MIN((CGFloat)gConf.dockRadius, targetH * 0.5);
          SEL setCR = sel_registerName("_setContinuousCornerRadius:");
          if ([bg respondsToSelector:setCR]) {
            ((void (*)(id, SEL, CGFloat))objc_msgSend)(bg, setCR, targetR);
          } else {
            bg.layer.cornerRadius = targetR;
            bg.layer.cornerCurve = kCACornerCurveContinuous;
          }
        }
        CGRect dlTarget = (dlv.superview == bg.superview)
            ? nbf
            : [dlv.superview convertRect:nbf fromView:bg.superview];
        if (fabs(dlv.frame.origin.x - dlTarget.origin.x) > 0.5 ||
            fabs(dlv.frame.origin.y - dlTarget.origin.y) > 0.5 ||
            fabs(dlv.frame.size.width - dlTarget.size.width) > 0.5 ||
            fabs(dlv.frame.size.height - dlTarget.size.height) > 0.5) {
          dlv.frame = dlTarget;
        }
        arrangeDockIconsInView(dlv);
      }
    }
    return;
  }

  unclipIconListViews(self);
  compactDockListFrame(self, b.size);
  centerPageControl(self, b.size);

  CALayer *mask = objc_getAssociatedObject(sv, kScrollMaskKey);
  CGFloat svW = sv.bounds.size.width > 200.0 ? sv.bounds.size.width : b.size.width;
  if (!mask) {
    mask = [CALayer layer];
    mask.backgroundColor = [UIColor blackColor].CGColor;
    objc_setAssociatedObject(sv, kScrollMaskKey, mask, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    sv.layer.mask = mask;
    duoLog([NSString stringWithFormat:@"  -> SBRootFolderView installed scroll mask clipRight=%.1f (svW=%.1f visW=%.1f)",
        gConf.clipRight, svW, svW - gConf.clipRight]);
  }
  syncScrollMask(sv, svW);
  syncAppLibraryDockAndBackdrop(self, sv);
}

static void adjustRootVisualConfig(id cfg, NSString *tag) {
  SEL rvSel = sel_registerName("rootFolderVisualConfiguration");
  if (![cfg respondsToSelector:rvSel]) return;
  id rv = ((id (*)(id, SEL))objc_msgSend)(cfg, rvSel);
  if (!rv) return;

  SEL getDH = sel_registerName("dockViewHeight");
  SEL setDH = sel_registerName("setDockViewHeight:");
  if ([rv respondsToSelector:getDH] && [rv respondsToSelector:setDH]) {
    double origDH = callGetDouble(rv, getDH);
    if (gConf.dockWidth > 40.0) {
      callSetDouble(rv, setDH, gConf.dockWidth);
    }
    duoLog([NSString stringWithFormat:@"  -> %@.rv dockViewHeight %.1f -> %.1f",
        tag, origDH, gConf.dockWidth]);
  }

  SEL getCR = sel_registerName("dockBackgroundViewCornerRadius");
  SEL setCR = sel_registerName("setDockBackgroundViewCornerRadius:");
  if (gConf.dockRadius > 1.0 && [rv respondsToSelector:getCR] && [rv respondsToSelector:setCR]) {
    double origCR = callGetDouble(rv, getCR);
    callSetDouble(rv, setCR, gConf.dockRadius);
    duoLog([NSString stringWithFormat:@"  -> %@.rv dockBgRadius %.1f -> %.1f",
        tag, origCR, gConf.dockRadius]);
  }

  SEL getBg = sel_registerName("landscapeDockBackgroundViewInsets");
  SEL setBg = sel_registerName("setLandscapeDockBackgroundViewInsets:");
  if ([rv respondsToSelector:getBg] && [rv respondsToSelector:setBg]) {
    Method gm = class_getInstanceMethod(object_getClass(rv), getBg);
    const char *enc = gm ? method_getTypeEncoding(gm) : NULL;
    if (enc && strstr(enc, "dddd")) {
      UIEdgeInsets orig = callGetInsets(rv, getBg);
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.dockBgTop, gConf.dockBgLeft, gConf.dockBgBottom, gConf.dockBgRight);
      callSetInsets(rv, setBg, adj);
      duoLog([NSString stringWithFormat:@"  -> %@.rv lDockBg (%.1f,%.1f,%.1f,%.1f) -> (%.1f,%.1f,%.1f,%.1f)",
          tag, orig.top, orig.left, orig.bottom, orig.right,
          adj.top, adj.left, adj.bottom, adj.right]);
    }
  }

  SEL getLs = sel_registerName("landscapeDockListViewInsets");
  SEL setLs = sel_registerName("setLandscapeDockListViewInsets:");
  if ([rv respondsToSelector:getLs] && [rv respondsToSelector:setLs]) {
    Method gm = class_getInstanceMethod(object_getClass(rv), getLs);
    const char *enc = gm ? method_getTypeEncoding(gm) : NULL;
    if (enc && strstr(enc, "dddd")) {
      UIEdgeInsets orig = callGetInsets(rv, getLs);
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.dockListTop, gConf.dockListLeft, gConf.dockListBottom, gConf.dockListRight);
      callSetInsets(rv, setLs, adj);
      duoLog([NSString stringWithFormat:@"  -> %@.rv lDockList (%.1f,%.1f,%.1f,%.1f) -> (%.1f,%.1f,%.1f,%.1f)",
          tag, orig.top, orig.left, orig.bottom, orig.right,
          adj.top, adj.left, adj.bottom, adj.right]);
    }
  }

  // Portrait inner-screen dock: match native Duo compact width (~313pt on 669pt screen) and fuller height (~76pt).
  if (gConf.pdockBgLeft > 50.0) {
    SEL getPBg = sel_registerName("dockBackgroundViewInsets");
    SEL setPBg = sel_registerName("setDockBackgroundViewInsets:");
    if ([rv respondsToSelector:getPBg] && [rv respondsToSelector:setPBg]) {
      UIEdgeInsets orig = callGetInsets(rv, getPBg);
      UIEdgeInsets adj = UIEdgeInsetsMake(0.0, gConf.pdockBgLeft, gConf.pdockBgBottom, gConf.pdockBgLeft);
      callSetInsets(rv, setPBg, adj);
      duoLog([NSString stringWithFormat:@"  -> %@.rv pDockBg (%.1f,%.1f,%.1f,%.1f) -> (%.1f,%.1f,%.1f,%.1f)",
          tag, orig.top, orig.left, orig.bottom, orig.right,
          adj.top, adj.left, adj.bottom, adj.right]);
    }
    SEL getPLs = sel_registerName("dockListViewInsets");
    SEL setPLs = sel_registerName("setDockListViewInsets:");
    if ([rv respondsToSelector:getPLs] && [rv respondsToSelector:setPLs]) {
      UIEdgeInsets orig = callGetInsets(rv, getPLs);
      UIEdgeInsets adj = UIEdgeInsetsMake(0.0, gConf.pdockBgLeft + 8.0, gConf.pdockBgBottom, gConf.pdockBgLeft + 8.0);
      callSetInsets(rv, setPLs, adj);
      duoLog([NSString stringWithFormat:@"  -> %@.rv pDockList (%.1f,%.1f,%.1f,%.1f) -> (%.1f,%.1f,%.1f,%.1f)",
          tag, orig.top, orig.left, orig.bottom, orig.right,
          adj.top, adj.left, adj.bottom, adj.right]);
    }
  }
}

static id hookedLayoutForIconLocation(id self, SEL _cmd, id location) {
  id layout = ((id (*)(id, SEL, id))gOrigLayoutForLocation)(self, _cmd, location);
  if (!layout) return nil;

  SEL screenTypeSel = sel_registerName("screenType");
  if (![self respondsToSelector:screenTypeSel]) return layout;
  NSUInteger screenType = callUInt(self, screenTypeSel);
  if (screenType != kDuoInnerScreenType) return layout;

  CGFloat shortPt = 0, longPt = 0;
  if (!innerIsShorterThanNative(&shortPt, &longPt)) return layout;

  SEL cfgSel = sel_registerName("layoutConfiguration");
  if (![layout respondsToSelector:cfgSel]) return layout;
  id cfg = ((id (*)(id, SEL))objc_msgSend)(layout, cfgSel);
  if (!cfg) return layout;

  if (objc_getAssociatedObject(cfg, kAdjustedKey)) return layout;
  objc_setAssociatedObject(cfg, kAdjustedKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

  SEL setLColsSel = sel_registerName("setNumberOfLandscapeColumns:");
  SEL setLRowsSel = sel_registerName("setNumberOfLandscapeRows:");
  SEL setLInsSel = sel_registerName("setLandscapeLayoutInsets:");
  SEL setPInsSel = sel_registerName("setPortraitLayoutInsets:");
  NSString *locStr = [location isKindOfClass:[NSString class]] ? (NSString *)location : @"";

  // Scale the 3x3 mini-icon grid inside folder icons across all locations (Root, Folder, Dock)
  // so mini-icons keep native ~7.5-8pt padding inside the scaled 51pt folder frame.
  SEL fvSel = sel_registerName("folderIconVisualConfiguration");
  if (gConf.iconScale > 0.4 && gConf.iconScale < 1.2 && [cfg respondsToSelector:fvSel]) {
    id fv = ((id (*)(id, SEL))objc_msgSend)(cfg, fvSel);
    if (fv) {
      const char *pairs[2][2] = {
        {"gridCellSize", "setGridCellSize:"},
        {"gridCellSpacing", "setGridCellSpacing:"},
      };
      const double scales[2] = {gConf.iconScale * 0.90, gConf.iconScale};
      for (int i = 0; i < 2; ++i) {
        SEL gs = sel_registerName(pairs[i][0]);
        SEL ss = sel_registerName(pairs[i][1]);
        if ([fv respondsToSelector:gs] && [fv respondsToSelector:ss]) {
          Method gm = class_getInstanceMethod(object_getClass(fv), gs);
          const char *enc = gm ? method_getTypeEncoding(gm) : NULL;
          if (enc && strstr(enc, "dd")) {
            CGSize orig = ((CGSize (*)(id, SEL))objc_msgSend)(fv, gs);
            if (orig.width > 0 && orig.height > 0) {
              CGSize adj = CGSizeMake(floor(orig.width * scales[i] * 2.0) * 0.5,
                                      floor(orig.height * scales[i] * 2.0) * 0.5);
              ((void (*)(id, SEL, CGSize))objc_msgSend)(fv, ss, adj);
              duoLog([NSString stringWithFormat:@"  -> %@.fv %s %.1fx%.1f -> %.1fx%.1f",
                  locStr, pairs[i][0], orig.width, orig.height, adj.width, adj.height]);
            }
          }
        }
      }
    }
  }

  if ([locStr isEqualToString:@"SBIconLocationRoot"] ||
      [locStr isEqualToString:@"SBIconLocationRootWithWidgets"]) {
    scaleIconImageInfo(cfg, gConf.iconScale, locStr);
    adjustRootVisualConfig(cfg, locStr);
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.ltop, gConf.lleft, gConf.lbottom, gConf.lright);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> %@ lIns=(%.1f,%.1f,%.1f,%.1f)",
          locStr, adj.top, adj.left, adj.bottom, adj.right]);
    }
    if ([cfg respondsToSelector:setPInsSel]) {
      UIEdgeInsets padj = UIEdgeInsetsMake(gConf.ptop, gConf.pleft, gConf.pbottom, gConf.pright);
      callSetInsets(cfg, setPInsSel, padj);
      duoLog([NSString stringWithFormat:@"  -> %@ pIns=(%.1f,%.1f,%.1f,%.1f)",
          locStr, padj.top, padj.left, padj.bottom, padj.right]);
    }
  } else if ([locStr isEqualToString:@"SBIconLocationTodayView"]) {
    scaleIconImageInfo(cfg, gConf.iconScale, locStr);
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.ttop, gConf.tleft, gConf.tbottom, gConf.tright);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> todayView lIns=(%.1f,%.1f,%.1f,%.1f)",
          adj.top, adj.left, adj.bottom, adj.right]);
    }
    if ([cfg respondsToSelector:setPInsSel]) {
      UIEdgeInsets padj = UIEdgeInsetsMake(gConf.ptop, gConf.pleft, gConf.pbottom, gConf.pright);
      callSetInsets(cfg, setPInsSel, padj);
    }
  } else if ([locStr isEqualToString:@"SBIconLocationDock"]) {
    scaleIconImageInfo(cfg, gConf.dockScale, locStr);
    if (gConf.dockCols > 0 && [cfg respondsToSelector:setLColsSel])
      callSetUInt(cfg, setLColsSel, (NSUInteger)gConf.dockCols);
    if (gConf.dockRows > 0 && [cfg respondsToSelector:setLRowsSel])
      callSetUInt(cfg, setLRowsSel, (NSUInteger)gConf.dockRows);
    SEL setLSizeSel = sel_registerName("setLandscapeListSizeForIconSpacingCalculation:");
    if (gConf.dockListH > 100.0 && [cfg respondsToSelector:setLSizeSel]) {
      Method sm = class_getInstanceMethod(object_getClass(cfg), setLSizeSel);
      const char *enc = sm ? method_getTypeEncoding(sm) : NULL;
      if (enc && strstr(enc, "dd")) {
        CGSize sz = CGSizeMake(gConf.dockWidth > 40.0 ? gConf.dockWidth : 76.0, gConf.dockListH);
        ((void (*)(id, SEL, CGSize))objc_msgSend)(cfg, setLSizeSel, sz);
        duoLog([NSString stringWithFormat:@"  -> dock lListSize=(%.1f,%.1f)", sz.width, sz.height]);
      }
    }
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.dockTop, gConf.dockLeft, gConf.dockBottom, gConf.dockRight);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> dock %dx%d lIns=(%.1f,%.1f,%.1f,%.1f)",
          gConf.dockCols, gConf.dockRows, adj.top, adj.left, adj.bottom, adj.right]);
    }
  }
  return layout;
}

static void hookMethodSafe(Class cls, const char *selName, IMP replacement, IMP *origOut, const char *reqEnc) {
  if (!cls) return;
  SEL sel = sel_registerName(selName);
  Method m = class_getInstanceMethod(cls, sel);
  if (!m) return;
  const char *enc = method_getTypeEncoding(m);
  if (reqEnc && (!enc || !strstr(enc, reqEnc))) return;
  *origOut = method_getImplementation(m);
  if (!class_addMethod(cls, sel, replacement, enc)) {
    *origOut = method_setImplementation(m, replacement);
  }
}

__attribute__((constructor)) static void installDuoLayout(void) {
  const char *name = getprogname();
  if (!name || strcmp(name, "SpringBoard") != 0) return;
  loadConf();
  dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome",
         RTLD_LAZY | RTLD_LOCAL);
  dlopen("/System/Library/PrivateFrameworks/SpringBoard.framework/SpringBoard",
         RTLD_LAZY | RTLD_LOCAL);
  hookMethodSafe(objc_lookUpClass("SBHDefaultIconListLayoutProvider"),
      "layoutForIconLocation:", (IMP)hookedLayoutForIconLocation, &gOrigLayoutForLocation, NULL);
  Class gridLayout = objc_lookUpClass("SBIconListGridLayout");
  hookMethodSafe(gridLayout, "iconImageInfoForGridSizeClass:orientation:",
      (IMP)hookedGridInfoForClassOrient, &gOrigGridInfoForClassOrient, "dd}dd");
  hookMethodSafe(gridLayout, "iconImageInfoForGridSizeClass:",
      (IMP)hookedGridInfoForClass, &gOrigGridInfoForClass, "dd}dd");
  hookMethodSafe(objc_lookUpClass("SBRootFolderView"),
      "layoutSubviews", (IMP)hookedRootLayoutSubviews, &gOrigRootLayoutSubviews, NULL);
  hookMethodSafe(objc_lookUpClass("SBFolderView"),
      "scrollViewDidScroll:", (IMP)hookedFolderScrollViewDidScroll, &gOrigFolderScrollDidScroll, NULL);
  hookMethodSafe(objc_lookUpClass("SBDockView"),
      "layoutSubviews", (IMP)hookedDockViewLayoutSubviews, &gOrigDockViewLayoutSubviews, NULL);
  hookMethodSafe(objc_lookUpClass("SBSearchBackdropView"),
      "layoutSubviews", (IMP)hookedBackdropLayoutSubviews, &gOrigBackdropLayoutSubviews, NULL);
  hookMethodSafe(objc_lookUpClass("SBDockIconListView"),
      "layoutSubviews", (IMP)hookedDockListLayoutSubviews, &gOrigDockListLayoutSubviews, NULL);
  Class libSearchCls = objc_lookUpClass("SBHLibrarySearchController");
  hookMethodSafe(libSearchCls,
      "viewDidLayoutSubviews", (IMP)hookedLibSearchViewDidLayoutSubviews, &gOrigLibSearchLayout, NULL);
  hookMethodSafe(libSearchCls,
      "setActive:animated:", (IMP)hookedLibSearchSetActiveAnim, &gOrigLibSearchSetActiveAnim, NULL);
  hookMethodSafe(libSearchCls,
      "setActive:", (IMP)hookedLibSearchSetActive, &gOrigLibSearchSetActive, NULL);
  hookMethodSafe(libSearchCls,
      "searchBarCancelButtonClicked:", (IMP)hookedLibSearchCancel, &gOrigLibSearchCancel, NULL);
  Class searchFieldCls = objc_lookUpClass("SBHSearchTextField");
  hookMethodSafe(searchFieldCls, "becomeFirstResponder", (IMP)hookedSearchFieldBecome, &gOrigSearchFieldBecome, NULL);
  hookMethodSafe(searchFieldCls, "resignFirstResponder", (IMP)hookedSearchFieldResign, &gOrigSearchFieldResign, NULL);
  hookMethodSafe(searchFieldCls, "setFrame:", (IMP)hookedSearchBarSetFrame, &gOrigSearchBarSetFrame, NULL);
  hookMethodSafe(searchFieldCls, "setBounds:", (IMP)hookedSearchBarSetBounds, &gOrigSearchBarSetBounds, NULL);
  hookMethodSafe(searchFieldCls, "setCenter:", (IMP)hookedSearchBarSetCenter, &gOrigSearchBarSetCenter, NULL);
  hookMethodSafe(objc_lookUpClass("_UIStatusBar"),
      "layoutSubviews", (IMP)hookedStatusBarLayoutSubviews, &gOrigStatusBarLayoutSubviews, NULL);
  Class sbAppCls = objc_lookUpClass("SBApplication");
  hookMethodSafe(sbAppCls,
      "_classicModeFromSupportedTypes", (IMP)hookedClassicModeFromSupportedTypes,
      &gOrigClassicModeFromSupportedTypes, NULL);
  hookMethodSafe(sbAppCls,
      "supportsVerticalBars", (IMP)hookedAppSupportsVerticalBars,
      &gOrigAppSupportsVerticalBars, NULL);
  // Find the UIKit scene-settings bar-position class that implements setSystemProvidesVerticalBars:
  unsigned int clsCount = 0;
  Class *allClasses = objc_copyClassList(&clsCount);
  SEL sysVBarSel = sel_registerName("setSystemProvidesVerticalBars:");
  if (allClasses) {
    for (unsigned int i = 0; i < clsCount; i++) {
      Class c = allClasses[i];
      if (!gOrigSetSysProvidesVBars && class_getInstanceMethod(c, sysVBarSel)) {
        const char *cn = class_getName(c);
        if (cn && (strstr(cn, "BarPosition") || strstr(cn, "SceneSettings") || strstr(cn, "VerticalBar"))) {
          hookMethodSafe(c, "setSystemProvidesVerticalBars:",
              (IMP)hookedSetSysProvidesVBars, &gOrigSetSysProvidesVBars, NULL);
          hookMethodSafe(c, "setBarPositionResolver:",
              (IMP)hookedSetBarPosResolver, &gOrigSetBarPosResolver, NULL);
          duoLog([NSString stringWithFormat:@"  -> [vbar] hooked %s", cn]);
          break;
        }
      }
    }
    free(allClasses);
  }
  duoLog([NSString stringWithFormat:
      @"installed DuoLayout (4+4 icon=%.2f widget=%.2f dock=%.2f dockW=%.1f clipR=%.1f hooks=%d/%d/%d/%d/%d/%d/%d/%d/%d/%d)",
      gConf.iconScale, gConf.widgetScale, gConf.dockScale, gConf.dockWidth, gConf.clipRight,
      gOrigGridInfoForClassOrient != NULL, gOrigGridInfoForClass != NULL,
      gOrigRootLayoutSubviews != NULL, gOrigFolderScrollDidScroll != NULL,
      gOrigDockListLayoutSubviews != NULL, gOrigLibSearchLayout != NULL,
      gOrigSearchBarSetFrame != NULL, gOrigSearchBarSetBounds != NULL,
      gOrigStatusBarLayoutSubviews != NULL, gOrigClassicModeFromSupportedTypes != NULL]);
}
