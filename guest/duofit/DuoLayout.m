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
  double dockScale;
  double ltop, lleft, lbottom, lright;
  double ttop, tleft, tbottom, tright;
  int dockCols;
  int dockRows;
  double dockTop, dockLeft, dockBottom, dockRight;
  double dockWidth;
  double dockBgTop, dockBgLeft, dockBgBottom, dockBgRight;
  double dockListTop, dockListLeft, dockListBottom, dockListRight;
  double dockListH;
  double clipRight;
} DuoLayoutConf;

static DuoLayoutConf gConf = {
  .iconScale = 0.78,
  .widgetScale = 0.80,
  .dockScale = 0.74,
  .ltop = 48.0,
  .lleft = 42.0,
  .lbottom = 66.0,
  .lright = 14.0,
  .ttop = 48.0,
  .tleft = 34.0,
  .tbottom = 66.0,
  .tright = 34.0,
  .dockCols = 1,
  .dockRows = 4,
  .dockTop = 10.0,
  .dockLeft = 8.0,
  .dockBottom = 10.0,
  .dockRight = 8.0,
  .dockWidth = 76.0,
  .dockBgTop = 6.0,
  .dockBgLeft = 154.0,
  .dockBgBottom = 12.0,
  .dockBgRight = 225.0,
  .dockListTop = 0.0,
  .dockListLeft = 0.0,
  .dockListBottom = 12.0,
  .dockListRight = 0.0,
  .dockListH = 260.0,
  .clipRight = 110.0,
};

static IMP gOrigLayoutForLocation = NULL;
static IMP gOrigGridInfoForClassOrient = NULL;
static IMP gOrigGridInfoForClass = NULL;
static IMP gOrigRootLayoutSubviews = NULL;
static IMP gOrigFolderScrollDidScroll = NULL;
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
    else if (strcmp(key, "dock_scale") == 0) gConf.dockScale = val;
    else if (strcmp(key, "ltop") == 0) gConf.ltop = val;
    else if (strcmp(key, "lleft") == 0) gConf.lleft = val;
    else if (strcmp(key, "lbottom") == 0) gConf.lbottom = val;
    else if (strcmp(key, "lright") == 0) gConf.lright = val;
    else if (strcmp(key, "ttop") == 0) gConf.ttop = val;
    else if (strcmp(key, "tleft") == 0) gConf.tleft = val;
    else if (strcmp(key, "tbottom") == 0) gConf.tbottom = val;
    else if (strcmp(key, "tright") == 0) gConf.tright = val;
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

  DuoIconImageInfo next = info;
  next.size.width = floor(info.size.width * gConf.widgetScale);
  next.size.height = floor(info.size.height * gConf.widgetScale);
  next.continuousCornerRadius = floor(info.continuousCornerRadius * gConf.widgetScale);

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

static void syncScrollMask(UIScrollView *sv, CGFloat viewWidth) {
  CALayer *mask = objc_getAssociatedObject(sv, kScrollMaskKey);
  if (!mask) return;
  CGRect sb = sv.bounds;
  CGFloat clip = (CGFloat)gConf.clipRight;
  CGFloat maxX = sv.contentSize.width - sb.size.width;
  if (maxX > 100.0) {
    CGFloat distToEnd = maxX - sb.origin.x;
    CGFloat fadeSpan = viewWidth * 0.45;
    if (distToEnd <= 20.0) {
      clip = 0.0;
    } else if (distToEnd < fadeSpan) {
      clip = clip * ((distToEnd - 20.0) / (fadeSpan - 20.0));
    }
  }
  CGFloat visW = viewWidth - clip;
  if (visW < 200.0) visW = viewWidth;
  [CATransaction begin];
  [CATransaction setDisableActions:YES];
  mask.frame = CGRectMake(sb.origin.x, sb.origin.y, visW, sb.size.height);
  [CATransaction commit];
}

static void centerPageControl(id folderView, CGSize rootSize) {
  SEL pcSel = sel_registerName("pageControl");
  if (![folderView respondsToSelector:pcSel]) return;
  UIView *pc = ((id (*)(id, SEL))objc_msgSend)(folderView, pcSel);
  if (![pc isKindOfClass:[UIView class]]) return;
  CGFloat targetX = (rootSize.width - (CGFloat)gConf.dockWidth) * 0.5;
  CGPoint c = pc.center;
  if (fabs(c.x - targetX) > 20.0) {
    pc.center = CGPointMake(targetX, c.y);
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
    centerPageControl(self, sv.bounds.size);
  }
}

static void compactDockListFrame(id rootFolderView, CGSize rootSize) {
  SEL dlSel = sel_registerName("dockListView");
  if (![rootFolderView respondsToSelector:dlSel]) return;
  UIView *dlv = ((id (*)(id, SEL))objc_msgSend)(rootFolderView, dlSel);
  if (![dlv isKindOfClass:[UIView class]]) return;

  CGRect f = dlv.frame;
  static BOOL loggedDL = NO;
  if (!loggedDL) {
    loggedDL = YES;
    duoLog([NSString stringWithFormat:@"  -> dockListView orig frame=(%.1f,%.1f,%.1f,%.1f) root=(%.1f,%.1f)",
        f.origin.x, f.origin.y, f.size.width, f.size.height, rootSize.width, rootSize.height]);
  }
  CGFloat pillTop = (CGFloat)gConf.dockBgRight + 8.0;
  CGFloat pillBottom = (CGFloat)gConf.dockBgLeft + 8.0;
  CGFloat pillSpan = rootSize.height - pillTop - pillBottom;
  if (pillSpan < 180.0 || pillSpan > rootSize.height - 20.0) return;

  if (f.size.height > 320.0 && f.size.width < 160.0) {
    // Vertical (unrotated) coordinate space inside dockView.
    CGRect nf = CGRectMake(f.origin.x, pillTop, f.size.width, pillSpan);
    if (fabs(nf.origin.y - f.origin.y) > 0.5 || fabs(nf.size.height - f.size.height) > 0.5) {
      dlv.frame = nf;
      [dlv setNeedsLayout];
    }
  } else if (f.size.width > 320.0 && f.size.height < 160.0) {
    // Rotated 90-deg coordinate space inside dockView.
    CGRect nf = CGRectMake(pillBottom, f.origin.y, pillSpan, f.size.height);
    if (fabs(nf.origin.x - f.origin.x) > 0.5 || fabs(nf.size.width - f.size.width) > 0.5) {
      dlv.frame = nf;
      [dlv setNeedsLayout];
    }
  }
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
  BOOL shouldClip = (b.size.width > b.size.height && b.size.width >= 700.0 &&
                     gConf.clipRight > 0.0 && innerIsShorterThanNative(NULL, NULL));
  if (!shouldClip) {
    if (objc_getAssociatedObject(sv, kScrollMaskKey)) {
      sv.layer.mask = nil;
      objc_setAssociatedObject(sv, kScrollMaskKey, nil, OBJC_ASSOCIATION_ASSIGN);
    }
    return;
  }

  compactDockListFrame(self, b.size);
  centerPageControl(self, b.size);

  CALayer *mask = objc_getAssociatedObject(sv, kScrollMaskKey);
  if (!mask) {
    mask = [CALayer layer];
    mask.backgroundColor = [UIColor blackColor].CGColor;
    objc_setAssociatedObject(sv, kScrollMaskKey, mask, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    sv.layer.mask = mask;
    duoLog([NSString stringWithFormat:@"  -> SBRootFolderView installed scroll mask clipRight=%.1f (visW=%.1f)",
        gConf.clipRight, b.size.width - gConf.clipRight]);
  }
  syncScrollMask(sv, b.size.width);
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
  NSString *locStr = [location isKindOfClass:[NSString class]] ? (NSString *)location : @"";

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
  } else if ([locStr isEqualToString:@"SBIconLocationTodayView"]) {
    scaleIconImageInfo(cfg, gConf.iconScale, locStr);
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.ttop, gConf.tleft, gConf.tbottom, gConf.tright);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> todayView lIns=(%.1f,%.1f,%.1f,%.1f)",
          adj.top, adj.left, adj.bottom, adj.right]);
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
  duoLog([NSString stringWithFormat:
      @"installed DuoLayout (4+4 icon=%.2f widget=%.2f dock=%.2f dockW=%.1f clipR=%.1f hooks=%d/%d/%d/%d)",
      gConf.iconScale, gConf.widgetScale, gConf.dockScale, gConf.dockWidth, gConf.clipRight,
      gOrigGridInfoForClassOrient != NULL, gOrigGridInfoForClass != NULL,
      gOrigRootLayoutSubviews != NULL, gOrigFolderScrollDidScroll != NULL]);
}
