// SPDX-License-Identifier: GPL-3.0-or-later
#import <Foundation/Foundation.h>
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
  double dockScale;
  double ltop, lleft, lbottom, lright;
  double ttop, tleft, tbottom, tright;
  int dockCols;
  int dockRows;
  double dockTop, dockLeft, dockBottom, dockRight;
} DuoLayoutConf;

static DuoLayoutConf gConf = {
  .iconScale = 0.80,
  .dockScale = 0.82,
  .ltop = 44.0,
  .lleft = 6.0,
  .lbottom = 58.0,
  .lright = 6.0,
  .ttop = 44.0,
  .tleft = 6.0,
  .tbottom = 58.0,
  .tright = 6.0,
  .dockCols = 1,
  .dockRows = 4,
  .dockTop = 65.0,
  .dockLeft = 8.0,
  .dockBottom = 185.0,
  .dockRight = -4.0,
};

static IMP gOrigLayoutForLocation = NULL;
static const void *kAdjustedKey = &kAdjustedKey;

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

static void callSetInsets(id obj, SEL sel, UIEdgeInsets val) {
  ((void (*)(id, SEL, UIEdgeInsets))objc_msgSend)(obj, sel, val);
}

static void scaleIconImageInfo(id cfg, double factor, NSString *tag) {
  if (!(factor > 0.4 && factor < 1.2)) return;
  SEL getSel = sel_registerName("iconImageInfo");
  SEL setSel = sel_registerName("setIconImageInfo:");
  if (![cfg respondsToSelector:getSel] || ![cfg respondsToSelector:setSel]) return;
  Method gm = class_getInstanceMethod(object_getClass(cfg), getSel);
  const char *enc = gm ? method_getTypeEncoding(gm) : NULL;
  if (!enc || !strstr(enc, "dd}dd")) return;

  DuoIconImageInfo info = ((DuoIconImageInfo (*)(id, SEL))objc_msgSend)(cfg, getSel);
  if (info.size.width <= 0 || info.size.height <= 0) return;
  DuoIconImageInfo next = info;
  next.size.width = floor(info.size.width * factor);
  next.size.height = floor(info.size.height * factor);
  next.continuousCornerRadius = floor(info.continuousCornerRadius * factor);
  ((void (*)(id, SEL, DuoIconImageInfo))objc_msgSend)(cfg, setSel, next);
  duoLog([NSString stringWithFormat:@"  -> %@ iconInfo %.1fx%.1f (r=%.1f) -> %.1fx%.1f (r=%.1f)",
      tag, info.size.width, info.size.height, info.continuousCornerRadius,
      next.size.width, next.size.height, next.continuousCornerRadius]);

  // Also scale widget size-class icon image infos (2x2, 4x2, 4x4) if present on cfg.
  SEL mapGetSel = sel_registerName("iconGridSizeClassIconImageInfos");
  SEL mapSetSel = sel_registerName("setIconGridSizeClassIconImageInfos:");
  if ([cfg respondsToSelector:mapGetSel] && [cfg respondsToSelector:mapSetSel]) {
    id map = ((id (*)(id, SEL))objc_msgSend)(cfg, mapGetSel);
    if (map && [map respondsToSelector:@selector(mutableCopy)]) {
      id mut = [map mutableCopy];
      SEL enumSel = sel_registerName("enumerateIconImageInfosUsingBlock:");
      SEL setForClassSel = sel_registerName("setIconImageInfo:forGridSizeClass:");
      if ([mut respondsToSelector:enumSel] && [mut respondsToSelector:setForClassSel]) {
        void (^blk)(NSString *, DuoIconImageInfo, BOOL *) = ^(NSString *cls, DuoIconImageInfo wi, BOOL *stop) {
          (void)stop;
          if (wi.size.width <= 0 || wi.size.height <= 0) return;
          DuoIconImageInfo nw = wi;
          nw.size.width = floor(wi.size.width * factor);
          nw.size.height = floor(wi.size.height * factor);
          nw.continuousCornerRadius = floor(wi.continuousCornerRadius * factor);
          ((void (*)(id, SEL, DuoIconImageInfo, id))objc_msgSend)(mut, setForClassSel, nw, cls);
        };
        ((void (*)(id, SEL, id))objc_msgSend)(map, enumSel, blk);
        ((void (*)(id, SEL, id))objc_msgSend)(cfg, mapSetSel, mut);
        duoLog([NSString stringWithFormat:@"  -> %@ scaled widget size-class infos x%.2f", tag, factor]);
      }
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
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.dockTop, gConf.dockLeft, gConf.dockBottom, gConf.dockRight);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> dock %dx%d lIns=(%.1f,%.1f,%.1f,%.1f)",
          gConf.dockCols, gConf.dockRows, adj.top, adj.left, adj.bottom, adj.right]);
    }
  }
  return layout;
}

__attribute__((constructor)) static void installDuoLayout(void) {
  const char *name = getprogname();
  if (!name || strcmp(name, "SpringBoard") != 0) return;
  loadConf();
  dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome",
         RTLD_LAZY | RTLD_LOCAL);
  Class provider = objc_lookUpClass("SBHDefaultIconListLayoutProvider");
  if (!provider) return;
  SEL sel = sel_registerName("layoutForIconLocation:");
  Method m = class_getInstanceMethod(provider, sel);
  if (!m) return;
  gOrigLayoutForLocation = method_getImplementation(m);
  if (!class_addMethod(provider, sel, (IMP)hookedLayoutForIconLocation, method_getTypeEncoding(m))) {
    gOrigLayoutForLocation = method_setImplementation(m, (IMP)hookedLayoutForIconLocation);
  }
  duoLog([NSString stringWithFormat:@"installed DuoLayout (native 4+4 scaled icon=%.2f dock=%.2f)",
      gConf.iconScale, gConf.dockScale]);
}
