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
} DuoLayoutConf;

static DuoLayoutConf gConf = {
  .iconScale = 0.78,
  .widgetScale = 0.78,
  .dockScale = 0.80,
  .ltop = 34.0,
  .lleft = 14.0,
  .lbottom = 46.0,
  .lright = 14.0,
  .ttop = 34.0,
  .tleft = 14.0,
  .tbottom = 46.0,
  .tright = 14.0,
  .dockCols = 1,
  .dockRows = 4,
  .dockTop = 12.0,
  .dockLeft = 8.0,
  .dockBottom = 12.0,
  .dockRight = 8.0,
  .dockWidth = 84.0,
  .dockBgTop = 125.0,
  .dockBgLeft = 6.0,
  .dockBgBottom = 65.0,
  .dockBgRight = 10.0,
  .dockListTop = 10.0,
  .dockListLeft = 6.0,
  .dockListBottom = 10.0,
  .dockListRight = 6.0,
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

static void logObjMethods(id obj, NSString *label) {
  unsigned int count = 0;
  Method *methods = class_copyMethodList(object_getClass(obj), &count);
  NSMutableArray<NSString *> *names = [NSMutableArray array];
  for (unsigned int i = 0; i < count && names.count < 35; i++) {
    [names addObject:NSStringFromSelector(method_getName(methods[i]))];
  }
  free(methods);
  duoLog([NSString stringWithFormat:@"    %@ methods(%u): %@",
      label, count, [names componentsJoinedByString:@", "]]);
}

static NSArray<NSString *> *knownGridSizeClasses(void) {
  return @[
    @"SBHIconGridSizeClassDefault",
    @"SBHIconGridSizeClassSmall",
    @"SBHIconGridSizeClassMedium",
    @"SBHIconGridSizeClassLarge",
    @"SBHIconGridSizeClassExtraLarge",
    @"SBHIconGridSizeClassExtraLargePortrait",
  ];
}

static id scaleWidgetInfoMap(id map, double factor, NSString *tag) {
  if (!map || !(factor > 0.4 && factor < 1.2)) return nil;
  NSString *clsName = NSStringFromClass([map class]);
  NSString *desc = [map description];
  if (desc.length > 220) desc = [[desc substringToIndex:220] stringByAppendingString:@"..."];
  duoLog([NSString stringWithFormat:@"  -> %@ class=%@ desc=%@", tag, clsName, desc]);

  if ([map isKindOfClass:[NSDictionary class]]) {
    NSDictionary *dict = (NSDictionary *)map;
    NSMutableDictionary *mut = [dict mutableCopy];
    int changed = 0;
    for (id key in [dict allKeys]) {
      id val = dict[key];
      if (![val isKindOfClass:[NSValue class]]) continue;
      NSValue *nv = (NSValue *)val;
      NSUInteger sz = 0;
      NSGetSizeAndAlignment([nv objCType], &sz, NULL);
      if (sz != sizeof(DuoIconImageInfo)) continue;
      DuoIconImageInfo wi;
      [nv getValue:&wi];
      if (wi.size.width <= 0 || wi.size.height <= 0) continue;
      DuoIconImageInfo nw = wi;
      nw.size.width = floor(wi.size.width * factor);
      nw.size.height = floor(wi.size.height * factor);
      nw.continuousCornerRadius = floor(wi.continuousCornerRadius * factor);
      mut[key] = [NSValue valueWithBytes:&nw objCType:[nv objCType]];
      changed++;
    }
    duoLog([NSString stringWithFormat:@"  -> %@ scaled %d dict entries x%.2f", tag, changed, factor]);
    return changed > 0 ? mut : nil;
  }

  if (![map respondsToSelector:@selector(mutableCopy)]) return nil;
  id mut = [map mutableCopy];
  SEL getInfoSel = sel_registerName("iconImageInfoForGridSizeClass:");
  SEL setInfoSel = sel_registerName("setIconImageInfo:forGridSizeClass:");
  if ([mut respondsToSelector:getInfoSel] && [mut respondsToSelector:setInfoSel]) {
    Method gm = class_getInstanceMethod(object_getClass(mut), getInfoSel);
    const char *enc = gm ? method_getTypeEncoding(gm) : NULL;
    if (enc && strstr(enc, "dd}dd")) {
      int changed = 0;
      for (NSString *gsc in knownGridSizeClasses()) {
        DuoIconImageInfo wi = ((DuoIconImageInfo (*)(id, SEL, id))objc_msgSend)(map, getInfoSel, gsc);
        if (wi.size.width <= 0 || wi.size.height <= 0) continue;
        DuoIconImageInfo nw = wi;
        nw.size.width = floor(wi.size.width * factor);
        nw.size.height = floor(wi.size.height * factor);
        nw.continuousCornerRadius = floor(wi.continuousCornerRadius * factor);
        ((void (*)(id, SEL, DuoIconImageInfo, id))objc_msgSend)(mut, setInfoSel, nw, gsc);
        duoLog([NSString stringWithFormat:@"    %@ [%@] %.1fx%.1f -> %.1fx%.1f",
            tag, gsc, wi.size.width, wi.size.height, nw.size.width, nw.size.height]);
        changed++;
      }
      if (changed > 0) return mut;
    }
  }
  logObjMethods(mut, tag);
  return nil;
}

static void scaleWidgetScaleFactors(id cfg, SEL getSel, SEL setSel, double factor, NSString *tag) {
  if (!(factor > 0.4 && factor < 1.2)) return;
  if (![cfg respondsToSelector:getSel] || ![cfg respondsToSelector:setSel]) return;
  id sf = ((id (*)(id, SEL))objc_msgSend)(cfg, getSel);
  if (!sf) return;
  NSString *clsName = NSStringFromClass([sf class]);
  NSString *desc = [sf description];
  if (desc.length > 220) desc = [[desc substringToIndex:220] stringByAppendingString:@"..."];
  duoLog([NSString stringWithFormat:@"  -> %@ class=%@ desc=%@", tag, clsName, desc]);
  if ([sf isKindOfClass:[NSDictionary class]]) {
    NSDictionary *dict = (NSDictionary *)sf;
    NSMutableDictionary *mut = [dict mutableCopy];
    int changed = 0;
    for (id key in [dict allKeys]) {
      id val = dict[key];
      if (![val isKindOfClass:[NSNumber class]]) continue;
      double cur = [(NSNumber *)val doubleValue];
      if (cur <= 0) cur = 1.0;
      mut[key] = @(cur * factor);
      changed++;
    }
    if (changed > 0) {
      ((void (*)(id, SEL, id))objc_msgSend)(cfg, setSel, mut);
      duoLog([NSString stringWithFormat:@"  -> %@ scaled %d factor entries x%.2f", tag, changed, factor]);
    }
  } else {
    logObjMethods(sf, tag);
  }
}

static void scaleIconImageInfo(id cfg, double iconFactor, double widgetFactor, NSString *tag) {
  if (iconFactor > 0.4 && iconFactor < 1.2) {
    SEL getSel = sel_registerName("iconImageInfo");
    SEL setSel = sel_registerName("setIconImageInfo:");
    if ([cfg respondsToSelector:getSel] && [cfg respondsToSelector:setSel]) {
      Method gm = class_getInstanceMethod(object_getClass(cfg), getSel);
      const char *enc = gm ? method_getTypeEncoding(gm) : NULL;
      if (enc && strstr(enc, "dd}dd")) {
        DuoIconImageInfo info = ((DuoIconImageInfo (*)(id, SEL))objc_msgSend)(cfg, getSel);
        if (info.size.width > 0 && info.size.height > 0) {
          DuoIconImageInfo next = info;
          next.size.width = floor(info.size.width * iconFactor);
          next.size.height = floor(info.size.height * iconFactor);
          next.continuousCornerRadius = floor(info.continuousCornerRadius * iconFactor);
          ((void (*)(id, SEL, DuoIconImageInfo))objc_msgSend)(cfg, setSel, next);
          duoLog([NSString stringWithFormat:@"  -> %@ iconInfo %.1fx%.1f (r=%.1f) -> %.1fx%.1f (r=%.1f)",
              tag, info.size.width, info.size.height, info.continuousCornerRadius,
              next.size.width, next.size.height, next.continuousCornerRadius]);
        }
      }
    }
  }

  if (widgetFactor > 0.4 && widgetFactor < 1.2) {
    struct { const char *getName; const char *setName; const char *label; } maps[] = {
      {"iconGridSizeClassIconImageInfos", "setIconGridSizeClassIconImageInfos:", "pWidgets"},
      {"landscapeIconGridSizeClassIconImageInfos", "setLandscapeIconGridSizeClassIconImageInfos:", "lWidgets"},
    };
    for (size_t i = 0; i < 2; i++) {
      SEL gs = sel_registerName(maps[i].getName);
      SEL ss = sel_registerName(maps[i].setName);
      if (![cfg respondsToSelector:gs] || ![cfg respondsToSelector:ss]) continue;
      id map = ((id (*)(id, SEL))objc_msgSend)(cfg, gs);
      if (!map) continue;
      NSString *mtag = [NSString stringWithFormat:@"%@.%s", tag, maps[i].label];
      id scaled = scaleWidgetInfoMap(map, widgetFactor, mtag);
      if (scaled) {
        ((void (*)(id, SEL, id))objc_msgSend)(cfg, ss, scaled);
      }
    }
    // Also scale cfg-level per-size-class iconImageInfo if directly supported on cfg.
    SEL cfgGet = sel_registerName("iconImageInfoForGridSizeClass:");
    SEL cfgSet = sel_registerName("setIconImageInfo:forGridSizeClass:");
    if ([cfg respondsToSelector:cfgGet] && [cfg respondsToSelector:cfgSet]) {
      Method gm = class_getInstanceMethod(object_getClass(cfg), cfgGet);
      const char *enc = gm ? method_getTypeEncoding(gm) : NULL;
      if (enc && strstr(enc, "dd}dd")) {
        for (NSString *gsc in knownGridSizeClasses()) {
          if ([gsc isEqualToString:@"SBHIconGridSizeClassDefault"]) continue;
          DuoIconImageInfo wi = ((DuoIconImageInfo (*)(id, SEL, id))objc_msgSend)(cfg, cfgGet, gsc);
          if (wi.size.width <= 0 || wi.size.height <= 0) continue;
          DuoIconImageInfo nw = wi;
          nw.size.width = floor(wi.size.width * widgetFactor);
          nw.size.height = floor(wi.size.height * widgetFactor);
          nw.continuousCornerRadius = floor(wi.continuousCornerRadius * widgetFactor);
          ((void (*)(id, SEL, DuoIconImageInfo, id))objc_msgSend)(cfg, cfgSet, nw, gsc);
          duoLog([NSString stringWithFormat:@"    %@.cfg[%@] %.1fx%.1f -> %.1fx%.1f",
              tag, gsc, wi.size.width, wi.size.height, nw.size.width, nw.size.height]);
        }
      }
    }
    scaleWidgetScaleFactors(cfg,
        sel_registerName("landscapeIconGridSizeClassWidgetScaleFactors"),
        sel_registerName("setLandscapeIconGridSizeClassWidgetScaleFactors:"),
        widgetFactor, [NSString stringWithFormat:@"%@.lWidgetSF", tag]);
  }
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
    scaleIconImageInfo(cfg, gConf.iconScale, gConf.widgetScale, locStr);
    adjustRootVisualConfig(cfg, locStr);
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.ltop, gConf.lleft, gConf.lbottom, gConf.lright);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> %@ lIns=(%.1f,%.1f,%.1f,%.1f)",
          locStr, adj.top, adj.left, adj.bottom, adj.right]);
    }
  } else if ([locStr isEqualToString:@"SBIconLocationTodayView"]) {
    scaleIconImageInfo(cfg, gConf.iconScale, gConf.widgetScale, locStr);
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.ttop, gConf.tleft, gConf.tbottom, gConf.tright);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> todayView lIns=(%.1f,%.1f,%.1f,%.1f)",
          adj.top, adj.left, adj.bottom, adj.right]);
    }
  } else if ([locStr isEqualToString:@"SBIconLocationDock"]) {
    scaleIconImageInfo(cfg, gConf.dockScale, 0.0, locStr);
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
  duoLog([NSString stringWithFormat:@"installed DuoLayout (native 4+4 icon=%.2f widget=%.2f dock=%.2f dockW=%.1f)",
      gConf.iconScale, gConf.widgetScale, gConf.dockScale, gConf.dockWidth]);
}
