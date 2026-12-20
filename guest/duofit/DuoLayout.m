// SPDX-License-Identifier: GPL-3.0-or-later
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// SpringBoardHome layout adapter for iPhone Duo (D77, screenType 32) on shorter unfolded
// foldables (e.g. Galaxy Z Fold6 2007x2334 = 669x778 pt).
// - Caps landscape visible page slots to 1 (no multi-page overlap).
// - Uses a 6x4 landscape grid (24 slots, matching the 4x6 outer page model 1:1) spread across
//   the full unfolded width beside the right vertical Dock (1x4, centered in its pill).
// - Expands SBIconListView pointInside:withEvent: to match negative insets so tapping and
//   dragging icons in the rightmost columns and Dock always hit their targets reliably.
// - Supports live tuning via /private/var/idroid/duo-layout.conf without rebuilding the APK.

static const NSUInteger kDuoOuterScreenType = 31;  // iPhone XX (D76, used by SBIconModel capacity)
static const NSUInteger kDuoInnerScreenType = 32;  // iPhone XX (D77)
static const CGFloat kNativeInnerLongPt = 951.0;

typedef struct {
  int slots;
  int pcols;
  int prows;
  double ptop, pleft, pbottom, pright;
  int lcols;
  int lrows;
  double ltop, lleft, lbottom, lright;
  int dockCols;
  int dockRows;
  double dockTop, dockLeft, dockBottom, dockRight;
} DuoLayoutConf;

static DuoLayoutConf gConf = {
  .slots = 1,
  .pcols = 6,
  .prows = 6,
  .ptop = 54.0,
  .pleft = 28.0,
  .pbottom = 120.0,
  .pright = 28.0,
  .lcols = 6,
  .lrows = 6,
  .ltop = 46.0,
  .lleft = -12.0,
  .lbottom = 72.0,
  .lright = -240.0,
  .dockCols = 1,
  .dockRows = 4,
  .dockTop = 45.0,
  .dockLeft = 8.0,
  .dockBottom = 185.0,
  .dockRight = -4.0,
};

static IMP gOrigLayoutForLocation = NULL;
static IMP gOrigPointInside = NULL;
static IMP gOrigGridSize = NULL;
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
    if (strcmp(key, "slots") == 0) gConf.slots = (int)val;
    else if (strcmp(key, "pcols") == 0) gConf.pcols = (int)val;
    else if (strcmp(key, "prows") == 0) gConf.prows = (int)val;
    else if (strcmp(key, "ptop") == 0) gConf.ptop = val;
    else if (strcmp(key, "pleft") == 0) gConf.pleft = val;
    else if (strcmp(key, "pbottom") == 0) gConf.pbottom = val;
    else if (strcmp(key, "pright") == 0) gConf.pright = val;
    else if (strcmp(key, "lcols") == 0) gConf.lcols = (int)val;
    else if (strcmp(key, "lrows") == 0) gConf.lrows = (int)val;
    else if (strcmp(key, "ltop") == 0) gConf.ltop = val;
    else if (strcmp(key, "lleft") == 0) gConf.lleft = val;
    else if (strcmp(key, "lbottom") == 0) gConf.lbottom = val;
    else if (strcmp(key, "lright") == 0) gConf.lright = val;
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

static UIEdgeInsets callInsets(id obj, SEL sel) {
  return ((UIEdgeInsets (*)(id, SEL))objc_msgSend)(obj, sel);
}

static void callSetInsets(id obj, SEL sel, UIEdgeInsets val) {
  ((void (*)(id, SEL, UIEdgeInsets))objc_msgSend)(obj, sel, val);
}

static NSUInteger hookedMaxVisibleLandscapeSlots(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  return innerIsShorterThanNative(NULL, NULL) ? (NSUInteger)gConf.slots : 2;
}

static BOOL hookedRotationChangesSlots(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  return innerIsShorterThanNative(NULL, NULL) && gConf.slots == 1 ? NO : YES;
}

static BOOL hookedPointInside(UIView *self, SEL _cmd, CGPoint point, UIEvent *event) {
  if (gOrigPointInside &&
      ((BOOL (*)(id, SEL, CGPoint, id))gOrigPointInside)(self, _cmd, point, event)) {
    return YES;
  }
  if (!innerIsShorterThanNative(NULL, NULL)) return NO;
  // Expand hit-test area to include icons placed outside self.bounds by negative insets
  // (e.g. rightmost columns when lright < 0, or top of vertical dock when dockTop < 0).
  CGRect b = self.bounds;
  SEL locSel = sel_registerName("iconLocation");
  NSString *loc = [self respondsToSelector:locSel]
      ? ((id (*)(id, SEL))objc_msgSend)(self, locSel)
      : nil;
  UIEdgeInsets expand = UIEdgeInsetsZero;
  if ([loc isKindOfClass:[NSString class]] &&
      ([loc isEqualToString:@"SBIconLocationRoot"] ||
       [loc isEqualToString:@"SBIconLocationRootWithWidgets"])) {
    expand = UIEdgeInsetsMake(
        MIN(0.0, gConf.ltop), MIN(0.0, gConf.lleft),
        MIN(0.0, gConf.lbottom), MIN(0.0, gConf.lright));
  } else if ([loc isKindOfClass:[NSString class]] &&
             [loc isEqualToString:@"SBIconLocationDock"]) {
    expand = UIEdgeInsetsMake(
        MIN(0.0, gConf.dockTop), MIN(0.0, gConf.dockLeft),
        MIN(0.0, gConf.dockBottom), MIN(0.0, gConf.dockRight));
  } else {
    return NO;
  }
  CGRect hitRect = UIEdgeInsetsInsetRect(b, expand);
  return CGRectContainsPoint(hitRect, point);
}

static id hookedLayoutForIconLocation(id self, SEL _cmd, id location) {
  id layout = ((id (*)(id, SEL, id))gOrigLayoutForLocation)(self, _cmd, location);
  if (!layout) return nil;

  SEL screenTypeSel = sel_registerName("screenType");
  if (![self respondsToSelector:screenTypeSel]) return layout;
  NSUInteger screenType = callUInt(self, screenTypeSel);

  CGFloat shortPt = 0, longPt = 0;
  BOOL narrow = innerIsShorterThanNative(&shortPt, &longPt);

  SEL cfgSel = sel_registerName("layoutConfiguration");
  if (![layout respondsToSelector:cfgSel]) return layout;
  id cfg = ((id (*)(id, SEL))objc_msgSend)(layout, cfgSel);
  if (!cfg) return layout;

  if (objc_getAssociatedObject(cfg, kAdjustedKey)) return layout;
  objc_setAssociatedObject(cfg, kAdjustedKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

  SEL pColsSel = sel_registerName("numberOfPortraitColumns");
  SEL pRowsSel = sel_registerName("numberOfPortraitRows");
  SEL setPColsSel = sel_registerName("setNumberOfPortraitColumns:");
  SEL setPRowsSel = sel_registerName("setNumberOfPortraitRows:");
  SEL lColsSel = sel_registerName("numberOfLandscapeColumns");
  SEL lRowsSel = sel_registerName("numberOfLandscapeRows");
  SEL setLColsSel = sel_registerName("setNumberOfLandscapeColumns:");
  SEL setLRowsSel = sel_registerName("setNumberOfLandscapeRows:");
  SEL pInsSel = sel_registerName("portraitLayoutInsets");
  SEL setPInsSel = sel_registerName("setPortraitLayoutInsets:");
  SEL lInsSel = sel_registerName("landscapeLayoutInsets");
  SEL setLInsSel = sel_registerName("setLandscapeLayoutInsets:");

  if (![cfg respondsToSelector:pColsSel] || ![cfg respondsToSelector:lColsSel]) return layout;

  NSUInteger pCols = callUInt(cfg, pColsSel);
  NSUInteger pRows = [cfg respondsToSelector:pRowsSel] ? callUInt(cfg, pRowsSel) : 0;
  NSUInteger lCols = callUInt(cfg, lColsSel);
  NSUInteger lRows = [cfg respondsToSelector:lRowsSel] ? callUInt(cfg, lRowsSel) : 0;
  UIEdgeInsets pIns = [cfg respondsToSelector:pInsSel] ? callInsets(cfg, pInsSel) : UIEdgeInsetsZero;
  UIEdgeInsets lIns = [cfg respondsToSelector:lInsSel] ? callInsets(cfg, lInsSel) : UIEdgeInsetsZero;

  NSString *locStr = [location isKindOfClass:[NSString class]] ? (NSString *)location : @"";
  duoLog([NSString stringWithFormat:
      @"loc=%@ st=%lu narrow=%d inner=%.0fx%.0f p=%lux%lu l=%lux%lu pIns=(%.1f,%.1f,%.1f,%.1f) lIns=(%.1f,%.1f,%.1f,%.1f)",
      locStr, (unsigned long)screenType, narrow ? 1 : 0, shortPt, longPt,
      (unsigned long)pCols, (unsigned long)pRows, (unsigned long)lCols, (unsigned long)lRows,
      pIns.top, pIns.left, pIns.bottom, pIns.right, lIns.top, lIns.left, lIns.bottom, lIns.right]);

  if (!narrow) return layout;

  // st=31 (D76) is returned by _SBHScreenTypeForCurrentDevice() and governs SBIconModel's
  // per-page grid capacity (outer screen itself uses st=17 on Fold6 390x958 pt). Raising
  // st=31's root capacity to pcols x prows (6x6 = 36 slots) lets the inner screen accept
  // drags into all 6x6 slots without snapping icons back to page 2.
  if (screenType == kDuoOuterScreenType) {
    if ([locStr isEqualToString:@"SBIconLocationRoot"] ||
        [locStr isEqualToString:@"SBIconLocationRootWithWidgets"]) {
      if (gConf.pcols > 0 && [cfg respondsToSelector:setPColsSel])
        callSetUInt(cfg, setPColsSel, (NSUInteger)gConf.pcols);
      if (gConf.prows > 0 && [cfg respondsToSelector:setPRowsSel])
        callSetUInt(cfg, setPRowsSel, (NSUInteger)gConf.prows);
      duoLog([NSString stringWithFormat:@"  -> st=31 model capacity %dx%d", gConf.pcols, gConf.prows]);
    }
    return layout;
  }

  if (screenType != kDuoInnerScreenType) return layout;

  if ([locStr isEqualToString:@"SBIconLocationRoot"] ||
      [locStr isEqualToString:@"SBIconLocationRootWithWidgets"]) {
    if (gConf.pcols > 0 && [cfg respondsToSelector:setPColsSel])
      callSetUInt(cfg, setPColsSel, (NSUInteger)gConf.pcols);
    if (gConf.prows > 0 && [cfg respondsToSelector:setPRowsSel])
      callSetUInt(cfg, setPRowsSel, (NSUInteger)gConf.prows);
    if ([cfg respondsToSelector:setPInsSel])
      callSetInsets(cfg, setPInsSel, UIEdgeInsetsMake(gConf.ptop, gConf.pleft, gConf.pbottom, gConf.pright));
    if (gConf.lcols > 0 && [cfg respondsToSelector:setLColsSel])
      callSetUInt(cfg, setLColsSel, (NSUInteger)gConf.lcols);
    if (gConf.lrows > 0 && [cfg respondsToSelector:setLRowsSel])
      callSetUInt(cfg, setLRowsSel, (NSUInteger)gConf.lrows);
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(gConf.ltop, gConf.lleft, gConf.lbottom, gConf.lright);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> root p=%dx%d l=%dx%d lIns=(%.1f,%.1f,%.1f,%.1f)",
          gConf.pcols, gConf.prows, gConf.lcols, gConf.lrows, adj.top, adj.left, adj.bottom, adj.right]);
    }
  } else if ([locStr isEqualToString:@"SBIconLocationTodayView"]) {
    // Keep positive horizontal insets inside TodayView's clipped scroll container so
    // Notes and Reminders widgets keep full rounded corners without right-edge clipping.
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(46.0, 12.0, 40.0, 12.0);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> todayView lIns=(%.1f,%.1f,%.1f,%.1f)",
          adj.top, adj.left, adj.bottom, adj.right]);
    }
  } else if ([locStr isEqualToString:@"SBIconLocationDock"]) {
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

static void hookVisiblePageSlots(void) {
  SEL selMax = sel_registerName("maximumNumberOfVisiblePageSlotsLandscape");
  SEL selRot = sel_registerName("rotationChangesVisiblePageSlotCount");
  unsigned int count = 0;
  Class *classes = objc_copyClassList(&count);
  if (!classes) return;
  for (unsigned int i = 0; i < count; i++) {
    const char *cname = class_getName(classes[i]);
    if (!cname || strncmp(cname, "SB", 2) != 0) continue;
    unsigned int mcount = 0;
    Method *methods = class_copyMethodList(classes[i], &mcount);
    if (!methods) continue;
    for (unsigned int j = 0; j < mcount; j++) {
      SEL mname = method_getName(methods[j]);
      if (mname == selMax) {
        method_setImplementation(methods[j], (IMP)hookedMaxVisibleLandscapeSlots);
        duoLog([NSString stringWithFormat:@"hooked -[%s maximumNumberOfVisiblePageSlotsLandscape]", cname]);
      } else if (mname == selRot) {
        method_setImplementation(methods[j], (IMP)hookedRotationChangesSlots);
        duoLog([NSString stringWithFormat:@"hooked -[%s rotationChangesVisiblePageSlotCount]", cname]);
      }
    }
    free(methods);
  }
  free(classes);
}

static uint32_t hookedGridSize(id self, SEL _cmd) {
  uint32_t orig = ((uint32_t (*)(id, SEL))gOrigGridSize)(self, _cmd);
  uint16_t cols = (uint16_t)(orig & 0xFFFF);
  uint16_t rows = (uint16_t)((orig >> 16) & 0xFFFF);
  // Only expand root 4x6 pages (24 slots) to pcols x prows (6x6 = 36 slots); leave
  // Dock (4x1), Folders (3x3), and TodayView (rows == 0xFFFF) untouched.
  if (cols == 4 && rows == 6 && innerIsShorterThanNative(NULL, NULL) &&
      gConf.lcols >= 5 && gConf.lrows >= 5) {
    return ((uint32_t)(uint16_t)gConf.lcols) | (((uint32_t)(uint16_t)gConf.lrows) << 16);
  }
  return orig;
}

static void hookIconListModelGridSize(void) {
  Class model = objc_lookUpClass("SBIconListModel");
  if (!model) return;
  SEL sel = sel_registerName("gridSize");
  Method m = class_getInstanceMethod(model, sel);
  if (!m) return;
  const char *enc = method_getTypeEncoding(m);
  duoLog([NSString stringWithFormat:@"SBIconListModel gridSize enc=%s", enc ? enc : "null"]);
  // SBHIconGridSize is a 4-byte struct { uint16_t columns; uint16_t rows; } returned in w0.
  if (enc && strstr(enc, "SS")) {
    gOrigGridSize = method_setImplementation(m, (IMP)hookedGridSize);
    duoLog(@"hooked -[SBIconListModel gridSize]");
  }
}

static void dumpClassMethods(const char *className) {
  Class cls = objc_lookUpClass(className);
  if (!cls) return;
  unsigned int count = 0;
  Method *methods = class_copyMethodList(cls, &count);
  if (!methods) return;
  NSMutableArray<NSString *> *hits = [NSMutableArray array];
  for (unsigned int i = 0; i < count; i++) {
    const char *name = sel_getName(method_getName(methods[i]));
    if (!name) continue;
    if (strstr(name, "Slot") || strstr(name, "slot") ||
        strstr(name, "PageWidth") || strstr(name, "pageWidth") ||
        strstr(name, "PageControl") || strstr(name, "pageControl") ||
        strstr(name, "ListViewFrame") || strstr(name, "FrameForIconList") ||
        strstr(name, "frameForIconList") || strstr(name, "DockFrame") ||
        strstr(name, "dockFrame") || strstr(name, "dockHeight") ||
        strstr(name, "dockWidth") || strstr(name, "VerticalDock") ||
        strstr(name, "verticalDock") || strstr(name, "VisiblePage") ||
        strstr(name, "visiblePage")) {
      [hits addObject:[NSString stringWithUTF8String:name]];
    }
  }
  free(methods);
  if (hits.count > 0) {
    duoLog([NSString stringWithFormat:@"METHODS[%s] (%lu): %@",
        className, (unsigned long)hits.count, [hits componentsJoinedByString:@", "]]);
  }
}

static void hookIconListHitTest(void) {
  Class listView = objc_lookUpClass("SBIconListView");
  if (!listView) return;
  SEL sel = sel_registerName("pointInside:withEvent:");
  Method m = class_getInstanceMethod(listView, sel);
  if (!m) return;
  // Ensure we override directly on SBIconListView (not UIView globally).
  if (class_addMethod(listView, sel, (IMP)hookedPointInside, method_getTypeEncoding(m))) {
    gOrigPointInside = method_getImplementation(m);
  } else {
    gOrigPointInside = method_setImplementation(m, (IMP)hookedPointInside);
  }
  duoLog(@"hooked -[SBIconListView pointInside:withEvent:]");
}

__attribute__((constructor)) static void installDuoLayout(void) {
  const char *name = getprogname();
  if (!name || strcmp(name, "SpringBoard") != 0) return;
  loadConf();
  dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome",
         RTLD_LAZY | RTLD_LOCAL);
  Class provider = objc_lookUpClass("SBHDefaultIconListLayoutProvider");
  if (provider) {
    Method m = class_getInstanceMethod(provider, sel_registerName("layoutForIconLocation:"));
    if (m) {
      gOrigLayoutForLocation = method_setImplementation(m, (IMP)hookedLayoutForIconLocation);
      duoLog([NSString stringWithFormat:@"installed DuoLayout (slots=%d p=%dx%d l=%dx%d lright=%.1f dock=%dx%d dtop=%.1f)",
          gConf.slots, gConf.pcols, gConf.prows, gConf.lcols, gConf.lrows, gConf.lright,
          gConf.dockCols, gConf.dockRows, gConf.dockTop]);
    }
  }
  hookVisiblePageSlots();
  hookIconListHitTest();
  hookIconListModelGridSize();
  dumpClassMethods("SBFolderView");
  dumpClassMethods("SBRootFolderView");
  dumpClassMethods("SBDockView");
  dumpClassMethods("SBFloatingDockView");
  dumpClassMethods("SBIconListPageControl");
}
