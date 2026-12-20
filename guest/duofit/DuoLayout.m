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
// Native D77 displays 2 pages side-by-side (maximumNumberOfVisiblePageSlotsLandscape = 2)
// across 951 pt, which causes Today View / Page 1 / Page 2 to overlap on a 778 pt screen.
// On narrower unfolded screens (< 900 pt):
//   1. Cap visible landscape page slots to 1 (single-page view, zero overlap).
//   2. Widen the single Root page from 4 -> 6 landscape columns with right inset 110 pt
//      so widgets + icons fill the 778 pt screen cleanly beside the right vertical Dock.
//   3. Switch SBIconLocationDock landscape grid from 4x1 to 1x4 so the 4 Dock icons stack
//      vertically inside the right vertical Dock pill instead of piling on one point.

static const NSUInteger kDuoInnerScreenType = 32;  // iPhone XX (D77)
static const CGFloat kNativeInnerLongPt = 951.0;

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
  return innerIsShorterThanNative(NULL, NULL) ? 1 : 2;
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
  SEL lColsSel = sel_registerName("numberOfLandscapeColumns");
  SEL lRowsSel = sel_registerName("numberOfLandscapeRows");
  SEL setLColsSel = sel_registerName("setNumberOfLandscapeColumns:");
  SEL setLRowsSel = sel_registerName("setNumberOfLandscapeRows:");
  SEL pInsSel = sel_registerName("portraitLayoutInsets");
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

  if (!narrow || screenType != kDuoInnerScreenType) return layout;

  if ([locStr isEqualToString:@"SBIconLocationRoot"] ||
      [locStr isEqualToString:@"SBIconLocationRootWithWidgets"]) {
    if ([cfg respondsToSelector:setLColsSel] && lCols < 6) {
      callSetUInt(cfg, setLColsSel, 6);
    }
    if ([cfg respondsToSelector:setLInsSel]) {
      UIEdgeInsets adj = UIEdgeInsetsMake(lIns.top, 28.0, lIns.bottom, 112.0);
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> D77 single-page root 6x%lu lIns=(%.1f,%.1f,%.1f,%.1f)",
          (unsigned long)lRows, adj.top, adj.left, adj.bottom, adj.right]);
    }
  } else if ([locStr isEqualToString:@"SBIconLocationDock"]) {
    if (lCols == 4 && lRows == 1 &&
        [cfg respondsToSelector:setLColsSel] && [cfg respondsToSelector:setLRowsSel]) {
      callSetUInt(cfg, setLColsSel, 1);
      callSetUInt(cfg, setLRowsSel, 4);
      duoLog(@"  -> D77 vertical dock 4x1 -> 1x4");
    }
  }
  return layout;
}

static void hookVisiblePageSlots(void) {
  SEL sel = sel_registerName("maximumNumberOfVisiblePageSlotsLandscape");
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
      if (method_getName(methods[j]) == sel) {
        method_setImplementation(methods[j], (IMP)hookedMaxVisibleLandscapeSlots);
        duoLog([NSString stringWithFormat:@"hooked -[%s maximumNumberOfVisiblePageSlotsLandscape]", cname]);
      }
    }
    free(methods);
  }
  free(classes);
}

__attribute__((constructor)) static void installDuoLayout(void) {
  const char *name = getprogname();
  if (!name || strcmp(name, "SpringBoard") != 0) return;
  dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome",
         RTLD_LAZY | RTLD_LOCAL);
  Class provider = objc_lookUpClass("SBHDefaultIconListLayoutProvider");
  if (provider) {
    Method m = class_getInstanceMethod(provider, sel_registerName("layoutForIconLocation:"));
    if (m) {
      gOrigLayoutForLocation = method_setImplementation(m, (IMP)hookedLayoutForIconLocation);
      duoLog(@"installed DuoLayout hook (single-page 6-col + vertical dock)");
    }
  }
  hookVisiblePageSlots();
}
