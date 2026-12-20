// SPDX-License-Identifier: GPL-3.0-or-later
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

// SpringBoardHome layout adapter for iPhone Duo (D77, screenType 32) on shorter unfolded
// foldables (e.g. Galaxy Z Fold6 2007x2334 = 669x778 pt).
// Native D77 lays out two 4x6 pages side-by-side (8 columns total) across 951 pt plus the
// right vertical Dock. On a 778 pt-wide unfolded screen, trimming each page's landscape
// column count from 4 to 3 (6 columns total side-by-side) keeps Duo's native D77 layout,
// upright status pill and right vertical Dock without overlapping adjacent pages.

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
  SEL pInsSel = sel_registerName("portraitLayoutInsets");
  SEL lInsSel = sel_registerName("landscapeLayoutInsets");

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

  // D77 renders 2 pages side-by-side in landscape book mode (native 4 cols/page = 8 cols across 951 pt).
  // Trimming each page from 4 -> 3 landscape columns (6 cols total) fits cleanly inside 778 pt.
  if (([locStr isEqualToString:@"SBIconLocationRoot"] ||
       [locStr isEqualToString:@"SBIconLocationRootWithWidgets"]) &&
      lCols == 4 && [cfg respondsToSelector:setLColsSel]) {
    callSetUInt(cfg, setLColsSel, 3);
    duoLog(@"  -> trimmed D77 landscapeCols 4 -> 3 (6 cols side-by-side)");
  }
  return layout;
}

__attribute__((constructor)) static void installDuoLayout(void) {
  const char *name = getprogname();
  if (!name || strcmp(name, "SpringBoard") != 0) return;
  dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome",
         RTLD_LAZY | RTLD_LOCAL);
  Class provider = objc_lookUpClass("SBHDefaultIconListLayoutProvider");
  if (!provider) return;
  Method m = class_getInstanceMethod(provider, sel_registerName("layoutForIconLocation:"));
  if (!m) return;
  gOrigLayoutForLocation = method_setImplementation(m, (IMP)hookedLayoutForIconLocation);
  duoLog(@"installed DuoLayout hook on SBHDefaultIconListLayoutProvider (4->3 cols)");
}
