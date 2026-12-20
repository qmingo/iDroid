// SPDX-License-Identifier: GPL-3.0-or-later
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

// SpringBoardHome layout adapter for iPhone Duo (D77, screenType 32) running on
// shorter/squarer unfolded foldables (e.g. Galaxy Z Fold6 2007x2334 = 669x778 pt).
// Keeps Duo's native D77 Home Screen style (widgets + icon grid + right vertical Dock)
// and trims columns / horizontal insets when the unfolded long side is narrower than
// Duo's native 951 pt so adjacent pages and the vertical Dock never overlap.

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

static BOOL innerNeedsNarrowFit(CGFloat *outLongPt, CGFloat *outShortPt) {
  // Find the largest connected screen's native bounds (in points) to detect
  // whether the Duo inner panel has been shortened below 951 pt.
  CGFloat bestLong = 0, bestShort = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  NSArray<UIScreen *> *screens = [UIScreen screens];
#pragma clang diagnostic pop
  for (UIScreen *s in screens) {
    CGRect nb = s.nativeBounds;
    CGFloat scale = s.nativeScale > 0 ? s.nativeScale : 3.0;
    CGFloat w = nb.size.width / scale;
    CGFloat h = nb.size.height / scale;
    CGFloat l = MAX(w, h);
    CGFloat sh = MIN(w, h);
    if (sh >= 600.0 && l > bestLong) {
      bestLong = l;
      bestShort = sh;
    }
  }
  if (outLongPt) *outLongPt = bestLong;
  if (outShortPt) *outShortPt = bestShort;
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

static id hookedLayoutForIconLocation(id self, SEL _cmd, id location) {
  id layout = ((id (*)(id, SEL, id))gOrigLayoutForLocation)(self, _cmd, location);
  if (!layout) return nil;

  SEL screenTypeSel = sel_registerName("screenType");
  if (![self respondsToSelector:screenTypeSel]) return layout;
  NSUInteger screenType = callUInt(self, screenTypeSel);

  CGFloat longPt = 0, shortPt = 0;
  BOOL narrow = innerNeedsNarrowFit(&longPt, &shortPt);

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

  // Root Home Screen grid: trim one landscape column (6 -> 5) and tighten horizontal
  // landscape insets proportionally so the page fits cleanly inside 778 pt without
  // overflowing into Today View or the right vertical Dock.
  if ([locStr isEqualToString:@"SBIconLocationRoot"]) {
    if (lCols >= 6 && [cfg respondsToSelector:setLColsSel]) {
      callSetUInt(cfg, setLColsSel, lCols - 1);
      duoLog([NSString stringWithFormat:@"  -> trimmed landscapeCols %lu -> %lu",
          (unsigned long)lCols, (unsigned long)(lCols - 1)]);
    }
    if ([cfg respondsToSelector:setLInsSel]) {
      CGFloat ratio = longPt / kNativeInnerLongPt;
      UIEdgeInsets adj = lIns;
      adj.left = floor(lIns.left * ratio);
      if (lIns.right > 90.0) {
        // Keep room for the 80pt vertical Dock rail plus a modest margin.
        adj.right = MAX(88.0, floor(lIns.right * ratio));
      } else {
        adj.right = floor(lIns.right * ratio);
      }
      callSetInsets(cfg, setLInsSel, adj);
      duoLog([NSString stringWithFormat:@"  -> adjusted lIns (%.1f,%.1f,%.1f,%.1f)",
          adj.top, adj.left, adj.bottom, adj.right]);
    }
  }
  return layout;
}

__attribute__((constructor)) static void installDuoLayout(void) {
  const char *name = getprogname();
  if (!name || strcmp(name, "SpringBoard") != 0) return;
  dlopen("/System/Library/PrivateFrameworks/SpringBoardHome.framework/SpringBoardHome",
         RTLD_LAZY | RTLD_LOCAL);
  Class provider = objc_lookUpClass("SBHDefaultIconListLayoutProvider");
  if (!provider) {
    duoLog(@"SBHDefaultIconListLayoutProvider not found");
    return;
  }
  Method m = class_getInstanceMethod(provider, sel_registerName("layoutForIconLocation:"));
  if (!m) {
    duoLog(@"layoutForIconLocation: not found");
    return;
  }
  gOrigLayoutForLocation = method_setImplementation(m, (IMP)hookedLayoutForIconLocation);
  duoLog(@"installed DuoLayout hook on SBHDefaultIconListLayoutProvider");
}
