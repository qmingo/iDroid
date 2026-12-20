// SPDX-License-Identifier: GPL-3.0-or-later
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

// SpringBoardHome layout adapter for iPhone Duo (D77, screenType 32) on tall/squarer
// unfolded foldables (e.g. Galaxy Z Fold6 3318x2853 -> book-mode 951x1106 pt):
// keeps Duo's native 951 pt-wide 2-page (4+4 col) book layout, right vertical Dock and
// upright status pill intact, and adds extra icon rows below to fill the extra vertical
// height cleanly (e.g. 6 -> 9 rows at 1106 pt height).

static const NSUInteger kDuoInnerScreenType = 32;  // iPhone XX (D77)
static const CGFloat kNativeBookHeightPt = 669.0;  // 2007 px @3x
static const CGFloat kNativeBookWidthPt = 951.0;   // 2853 px @3x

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

// Returns the inner panel's book-mode (width, height) in points:
// native Duo is (951, 669); Fold6 fullscreen is (951, 1106) from panel2=3318x2853.
static BOOL innerBookDimensions(CGFloat *outBookW, CGFloat *outBookH) {
  CGFloat bestW = 0, bestH = 0;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  NSArray<UIScreen *> *screens = [UIScreen screens];
#pragma clang diagnostic pop
  for (UIScreen *s in screens) {
    CGRect nb = s.nativeBounds;
    CGFloat scale = s.nativeScale > 0 ? s.nativeScale : 3.0;
    // panel2 WxH is rotated 90 deg in book mode: nb.size.height -> bookW (951), nb.size.width -> bookH (1106).
    CGFloat pw = nb.size.width / scale;
    CGFloat ph = nb.size.height / scale;
    if (pw >= 600.0 && ph >= 600.0) {
      bestW = ph;
      bestH = pw;
    }
  }
  if (outBookW) *outBookW = bestW;
  if (outBookH) *outBookH = bestH;
  return bestW >= kNativeBookWidthPt - 10.0 && bestH > kNativeBookHeightPt + 60.0;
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

  CGFloat bookW = 0, bookH = 0;
  BOOL tall = innerBookDimensions(&bookW, &bookH);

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
  SEL setLRowsSel = sel_registerName("setNumberOfLandscapeRows:");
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
      @"loc=%@ st=%lu tall=%d book=%.0fx%.0f p=%lux%lu l=%lux%lu pIns=(%.1f,%.1f,%.1f,%.1f) lIns=(%.1f,%.1f,%.1f,%.1f)",
      locStr, (unsigned long)screenType, tall ? 1 : 0, bookW, bookH,
      (unsigned long)pCols, (unsigned long)pRows, (unsigned long)lCols, (unsigned long)lRows,
      pIns.top, pIns.left, pIns.bottom, pIns.right, lIns.top, lIns.left, lIns.bottom, lIns.right]);

  if (!tall || screenType != kDuoInnerScreenType) return layout;

  // Root Home Screen grid in book mode (st=32, native 4x6 per page, 2 pages side-by-side = 8x6):
  // keep 4 columns per page (951 pt wide) and expand row count proportionally to bookH (e.g.
  // 6 -> 9 rows at 1106 pt) so icons fill downward cleanly while top inset stays at 54 pt.
  if (([locStr isEqualToString:@"SBIconLocationRoot"] ||
       [locStr isEqualToString:@"SBIconLocationRootWithWidgets"]) &&
      lRows == 6 && [cfg respondsToSelector:setLRowsSel]) {
    CGFloat usableNative = kNativeBookHeightPt - lIns.top - lIns.bottom;  // ~550 pt for 6 rows
    CGFloat rowPitch = usableNative / 6.0;                                // ~91.7 pt per row
    CGFloat usableTall = bookH - lIns.top - lIns.bottom;
    NSUInteger targetRows = (NSUInteger)floor(usableTall / (rowPitch + 6.0));
    if (targetRows < 7) targetRows = 7;
    if (targetRows > 10) targetRows = 10;
    callSetUInt(cfg, setLRowsSel, targetRows);
    duoLog([NSString stringWithFormat:@"  -> expanded landscapeRows %lu -> %lu (bookH=%.0f)",
        (unsigned long)lRows, (unsigned long)targetRows, bookH]);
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
  duoLog(@"installed DuoLayout hook on SBHDefaultIconListLayoutProvider (tall-book mode)");
}
