// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** The phone's logical size and the pixels drawn per point, fixed for one boot. */
final class PhoneDisplay {
    static final String PREFS = "phone-display", DUO_PREFS = "duo-display", WIDTH = "points", SCALE = "scale";
    static final String PIXEL_PERFECT = "pixel-perfect";
    static final int AUTO = -1;
    static final int MATCH_SCREEN = 0;
    // 360 pt at 3x is 1080 pixels wide: on the many 1080 x 2340 (19.5:9) phones, such as the
    // Galaxy A56, the tall-screen height below makes it exactly the panel's resolution, so iOS
    // draws no more pixels than the screen has. kernel/identity.cpp accepts the same widths.
    static final int[] WIDTHS = {320, 346, 360, 390, 406, 460, 520};
    static final int[] DUO_WIDTHS = {669, 466, 744, 390, 520};
    private final int shortSide, longSide;
    final int points, heightPoints, quality, scale, width, height;
    final boolean matched;

    static String prefsName(boolean duo) { return duo ? DUO_PREFS : PREFS; }
    static int defaultWidth(boolean duo) { return duo ? 669 : 390; }
    static int defaultScale(boolean duo) { return 3; }
    static int[] widthsFor(boolean duo) { return duo ? DUO_WIDTHS : WIDTHS; }

    PhoneDisplay(int requested, int quality) {
        this(requested, quality, false);
    }

    PhoneDisplay(int requested, int quality, boolean saving) {
        this(requested, quality, saving, 0, 0);
    }

    PhoneDisplay(int requested, int quality, boolean saving, int shortSide, int longSide) {
        this.shortSide = shortSide;
        this.longSide = longSide;
        int valid = 390;
        for (int w : WIDTHS) if (w == requested) valid = w;
        points = valid;
        this.quality = quality == AUTO || quality == 2 ? quality : 3;
        scale = this.quality == AUTO ? (saving ? 2 : 3) : this.quality;
        width = points * scale;
        // Round in points first so both backing scales have the same layout and even pixels.
        // Extend the iPhone layout on tall phones, up to 21:9. Keep the stock
        // layout on tablets, foldable inner displays and unusually long screens.
        float ratio = shortSide > 0 ? (float) longSide / shortSide : 0;
        if (ratio < 844f / 390 || ratio > 21f / 9) ratio = 844f / 390;
        heightPoints = 2 * Math.round(points * ratio / 2);
        height = heightPoints * scale;
        matched = false;
    }

    private PhoneDisplay(int ptsW, int ptsH, int quality, boolean matched, boolean saving) {
        this.shortSide = 0;
        this.longSide = 0;
        this.points = ptsW;
        this.heightPoints = ptsH;
        this.quality = quality == AUTO || quality == 2 ? quality : 3;
        this.scale = this.quality == AUTO ? (saving ? 2 : 3) : this.quality;
        this.width = ptsW * this.scale;
        this.height = ptsH * this.scale;
        this.matched = matched;
    }

    /** Resolves a saved WIDTH/SCALE pair, computing screen-matched dimensions when requested == MATCH_SCREEN. */
    static PhoneDisplay resolve(int requested, int quality, int pw, int ph) {
        return resolve(requested, quality, pw, ph, false);
    }

    static PhoneDisplay resolve(int requested, int quality, int pw, int ph, boolean saving) {
        return requested == MATCH_SCREEN ? forScreen(pw, ph, quality, saving) : new PhoneDisplay(requested, quality, saving);
    }

    static PhoneDisplay resolve(boolean duo, int requested, int quality, int pw, int ph) {
        return resolve(duo, requested, quality, pw, ph, false);
    }

    static PhoneDisplay resolve(boolean duo, int requested, int quality, int pw, int ph, boolean saving) {
        if (!duo) return resolve(requested, quality, pw, ph, saving);
        if (requested == MATCH_SCREEN) return forScreen(pw, ph, quality, saving);
        // Native iPhone Duo (iPhone19,4 / V68AP) MobileGestalt fixes ArtworkDeviceScaleFactor = 3,
        // so unfolded inner display (SBHScreenType 0x20, 669x951 pt) requires 2007x2853@3; cover
        // display (SBHScreenType 0x1f, 466x678 pt) is 1398x2034@3. Map legacy 951 -> 669x951@3.
        if (requested == 669 || requested == 951) return new PhoneDisplay(669, 951, 3, false, saving);
        if (requested == 466) return new PhoneDisplay(466, 678, quality, false, saving);
        if (requested > 520) return forWidth(requested, quality, pw, ph, saving);
        return new PhoneDisplay(requested, quality, saving);
    }

    /** Fold-screen preset width matching the Android display's portrait aspect ratio. */
    static PhoneDisplay forWidth(int ptsW, int quality, int pw, int ph, boolean saving) {
        if (pw <= 0 || ph <= 0) { pw = 1856; ph = 2160; }
        if (pw > ph) { int t = pw; pw = ph; ph = t; }
        ptsW = Math.max(320, Math.min(1024, 2 * Math.round(ptsW / 2f)));
        int ptsH = Math.max(480, Math.min(1200, 2 * Math.round((ptsW * (float) ph / pw) / 2f)));
        return new PhoneDisplay(ptsW, ptsH, quality, false, saving);
    }

    /** Matches an Android display's portrait aspect ratio at even logical points. */
    static PhoneDisplay forScreen(int pw, int ph, int quality) {
        return forScreen(pw, ph, quality, false);
    }

    static PhoneDisplay forScreen(int pw, int ph, int quality, boolean saving) {
        if (pw <= 0 || ph <= 0) return new PhoneDisplay(390, quality, saving);
        if (pw > ph) { int t = pw; pw = ph; ph = t; }
        int ptsW = Math.max(320, Math.min(1024, 2 * Math.round(pw / 6f)));
        int ptsH = Math.max(480, Math.min(1200, 2 * Math.round((ptsW * (float) ph / pw) / 2f)));
        return new PhoneDisplay(ptsW, ptsH, quality, true, saving);
    }

    String spec() { return mode() + "@" + scale; }

    /** Snap an initial contact at the host rim to the corresponding edge of a 1:1 frame. */
    static float snapToHostRim(float y, int hostHeight, float top, float bottom, float band) {
        if (y >= hostHeight - band) return bottom;
        if (y <= band) return top;
        return y;
    }

    PhoneDisplay effective(java.util.List<String> args) {
        return effective(args, false);
    }

    PhoneDisplay effective(java.util.List<String> args, boolean duo) {
        int i = args.lastIndexOf("--phone-display");
        if (i < 0 && quality == AUTO && args.contains("--panel")) return null;
        if (i < 0) return (duo ? (width == 1854 && height == 2160 && scale == 3) : standard()) ? null : this;
        if (i + 1 < args.size()) {
            String spec = args.get(i + 1);
            for (int w : WIDTHS) for (int s = 2; s <= 3; s++) {
                PhoneDisplay candidate = new PhoneDisplay(w, s);
                if (candidate.spec().equals(spec)) return candidate;
                candidate = new PhoneDisplay(w, s, false, shortSide, longSide);
                if (candidate.spec().equals(spec)) return candidate;
            }
            PhoneDisplay custom = parseCustom(spec);
            if (custom != null) return custom;
        }
        throw new IllegalArgumentException("Invalid --phone-display");
    }

    private static PhoneDisplay parseCustom(String spec) {
        int x = spec.indexOf('x'), at = spec.indexOf('@', x + 1);
        if (x <= 0 || at <= x + 1 || at + 1 >= spec.length()) return null;
        try {
            int w = Integer.parseInt(spec.substring(0, x));
            int h = Integer.parseInt(spec.substring(x + 1, at));
            int s = Integer.parseInt(spec.substring(at + 1));
            boolean duoNative = (w == 2007 && h == 2853 && s == 3);
            if ((s != 2 && s != 3) || (!duoNative && (w % 2 != 0 || h % 2 != 0)) || w % s != 0 || h % s != 0) return null;
            int pw = w / s, ph = h / s;
            if (pw < 320 || pw > 1024 || ph < 480 || ph > 1200) return null;
            return new PhoneDisplay(pw, ph, s, true, false);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // MobileGestalt saves the scale from /chosen across boots, even when the panel
    // has changed. Drop just its generated cache before launchd starts any clients.
    static boolean refreshScale(java.io.File root, int previous, int scale) {
        if (previous == scale) return true;
        java.io.File cache = new java.io.File(root, "private/var/containers/Shared/SystemGroup/"
                + "systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist");
        return cache.delete() || !cache.exists();
    }

    boolean standard() { return width == 1170 && height == 2532; }

    /** Whether the iPhone's resolution is the host panel's, in portrait (the view may still scale it). */
    boolean nativeFit() { return shortSide > 0 && width == shortSide && height == longSide; }
    String mode() { return width + "x" + height; }
}
