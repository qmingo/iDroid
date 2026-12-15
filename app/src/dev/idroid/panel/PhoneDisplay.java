// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** The phone's logical size and the pixels drawn per point, fixed for one boot. */
final class PhoneDisplay {
    static final String PREFS = "phone-display", DUO_PREFS = "duo-display", WIDTH = "points", SCALE = "scale";
    static final int AUTO = -1;
    static final int MATCH_SCREEN = 0;
    static final int[] WIDTHS = {320, 346, 390, 460, 520};
    static final int[] DUO_WIDTHS = {626, 466, 744, 928, 390, 520};
    final int points, heightPoints, quality, scale, width, height;
    final boolean matched;

    static String prefsName(boolean duo) { return duo ? DUO_PREFS : PREFS; }
    static int defaultWidth(boolean duo) { return duo ? MATCH_SCREEN : 390; }
    static int defaultScale(boolean duo) { return 3; }
    static int[] widthsFor(boolean duo) { return duo ? DUO_WIDTHS : WIDTHS; }

    PhoneDisplay(int requested, int quality) {
        this(requested, quality, false);
    }

    PhoneDisplay(int requested, int quality, boolean saving) {
        int valid = 390;
        for (int w : WIDTHS) if (w == requested) valid = w;
        points = valid;
        this.quality = quality == AUTO || quality == 2 ? quality : 3;
        scale = this.quality == AUTO ? (saving ? 2 : 3) : this.quality;
        width = points * scale;
        // Round in points first so both backing scales have the same layout and even pixels.
        heightPoints = 2 * Math.round(points * 422f / 390f);
        height = heightPoints * scale;
        matched = false;
    }

    private PhoneDisplay(int ptsW, int ptsH, int quality, boolean matched, boolean saving) {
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
        // Native iPhone Duo (iPhone19,4 / V68AP) inner (626x890 pt) and outer (466x678 pt) displays
        // match SpringBoardHome's exact SBHScreenType table for native Duo layout and @3x icons.
        if (requested == 626) return new PhoneDisplay(626, 890, quality, false, saving);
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
        int resolvedScale = quality == AUTO ? (saving ? 2 : 3) : (quality == 2 ? 2 : 3);
        int ptsW = Math.max(320, Math.min(1024, 2 * Math.round(pw / 6f)));
        int ptsH = Math.max(480, Math.min(1200, 2 * Math.round((ptsW * (float) ph / pw) / 2f)));
        // On square-ish foldable inner screens (aspect > 0.7), @2x has room to keep height >= 866 pt
        // so iOS sheets, Control Center, and apps are not vertically clipped (e.g. Fold6 -> 744x866 pt).
        if (resolvedScale == 2 && (float) pw / ph > 0.7f && ptsH < 866) {
            ptsH = 866;
            ptsW = Math.max(320, Math.min(1024, 2 * Math.round((ptsH * (float) pw / ph) / 2f)));
        }
        return new PhoneDisplay(ptsW, ptsH, quality, true, saving);
    }

    String spec() { return mode() + "@" + scale; }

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
            if ((s != 2 && s != 3) || w % 2 != 0 || h % 2 != 0 || w % s != 0 || h % s != 0) return null;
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

    boolean standard() { return !matched && points == 390 && scale == 3; }
    String mode() { return width + "x" + height; }
}
