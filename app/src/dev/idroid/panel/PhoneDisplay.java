// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** The phone's logical size and the pixels drawn per point, fixed for one boot. */
final class PhoneDisplay {
    static final String PREFS = "phone-display", WIDTH = "points", SCALE = "scale";
    static final int MATCH_SCREEN = 0;
    static final int[] WIDTHS = {320, 346, 390, 460, 520};
    final int points, heightPoints, scale, width, height;
    final boolean matched;

    PhoneDisplay(int requested, int quality) {
        int valid = 390;
        for (int w : WIDTHS) if (w == requested) valid = w;
        points = valid;
        scale = quality == 2 ? 2 : 3;
        width = points * scale;
        // Round in points first so both backing scales have the same layout and even pixels.
        heightPoints = 2 * Math.round(points * 422f / 390f);
        height = heightPoints * scale;
        matched = false;
    }

    private PhoneDisplay(int ptsW, int ptsH, int quality, boolean matched) {
        this.points = ptsW;
        this.heightPoints = ptsH;
        this.scale = quality == 2 ? 2 : 3;
        this.width = ptsW * this.scale;
        this.height = ptsH * this.scale;
        this.matched = matched;
    }

    /** Resolves a saved WIDTH/SCALE pair, computing screen-matched dimensions when requested == MATCH_SCREEN. */
    static PhoneDisplay resolve(int requested, int quality, int pw, int ph) {
        return requested == MATCH_SCREEN ? forScreen(pw, ph, quality) : new PhoneDisplay(requested, quality);
    }

    /** Matches an Android display's portrait aspect ratio at even logical points (3x pixel-aligned). */
    static PhoneDisplay forScreen(int pw, int ph, int quality) {
        if (pw <= 0 || ph <= 0) return new PhoneDisplay(390, quality);
        if (pw > ph) { int t = pw; pw = ph; ph = t; }
        int ptsW = Math.max(320, Math.min(800, 2 * Math.round(pw / 6f)));
        int ptsH = Math.max(480, Math.min(1200, 2 * Math.round((ptsW * (float) ph / pw) / 2f)));
        return new PhoneDisplay(ptsW, ptsH, quality, true);
    }

    String spec() { return mode() + "@" + scale; }

    PhoneDisplay effective(java.util.List<String> args) {
        int i = args.lastIndexOf("--phone-display");
        if (i < 0) return standard() ? null : this;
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
            if (pw < 320 || pw > 800 || ph < 480 || ph > 1200) return null;
            return new PhoneDisplay(pw, ph, s, true);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    boolean standard() { return !matched && points == 390 && scale == 3; }
    String mode() { return width + "x" + height; }
}
