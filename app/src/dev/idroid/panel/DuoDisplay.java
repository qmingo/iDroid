// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.content.Context;
import android.hardware.display.DisplayManager;
import android.util.DisplayMetrics;
import android.view.Display;

/**
 * The iPhone Duo's two panels (the device tree's display0 and display1): the outer one,
 * 1398 x 2034, and the inner one it unfolds to, 2007 x 2853, both at 460 pixels an inch and @3x.
 * iOS has both from boot on (fwprep's identity) and moves to the one the hinge says
 * (MainActivity tells it the foldable's hinge and screen in use, DuoHinge), as the Duo does.
 * Each keeps the Duo's own size: SpringBoard knows the Duo's screens by their sizes in points
 * (SpringBoardHome's screen type, from the main screen's), and lays out its Home Screen, Dock
 * and status bar for them; a panel of the Android screen's shape is another screen to it, laid
 * out for no device at all. The Android screens' shapes are within a percent of the panels'.
 */
final class DuoDisplay {
    static final int[] OUTER = {1398, 2034}, INNER = {2007, 2853};
    static final String PREFS = "duo-display", CHOICE = "panel", FIT = "fit";
    /** Settings' choice: follow the screen, or one panel always. */
    static final int AUTO = 0, ALWAYS_OUTER = 1, ALWAYS_INNER = 2;
    /** Settings' screen fit mode: native Duo aspect, native inner resolution + full fill, or stretch fill. */
    static final int FIT_NATIVE = 0, FIT_FULLSCREEN = 1, FIT_STRETCH = 2;
    /** The panels' widths in points, the measure the screen's smallest width is held against. */
    private static final int OUTER_POINTS = 466, INNER_POINTS = 669;

    private DuoDisplay() {}

    static int fitMode(Context c) {
        int mode = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(FIT, FIT_NATIVE);
        return mode >= FIT_NATIVE && mode <= FIT_STRETCH ? mode : FIT_NATIVE;
    }

    static boolean fillScreen(Context c) {
        return fitMode(c) != FIT_NATIVE;
    }

    /** Standard 390 pt @3x iPhone width for narrow foldable cover screens so UIKit apps fill edge-to-edge. */
    private static final int OUTER_FIT_WIDTH = 1170;

    /**
     * Whether the current panel should be stretched unconditionally to fill the Android view.
     * Under FIT_FULLSCREEN, both innerSize and outerSize match the physical screen's aspect ratio,
     * so PanelView's aspect-match snap fills each screen without ever distorting a panel whose
     * size has not been rebooted into the new geometry yet.
     */
    static boolean fillCurrentScreen(Context c) {
        return fitMode(c) == FIT_STRETCH;
    }

    /**
     * The outer panel size in pixels for iOS: Duo's native 1398 x 2034, or under FIT_FULLSCREEN
     * on narrow cover screens (aspect ratio > 10% taller than Duo's 1.455) rendered at standard
     * 390 pt width (1170 px) with height matched to the cover screen's aspect ratio (e.g.
     * 1170 x 2874 = 390 x 958 pt on a Galaxy Z Fold6 968 x 2376) so UIKit apps fill full width
     * without clipping while _SBHScreenTypeForCurrentDevice stays pinned to Duo.
     */
    static int[] outerSize(Context c) {
        if (fitMode(c) != FIT_FULLSCREEN) return OUTER;
        float fw = 0f, fh = 0f;
        if (!onUnfoldedScreen(c)) {
            float[] in = naturalInches(c);
            if (in != null) {
                fw = in[0];
                fh = in[1];
            }
        }
        if (!(fw > 0f) || !(fh > 0f)) {
            android.content.SharedPreferences prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            fw = prefs.getFloat(FOLDED_WIDTH, 0f);
            fh = prefs.getFloat(FOLDED_HEIGHT, 0f);
        }
        if (!(fw > 0f) || !(fh > 0f)) return OUTER;
        float shortSide = Math.min(fw, fh), longSide = Math.max(fw, fh);
        float ratio = longSide / shortSide;
        float nativeRatio = (float) OUTER[1] / OUTER[0];
        if (Math.abs(ratio - nativeRatio) <= nativeRatio * 0.10f) return OUTER;
        int h = Math.round(OUTER_FIT_WIDTH * ratio / 6f) * 6;
        if (h < OUTER_FIT_WIDTH) h = OUTER_FIT_WIDTH;
        if (h > 4092) h = 4092;
        return new int[] {OUTER_FIT_WIDTH, h};
    }

    /**
     * The inner panel size in pixels for iOS: Duo's native 2007 x 2853, or under FIT_FULLSCREEN
     * keeping the native 2853 px (951 pt) long side intact so D77's 951 pt-wide Home Screen
     * (widgets + icons + right vertical Dock) never overlaps, and scaling the short side (aligned
     * to 6 px = even @3x points) to match the unfolded Android screen's aspect ratio (e.g.
     * 2454 x 2853 = 818 x 951 pt on a Galaxy Z Fold6 1856 x 2160).
     */
    static int[] innerSize(Context c) {
        if (fitMode(c) != FIT_FULLSCREEN) return INNER;
        float uw = 0f, uh = 0f;
        if (onUnfoldedScreen(c)) {
            float[] in = naturalInches(c);
            if (in != null) {
                uw = in[0];
                uh = in[1];
            }
        }
        if (!(uw > 0f) || !(uh > 0f)) {
            android.content.SharedPreferences prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            uw = prefs.getFloat(UNFOLDED_WIDTH, 0f);
            uh = prefs.getFloat(UNFOLDED_HEIGHT, 0f);
        }
        if (!(uw > 0f) || !(uh > 0f)) return INNER;
        float shortSide = Math.min(uw, uh), longSide = Math.max(uw, uh);
        int w = Math.round(INNER[1] * (shortSide / longSide) / 6f) * 6;
        if (w < INNER[0]) w = INNER[0];
        if (w > INNER[1]) w = INNER[1];
        return w == INNER[0] ? INNER : new int[] {w, INNER[1]};
    }

    /** Whether iOS is to show the inner panel now: Settings' choice, or the screen in use's. */
    static boolean wantsInner(Context c) {
        int choice = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(CHOICE, AUTO);
        return choice == ALWAYS_INNER || (choice == AUTO && onUnfoldedScreen(c));
    }

    /** Whether the screen in use is the unfolded one: nearer in width to the inner panel than to the outer. */
    static boolean onUnfoldedScreen(Context c) {
        DisplayManager dm = c.getSystemService(DisplayManager.class);
        Display shown = dm != null ? dm.getDisplay(Display.DEFAULT_DISPLAY) : null;
        DisplayMetrics m = new DisplayMetrics();
        if (shown != null) shown.getRealMetrics(m);
        else m = c.getResources().getDisplayMetrics();
        if (m.densityDpi <= 0) return false;
        float smallest = Math.min(m.widthPixels, m.heightPixels) * 160f / m.densityDpi;
        return smallest * 2 > OUTER_POINTS + INNER_POINTS;
    }

    /** The panel iOS shows now. */
    static int[] shown(Context c) {
        return wantsInner(c) ? innerSize(c) : outerSize(c);
    }

    /**
     * The quarter turns the picture is shown at for the Android screen's own (DuoTurns), as
     * PanelView takes them. Notes the size of the screen in use, its own way up, as it goes: the
     * unfolded one's turns held like a book are found from both (the folded one's not seen yet,
     * from the unfolded one's shape).
     */
    static int pictureTurns(Context c, int screenTurns) {
        boolean unfolded = onUnfoldedScreen(c);
        float[] in = naturalInches(c);
        android.content.SharedPreferences prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        if (in != null) {  // written where it changed only: this runs at every layout
            if (unfolded && (prefs.getFloat(UNFOLDED_WIDTH, 0f) != in[0]
                    || prefs.getFloat(UNFOLDED_HEIGHT, 0f) != in[1]))
                prefs.edit().putFloat(UNFOLDED_WIDTH, in[0]).putFloat(UNFOLDED_HEIGHT, in[1]).apply();
            else if (!unfolded && (prefs.getFloat(FOLDED_LONG, 0f) != Math.max(in[0], in[1])
                    || prefs.getFloat(FOLDED_WIDTH, 0f) != in[0]
                    || prefs.getFloat(FOLDED_HEIGHT, 0f) != in[1]))
                prefs.edit().putFloat(FOLDED_LONG, Math.max(in[0], in[1]))
                        .putFloat(FOLDED_WIDTH, in[0]).putFloat(FOLDED_HEIGHT, in[1]).apply();
        }
        int book = DuoTurns.bookTurns(prefs.getFloat(UNFOLDED_WIDTH, 0f), prefs.getFloat(UNFOLDED_HEIGHT, 0f),
                prefs.getFloat(FOLDED_LONG, 0f));
        // On portrait-unfolded foldables (book == 0, e.g. Galaxy Z Fold6 1856 x 2160), full-screen
        // mode aligns the inner panel's natural portrait/landscape orientation with the physical
        // screen so portrait fills vertically (Dock at bottom) and landscape fills horizontally
        // (Dock at right) without black bars. Map both landscape sides (1 and 3) to pictureTurns 3
        // (deviceTurns 0, Portrait / native Duo book layout) because pictureTurns 1 would report
        // deviceTurns 2 (PortraitUpsideDown), which misorients SpringBoard's Dock and status pill.
        if (fillScreen(c) && wantsInner(c) && unfolded && book == 0) {
            int t = screenTurns & 3;
            return (t & 1) != 0 ? 3 : t;
        }
        return DuoTurns.pictureTurns(screenTurns, wantsInner(c), unfolded, book);
    }

    private static final String UNFOLDED_WIDTH = "unfolded-width", UNFOLDED_HEIGHT = "unfolded-height",
            FOLDED_LONG = "folded-long", FOLDED_WIDTH = "folded-width", FOLDED_HEIGHT = "folded-height";

    /** The screen in use's sides its own way up, in inches; null where not known. */
    private static float[] naturalInches(Context c) {
        DisplayManager dm = c.getSystemService(DisplayManager.class);
        Display d = dm != null ? dm.getDisplay(Display.DEFAULT_DISPLAY) : null;
        Display.Mode mode = d != null ? d.getMode() : null;
        if (mode == null || mode.getPhysicalWidth() <= 0 || mode.getPhysicalHeight() <= 0) return null;
        DisplayMetrics m = new DisplayMetrics();
        d.getRealMetrics(m);
        float dpi = (m.xdpi + m.ydpi) / 2f;
        if (!(dpi > 0f)) dpi = m.densityDpi;
        if (!(dpi > 0f)) return null;
        return new float[] {mode.getPhysicalWidth() / dpi, mode.getPhysicalHeight() / dpi};
    }

    /**
     * The device's quarter turns (as MotionSensors takes them) for the picture's (pictureTurns):
     * a quarter turn more with the inner panel shown, which is mounted so from the device.
     */
    static int deviceTurns(Context c, int pictureTurns) {
        return wantsInner(c) ? (pictureTurns + 1) & 3 : pictureTurns;
    }
}
