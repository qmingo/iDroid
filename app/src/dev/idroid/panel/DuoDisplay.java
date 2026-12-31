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
            float[] probed = probePanelInches(c, false);
            if (probed != null) {
                fw = probed[0];
                fh = probed[1];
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
     * keeping the native 2007 px width (so the inner touchscreen digitizer works reliably) and
     * scaling the height (aligned to 6 px = even @3x points) to match the unfolded Android
     * screen's aspect ratio (e.g. 2007 x 2334 = 669 x 778 pt on a Galaxy Z Fold6 1856 x 2160).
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
            float[] probed = probePanelInches(c, true);
            if (probed != null) {
                uw = probed[0];
                uh = probed[1];
            }
        }
        if (!(uw > 0f) || !(uh > 0f)) {
            android.content.SharedPreferences prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            uw = prefs.getFloat(UNFOLDED_WIDTH, 0f);
            uh = prefs.getFloat(UNFOLDED_HEIGHT, 0f);
        }
        if (!(uw > 0f) || !(uh > 0f)) return INNER;
        float shortSide = Math.min(uw, uh), longSide = Math.max(uw, uh);
        int h = Math.round(INNER[0] * (longSide / shortSide) / 6f) * 6;
        if (h < INNER[0]) h = INNER[0];
        if (h > INNER[1]) h = INNER[1];
        return h == INNER[1] ? INNER : new int[] {INNER[0], h};
    }

    /** Whether iOS is to show the inner panel now: Settings' choice, or the screen in use's. */
    static boolean wantsInner(Context c) {
        int choice = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(CHOICE, AUTO);
        return choice == ALWAYS_INNER || (choice == AUTO && onUnfoldedScreen(c));
    }

    /** Whether the screen in use is the unfolded one (DuoTurns.unfoldedScreen). */
    static boolean onUnfoldedScreen(Context c) {
        DisplayManager dm = c.getSystemService(DisplayManager.class);
        Display shown = dm != null ? dm.getDisplay(Display.DEFAULT_DISPLAY) : null;
        DisplayMetrics m = new DisplayMetrics();
        if (shown != null) shown.getRealMetrics(m);
        else m = c.getResources().getDisplayMetrics();
        int shorter = Math.min(m.widthPixels, m.heightPixels);
        int density = DisplayMetrics.DENSITY_DEVICE_STABLE > 0 ? DisplayMetrics.DENSITY_DEVICE_STABLE : m.densityDpi;
        return DuoTurns.unfoldedScreen(shorter, (m.xdpi + m.ydpi) / 2f, density);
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
        float[] in = naturalInches(c);
        boolean unfolded = in != null
                ? DuoTurns.unfoldedScreen(Math.round(Math.min(in[0], in[1]) * 160f), 160f, 160)
                : onUnfoldedScreen(c);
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
        float uw = unfolded && in != null ? in[0] : prefs.getFloat(UNFOLDED_WIDTH, 0f);
        float uh = unfolded && in != null ? in[1] : prefs.getFloat(UNFOLDED_HEIGHT, 0f);
        float fl = !unfolded && in != null ? Math.max(in[0], in[1]) : prefs.getFloat(FOLDED_LONG, 0f);
        int book = DuoTurns.bookTurns(uw, uh, fl);
        if (fillScreen(c) && wantsInner(c) && unfolded && book == 0) {
            int t = screenTurns & 3;
            return (t & 1) != 0 ? 3 : t;
        }
        return DuoTurns.pictureTurns(screenTurns, wantsInner(c), unfolded, book);
    }

    private static final String UNFOLDED_WIDTH = "unfolded-width", UNFOLDED_HEIGHT = "unfolded-height",
            FOLDED_LONG = "folded-long", FOLDED_WIDTH = "folded-width", FOLDED_HEIGHT = "folded-height";

    /**
     * Probes all physical displays (including the currently disabled cover/inner panel on a
     * foldable) so both outerSize() and innerSize() resolve accurately on cold boot from either
     * screen, without waiting for the other screen to be opened once first.
     */
    private static float[] probePanelInches(Context c, boolean wantUnfolded) {
        DisplayManager dm = c.getSystemService(DisplayManager.class);
        if (dm == null) return null;
        Display[] displays;
        try {
            displays = dm.getDisplays("android.hardware.display.category.ALL_INCLUDING_DISABLED");
        } catch (RuntimeException e) {
            displays = dm.getDisplays();
        }
        if (displays == null) return null;
        int stableDensity = DisplayMetrics.DENSITY_DEVICE_STABLE;
        for (Display d : displays) {
            if (d == null) continue;
            Display.Mode mode = d.getMode();
            if (mode == null || mode.getPhysicalWidth() <= 0 || mode.getPhysicalHeight() <= 0) continue;
            DisplayMetrics m = new DisplayMetrics();
            d.getRealMetrics(m);
            float dpi = (m.xdpi + m.ydpi) / 2f;
            int density = stableDensity > 0 ? stableDensity : m.densityDpi;
            int shorter = Math.min(mode.getPhysicalWidth(), mode.getPhysicalHeight());
            boolean isUnfolded = DuoTurns.unfoldedScreen(shorter, dpi, density);
            if (isUnfolded != wantUnfolded) continue;
            float div = dpi > 0f ? dpi : density;
            if (div > 0f) {
                return new float[] {mode.getPhysicalWidth() / div, mode.getPhysicalHeight() / div};
            }
        }
        return null;
    }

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
