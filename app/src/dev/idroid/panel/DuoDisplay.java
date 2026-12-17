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
    static final String PREFS = "duo-display", CHOICE = "panel";
    /** Settings' choice: follow the screen, or one panel always. */
    static final int AUTO = 0, ALWAYS_OUTER = 1, ALWAYS_INNER = 2;
    /** The panels' widths in points, the measure the screen's smallest width is held against. */
    private static final int OUTER_POINTS = 466, INNER_POINTS = 669;

    private DuoDisplay() {}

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
        return wantsInner(c) ? INNER : OUTER;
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
            else if (!unfolded && prefs.getFloat(FOLDED_LONG, 0f) != Math.max(in[0], in[1]))
                prefs.edit().putFloat(FOLDED_LONG, Math.max(in[0], in[1])).apply();
        }
        int book = DuoTurns.bookTurns(prefs.getFloat(UNFOLDED_WIDTH, 0f), prefs.getFloat(UNFOLDED_HEIGHT, 0f),
                prefs.getFloat(FOLDED_LONG, 0f));
        return DuoTurns.pictureTurns(screenTurns, wantsInner(c), unfolded, book);
    }

    private static final String UNFOLDED_WIDTH = "unfolded-width", UNFOLDED_HEIGHT = "unfolded-height",
            FOLDED_LONG = "folded-long";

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
