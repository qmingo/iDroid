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
     * The device's quarter turns (as MotionSensors takes them) for the Android screen's, with
     * the inner panel shown. The Duo's inner panel is mounted a quarter turn from the device (the
     * device tree's display1 has display-rotation 270): held upright and open like a book, the
     * device is upright and the panel lies on its side, wide. An unfolded Android screen held
     * the same way is a quarter turn from its own natural (portrait) way up.
     */
    static int deviceTurns(Context c, int screenTurns) {
        return wantsInner(c) ? (screenTurns + 1) & 3 : screenTurns;
    }
}
