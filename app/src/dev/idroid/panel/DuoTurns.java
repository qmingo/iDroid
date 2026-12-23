// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/**
 * Which way an iPhone Duo's picture lies on a foldable's screen (DuoDisplay), apart from Android.
 *
 * Held upright and open like a book, a Duo is upright and its inner panel lies on its side, wide
 * (the device tree's display1 has display-rotation 270): iOS draws the inner panel's picture a
 * quarter turn from the device. An unfolded Android screen held the same way is at the rotation
 * its sizes say. Along the hinge it is as long as the folded screen is: where that is its height
 * (a Xiaomi MIX Fold 4's, 2224 x 2488 beside 1080 x 2520; a Pixel 10 Pro Fold's), it is held so
 * its own way up (rotation 0); where its width (a Xiaomi 18 Fold's, 1672 x 2364 beside
 * 1168 x 1712), a quarter turn from it (rotation 270, as that one turns to be held so).
 */
final class DuoTurns {
    /**
     * The panels' widths in inches (460 pixels an inch) and in points, the measures a screen's
     * shorter side is held against (unfoldedScreen).
     */
    private static final float OUTER_INCHES = 1398 / 460f, INNER_INCHES = 2007 / 460f;
    private static final int OUTER_POINTS = 466, INNER_POINTS = 669;

    private DuoTurns() {}

    /**
     * Whether a screen is a foldable's unfolded one, to show the inner panel: its shorter side
     * (`shorterPixels`) nearer to the inner panel's width than to the outer's. In inches, at its
     * pixels an inch (`dpi`); where those are not known (0 or less), in points at the device's
     * own density (`stableDensity`, DENSITY_DEVICE_STABLE). Neither moves with Android's display
     * size, which lays the screen out at another density.
     */
    static boolean unfoldedScreen(int shorterPixels, float dpi, int stableDensity) {
        if (dpi > 0f) return shorterPixels / dpi * 2 > OUTER_INCHES + INNER_INCHES;
        if (stableDensity <= 0) return false;
        return shorterPixels * 160f / stableDensity * 2 > OUTER_POINTS + INNER_POINTS;
    }

    /**
     * The unfolded screen's quarter turns held open like a book, as PanelView counts them (from
     * portrait: a screen whose own way up is landscape is a quarter turn at Surface.ROTATION_0),
     * from its sides its own way up and the folded screen's longer side (any one length unit).
     * Where the folded screen's is not known yet (0 or less), its shape says: a near square one
     * (long side under 1.25 of the short: a MIX Fold 4's, a Pixel 10 Pro Fold's) is held its own
     * way up, a longer one (a Xiaomi 18 Fold's, 1.41) a quarter turn from it.
     */
    static int bookTurns(float unfoldedWidth, float unfoldedHeight, float foldedLong) {
        if (!(unfoldedWidth > 0f) || !(unfoldedHeight > 0f)) return 3;
        int rotation;
        if (foldedLong > 0f)
            rotation = Math.abs(unfoldedHeight - foldedLong) <= Math.abs(unfoldedWidth - foldedLong) ? 0 : 3;
        else
            rotation = Math.max(unfoldedWidth, unfoldedHeight) < 1.25f * Math.min(unfoldedWidth, unfoldedHeight)
                    ? 0 : 3;
        return unfoldedWidth > unfoldedHeight ? (rotation + 1) & 3 : rotation;
    }

    /**
     * The quarter turns the panel's picture is shown at on the screen (as PanelView takes them),
     * for the screen's own (`screenTurns`): those, but for the inner panel on the unfolded screen,
     * whose picture lies a quarter turn from the book-held device (`bookTurns`). iOS is told the
     * device's turns from these (PanelLink): the picture's, and a quarter turn more for the inner
     * panel's.
     */
    static int pictureTurns(int screenTurns, boolean innerPanel, boolean unfoldedScreen, int bookTurns) {
        if (!innerPanel || !unfoldedScreen) return screenTurns & 3;
        return (screenTurns - bookTurns - 1) & 3;
    }
}
