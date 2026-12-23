// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

public final class DuoTurnsTest {
    public static void main(String[] args) {
        if (!DuoTurns.unfoldedScreen(1856, 376.5f, 420)) throw new AssertionError("Galaxy Z Fold6, unfolded");
        if (DuoTurns.unfoldedScreen(968, 413.6f, 420)) throw new AssertionError("Galaxy Z Fold6, folded");
        if (!DuoTurns.unfoldedScreen(1672, 381.9f, 440)) throw new AssertionError("Xiaomi 18 Fold, unfolded");
        if (DuoTurns.unfoldedScreen(1168, 385.3f, 440)) throw new AssertionError("Xiaomi 18 Fold, folded");
        if (!DuoTurns.unfoldedScreen(1672, 0f, 440)) throw new AssertionError("Xiaomi 18 Fold, stable density");
        if (DuoTurns.unfoldedScreen(1168, 0f, 440)) throw new AssertionError("Xiaomi 18 Fold folded, stable density");
        // The unfolded screen's sides its own way up and the folded screen's longer side, in
        // inches (pixels over pixels an inch).
        int xiaomi18 = DuoTurns.bookTurns(1672 / 440f, 2364 / 440f, 1712 / 440f);  // Xiaomi 18 Fold
        int mixFold4 = DuoTurns.bookTurns(2224 / 418f, 2488 / 418f, 2520 / 418f);  // Xiaomi MIX Fold 4
        int pixel10 = DuoTurns.bookTurns(2076 / 390f, 2152 / 390f, 2364 / 390f);   // Pixel 10 Pro Fold
        // The 2023 Pixel Fold: its unfolded screen's own way up is landscape (PanelView counts
        // that as a quarter turn), and it is held so.
        int pixelFold = DuoTurns.bookTurns(2208 / 380f, 1840 / 380f, 2092 / 408f);
        if (xiaomi18 != 3) throw new AssertionError("Xiaomi 18 Fold: " + xiaomi18);
        if (mixFold4 != 0) throw new AssertionError("MIX Fold 4: " + mixFold4);
        if (pixel10 != 0) throw new AssertionError("Pixel 10 Pro Fold: " + pixel10);
        if (pixelFold != 1) throw new AssertionError("Pixel Fold: " + pixelFold);

        // The folded screen not seen yet: the unfolded one's shape says the same.
        if (DuoTurns.bookTurns(1672, 2364, 0) != xiaomi18) throw new AssertionError("Xiaomi 18, unseen");
        if (DuoTurns.bookTurns(2224, 2488, 0) != mixFold4) throw new AssertionError("MIX Fold 4, unseen");
        if (DuoTurns.bookTurns(2076, 2152, 0) != pixel10) throw new AssertionError("Pixel 10 Pro, unseen");
        if (DuoTurns.bookTurns(2208, 1840, 0) != pixelFold) throw new AssertionError("Pixel Fold, unseen");

        for (int q = 0; q < 4; q++) {
            // The outer panel, and the inner panel on the folded screen: the screen's own turns.
            if (DuoTurns.pictureTurns(q, false, true, 0) != q) throw new AssertionError("outer panel " + q);
            if (DuoTurns.pictureTurns(q, true, false, 0) != q) throw new AssertionError("inner, folded " + q);
            // The Xiaomi 18 Fold's, unfolded: the screen's own, as before.
            if (DuoTurns.pictureTurns(q, true, true, xiaomi18) != q) throw new AssertionError("Xiaomi 18 " + q);
        }
        // Held like a book, iOS is told an upright device: the picture's turns and one more for
        // the inner panel (PanelLink, DuoDisplay.deviceTurns).
        for (int book : new int[]{xiaomi18, mixFold4, pixel10, pixelFold})
            if (((DuoTurns.pictureTurns(book, true, true, book) + 1) & 3) != 0)
                throw new AssertionError("book " + book);
        // The MIX Fold 4 held like a book, its own way up: the picture a quarter turn.
        if (DuoTurns.pictureTurns(0, true, true, mixFold4) != 3) throw new AssertionError("MIX Fold 4 book");
        // Turned a quarter from that (rotation 1): the device on its side, the picture upright.
        if (DuoTurns.pictureTurns(1, true, true, mixFold4) != 0) throw new AssertionError("MIX Fold 4 turned");
    }
}
