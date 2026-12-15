// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

public final class PhoneDisplayTest {
    public static void main(String[] args) throws Exception {
        java.nio.file.Path root = java.nio.file.Files.createTempDirectory("phone-scale");
        java.nio.file.Path cache = root.resolve("private/var/containers/Shared/SystemGroup/"
                + "systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist");
        try {
            java.nio.file.Files.createDirectories(cache.getParent());
            for (int from : new int[]{0, 2, 3}) for (int to : new int[]{2, 3}) {
                java.nio.file.Files.write(cache, new byte[]{1});
                if (!PhoneDisplay.refreshScale(root.toFile(), from, to)
                        || java.nio.file.Files.exists(cache) != (from == to))
                    throw new AssertionError(from + " -> " + to);
            }
        } finally {
            for (java.nio.file.Path p = cache; p.startsWith(root); p = p.getParent())
                java.nio.file.Files.deleteIfExists(p);
        }
        if (!new PhoneDisplay(-1, 0).standard()) throw new AssertionError();
        if (!new PhoneDisplay(390, 3).mode().equals("1170x2532")) throw new AssertionError();
        if (!new PhoneDisplay(390, 2).mode().equals("780x1688")) throw new AssertionError();
        PhoneDisplay stock = new PhoneDisplay(390, 3);
        if (stock.effective(java.util.Collections.emptyList()) != null) throw new AssertionError();
        if (!stock.effective(java.util.Arrays.asList("--phone-display", stock.spec(),
                "--phone-display", "780x1688@2")).mode().equals("780x1688")) throw new AssertionError();
        try {
            stock.effective(java.util.Arrays.asList("--phone-display", "123x456@2"));
            throw new AssertionError();
        } catch (IllegalArgumentException expected) { }
        PhoneDisplay foldOuter = PhoneDisplay.forScreen(968, 2376, 3);
        if (!foldOuter.spec().equals("966x2370@3") || foldOuter.standard()) throw new AssertionError(foldOuter.spec());
        if (!stock.effective(java.util.Arrays.asList("--phone-display", "966x2370@3")).spec().equals("966x2370@3"))
            throw new AssertionError();
        PhoneDisplay foldInner = PhoneDisplay.forScreen(1856, 2160, 3);
        if (!foldInner.spec().equals("1854x2160@3")) throw new AssertionError(foldInner.spec());
        PhoneDisplay foldInner2x = PhoneDisplay.forScreen(1856, 2160, 2);
        if (!foldInner2x.spec().equals("1236x1440@2")) throw new AssertionError(foldInner2x.spec());
        PhoneDisplay duoLegacyLand = PhoneDisplay.resolve(true, 951, 2, 1856, 2160);
        if (!duoLegacyLand.spec().equals("2007x2853@3")) throw new AssertionError(duoLegacyLand.spec());
        PhoneDisplay duoInner = PhoneDisplay.resolve(true, 669, 3, 1856, 2160);
        if (!duoInner.spec().equals("2007x2853@3")) throw new AssertionError(duoInner.spec());
        if (!stock.effective(java.util.Arrays.asList("--phone-display", "2007x2853@3"), true).spec().equals("2007x2853@3"))
            throw new AssertionError();
        PhoneDisplay duoOuter = PhoneDisplay.resolve(true, 466, 3, 1856, 2160);
        if (!duoOuter.spec().equals("1398x2034@3")) throw new AssertionError(duoOuter.spec());
        PhoneDisplay duoFull = PhoneDisplay.resolve(true, 928, 2, 1856, 2160);
        if (!duoFull.spec().equals("1856x2160@2")) throw new AssertionError(duoFull.spec());
        if (!stock.effective(java.util.Arrays.asList("--phone-display", "1856x2160@2"), true).spec().equals("1856x2160@2"))
            throw new AssertionError();
        if (new PhoneDisplay(390, 3).effective(java.util.Collections.emptyList(), true) == null)
            throw new AssertionError("duo 390@3 is not duo default");
        for (int w : PhoneDisplay.WIDTHS) {
            PhoneDisplay fast = new PhoneDisplay(w, 2), full = new PhoneDisplay(w, 3);
            if (fast.height * 3 != full.height * 2 || fast.width * 3 != full.width * 2
                    || full.height % 2 != 0 || full.width % 2 != 0) throw new AssertionError(w);
            for (boolean saving : new boolean[]{false, true}) {
                PhoneDisplay auto = new PhoneDisplay(w, PhoneDisplay.AUTO, saving);
                if (auto.quality != PhoneDisplay.AUTO || !auto.spec().equals((saving ? fast : full).spec()))
                    throw new AssertionError(auto.spec());
                if (!new PhoneDisplay(w, 3, saving).spec().equals(full.spec())
                        || !new PhoneDisplay(w, 2, saving).spec().equals(fast.spec()))
                    throw new AssertionError("manual");
                if (auto.effective(java.util.Arrays.asList("--panel", "1170x2532@460")) != null)
                    throw new AssertionError("explicit panel");
                PhoneDisplay forced = saving ? full : fast;
                if (!auto.effective(java.util.Arrays.asList("--phone-display", forced.spec()))
                        .spec().equals(forced.spec())) throw new AssertionError("override");
                if ((auto.effective(java.util.Collections.emptyList()) == null) != (w == 390 && !saving))
                    throw new AssertionError("standard");
            }
            for (PhoneDisplay p : new PhoneDisplay[]{fast, full})
                System.out.println(p.mode() + "@" + p.scale);
        }
    }
}
