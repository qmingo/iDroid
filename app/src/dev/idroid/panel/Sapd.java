// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.util.Arrays;
import java.util.List;

/**
 * The App Store SAP (Mescal) signing helper (tools/sapd), packaged as libsapd.so
 * alongside libgpuhost.so and launched beside iOS on 127.0.0.1:8099.
 */
final class Sapd {
    private static final String TAG = "iDroid";
    static final String HOST = "libsapd.so";

    private Sapd() { }

    static Process start(Context c, File home) {
        File exe = new File(c.getApplicationInfo().nativeLibraryDir, HOST);
        if (!exe.exists()) {
            Log.w(TAG, "sapd binary missing: " + exe);
            return null;
        }
        File sapdHome = new File(home, "sapd-home");
        new File(sapdHome, "tmp").mkdirs();
        File log = new File(home, "sapd.log");
        if (log.length() > (2L << 20)) log.delete();
        List<String> cmd = Arrays.asList(exe.getPath(), "serve");
        try {
            ProcessBuilder b = new ProcessBuilder(cmd)
                    .directory(sapdHome)
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.appendTo(log));
            b.environment().put("SAPD_HOME", sapdHome.getPath());
            b.environment().put("HOME", sapdHome.getPath());
            b.environment().put("TMPDIR", new File(sapdHome, "tmp").getPath());
            return b.start();
        } catch (IOException e) {
            Log.w(TAG, "sapd did not start", e);
            return null;
        }
    }
}
