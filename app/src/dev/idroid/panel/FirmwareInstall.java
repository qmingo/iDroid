// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The downloaded firmware made into the root iOS boots: libfwprep.so (tools/fwprep, a
 * program named as a library like ikernel) decrypts the two images as it reads them,
 * unpacks them, prepares the shared cache, writes the IOKit registry and makes the Data
 * volume, in files/root.new; that becomes files/root when it is all there. An install
 * that stops part way starts over. Run by DownloadService after the download.
 */
final class FirmwareInstall {
    private static final String TAG = "iDroid";

    /**
     * The steps fwprep reports, with their weight in the whole (bytes it writes, or the
     * like): the System volume and the cryptex are what take the time. The two sizes are
     * this firmware's (FirmwareDownload's build).
     */
    private static final String[] STEPS = {"system", "cryptex", "cache", "registry", "data"};
    private static final long[] WEIGHTS = {14_487_942_246L, 7_641_786_443L, 1_500_000_000L, 10_000_000L, 300_000_000L};
    static final long TOTAL;
    static {
        long t = 0;
        for (long w : WEIGHTS) t += w;
        TOTAL = t;
    }

    enum Phase { IDLE, RUNNING, DONE, FAILED }

    static final class Status {
        volatile Phase phase = Phase.IDLE;
        volatile int step = -1;     // index in STEPS
        volatile long done;         // in TOTAL's units
        volatile double rate;       // units a second, smoothed
        volatile String error;
    }

    static final Status status = new Status();

    private final Context context;
    private volatile Process process;
    private volatile boolean stopped;

    FirmwareInstall(Context c) {
        context = c.getApplicationContext();
    }

    static File staging(Context c) {
        return new File(Kernel.home(c), "root.new");
    }

    /** The step under way, as its name in fwprep's terms, or null. */
    static String stepName() {
        int s = status.step;
        return s >= 0 && s < STEPS.length ? STEPS[s] : null;
    }

    void stop() {
        stopped = true;
        Process p = process;
        if (p != null) p.destroy();
    }

    /** Runs the install from downloaded members; returns whether the root is in place. */
    boolean run() {
        return run(null);
    }

    /**
     * Runs the install to its end; when `ipswUri` is non-null, reads the firmware members
     * directly out of that local IPSW archive via a Unix socket fd transfer (no copy).
     * Returns whether the root is in place.
     */
    boolean run(Uri ipswUri) {
        status.phase = Phase.RUNNING;
        status.step = -1;
        status.done = 0;
        status.rate = 0;
        status.error = null;
        File home = Kernel.home(context), root = new File(home, "root"), staging = staging(context);
        String libs = context.getApplicationInfo().nativeLibraryDir;
        String lastError = null;
        ParcelFileDescriptor pfd = null;
        LocalServerSocket server = null;
        Thread fdSender = null;
        String sockName = null;
        AtomicBoolean fdSent = new AtomicBoolean();
        try {
            if (ipswUri != null) {
                pfd = context.getContentResolver().openFileDescriptor(ipswUri, "r");
                if (pfd == null) throw new IOException("cannot open selected file");
                sockName = "dev.idroid.panel.ipsw." + android.os.Process.myPid() + "." + System.nanoTime();
                server = new LocalServerSocket(sockName);
                final LocalServerSocket srv = server;
                final ParcelFileDescriptor fdHolder = pfd;
                fdSender = new Thread(() -> {
                    try (LocalSocket client = srv.accept()) {
                        fdSent.set(true);
                        client.setFileDescriptorsForSend(new FileDescriptor[] {fdHolder.getFileDescriptor()});
                        client.getOutputStream().write(1);
                        client.getOutputStream().flush();
                    } catch (IOException e) {
                        if (!stopped) Log.w(TAG, "ipsw fd transfer: " + e.getMessage());
                    }
                }, "ipsw-fd-sender");
                fdSender.start();
            }
            List<String> cmd = new ArrayList<>();
            cmd.add(libs + "/libfwprep.so");
            cmd.add("install");
            cmd.add("-firmware");
            cmd.add(FirmwareDownload.dir(context).getPath());
            if (sockName != null) {
                cmd.add("-ipsw-sock");
                cmd.add(sockName);
            }
            cmd.add("-root");
            cmd.add(staging.getPath());
            cmd.add("-ikernel");
            cmd.add(libs + "/libikernel.so");
            ProcessBuilder b = new ProcessBuilder(cmd)
                    .directory(home)
                    .redirectError(new File(home, "fwprep.log"));
            process = b.start();
            if (stopped) process.destroy();
            long base = 0, sampleAt = System.nanoTime(), sampleDone = 0;
            boolean finished = false;
            try (BufferedReader r = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                for (String line; (line = r.readLine()) != null; ) {
                    String[] w = line.split(" ", 3);
                    if (w[0].equals("step") && w.length > 1) {
                        if (status.step >= 0) base += WEIGHTS[status.step];
                        status.step = indexOf(w[1]);
                        if (w[1].equals("done")) finished = true;
                        status.done = base;
                    } else if (w[0].equals("progress") && w.length > 2 && status.step >= 0) {
                        long a = Long.parseLong(w[1]), t = Long.parseLong(w[2].split(" ")[0]);
                        long weight = WEIGHTS[status.step];
                        // Unpacking reports bytes written (and files); the others "n of t".
                        long part = status.step <= 1 ? Math.min(a, weight) : (t > 0 ? weight * a / t : 0);
                        status.done = base + part;
                    } else if (w[0].equals("error")) {
                        lastError = line.substring(6);
                    }
                    long now = System.nanoTime();
                    if (now - sampleAt >= 2_000_000_000L) {
                        double rate = (status.done - sampleDone) * 1e9 / (now - sampleAt);
                        status.rate = status.rate == 0 ? rate : 0.7 * status.rate + 0.3 * rate;
                        sampleAt = now;
                        sampleDone = status.done;
                    }
                }
            }
            int exit = process.waitFor();
            if (stopped) {
                status.phase = Phase.IDLE;
                return false;
            }
            if (exit != 0 || !finished) throw new IOException(lastError != null ? lastError : "fwprep exited with " + exit);
            if (root.exists() && !deleteTree(root)) throw new IOException("cannot remove the old " + root);
            if (!staging.renameTo(root)) throw new IOException("cannot rename " + staging);
            if (ipswUri != null) FirmwareDownload.delete(context);  // drop any partial online download
            status.done = TOTAL;
            status.phase = Phase.DONE;
            Log.i(TAG, "firmware installed" + (ipswUri != null ? " (local IPSW)" : ""));
            return true;
        } catch (IOException | InterruptedException | RuntimeException e) {
            Log.e(TAG, "firmware install failed (files/fwprep.log)", e);
            status.error = e.getMessage();
            status.phase = Phase.FAILED;
            return false;
        } finally {
            process = null;
            if (server != null) {
                try {
                    server.close();
                } catch (IOException ignored) {
                }
                if (!fdSent.get() && sockName != null) {
                    try (LocalSocket wake = new LocalSocket()) {
                        wake.connect(new android.net.LocalSocketAddress(sockName));
                    } catch (IOException ignored) {
                    }
                }
            }
            if (fdSender != null) {
                try {
                    fdSender.join(1000);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
            if (pfd != null) {
                try {
                    pfd.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static int indexOf(String step) {
        for (int i = 0; i < STEPS.length; i++) if (STEPS[i].equals(step)) return i;
        return -1;
    }

    private static boolean deleteTree(File f) {
        if (f.isDirectory() && !java.nio.file.Files.isSymbolicLink(f.toPath())) {
            File[] all = f.listFiles();
            if (all != null) for (File c : all) deleteTree(c);
        }
        return f.delete() || !f.exists();
    }
}
