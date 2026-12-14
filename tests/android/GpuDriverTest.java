// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;

public class GpuDriverTest {
    public static void main(String[] args) throws Exception {
        File home = Files.createTempDirectory("gpu-driver").toFile();
        File driver = new File(home, "gpu-driver"), log = new File(home, "gpu-host.log");
        try {
            Files.write(driver.toPath(), Arrays.asList("system", "current"));
            if (Gpu.preferTurnip(home, "current", Device.MAC)) throw new AssertionError("no log");
            Files.write(log.toPath(), Arrays.asList("reims-vgpu: device lost (rt-device-lost)"));
            if (!Gpu.preferTurnip(home, "current", Device.MAC)) throw new AssertionError("lost GPU");
            if (Gpu.preferTurnip(home, "new", Device.MAC)) throw new AssertionError("update");
            if (Gpu.preferTurnip(home, "current", Device.PHONE)) throw new AssertionError("phone");
            Files.write(driver.toPath(), Arrays.asList("turnip", "current"));
            if (!Gpu.preferTurnip(home, "current", Device.PHONE)) throw new AssertionError("remembered");
            if (!Gpu.driverOrder(false, Gpu.DriverChoice.TURNIP, true).equals(Arrays.asList(false)))
                throw new AssertionError("no turnip carried");
            if (!Gpu.driverOrder(true, Gpu.DriverChoice.AUTO, false).equals(Arrays.asList(false, true)))
                throw new AssertionError("auto system first");
            if (!Gpu.driverOrder(true, Gpu.DriverChoice.AUTO, true).equals(Arrays.asList(true, false)))
                throw new AssertionError("auto turnip first");
            if (!Gpu.driverOrder(true, Gpu.DriverChoice.SYSTEM, true).equals(Arrays.asList(false, true)))
                throw new AssertionError("forced system first");
            if (!Gpu.driverOrder(true, Gpu.DriverChoice.TURNIP, false).equals(Arrays.asList(true, false)))
                throw new AssertionError("forced turnip first");
        } finally {
            Files.deleteIfExists(log.toPath());
            Files.deleteIfExists(driver.toPath());
            Files.delete(home.toPath());
        }
    }
}
