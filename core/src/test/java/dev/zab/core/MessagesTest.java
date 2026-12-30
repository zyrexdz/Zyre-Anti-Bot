package dev.zab.core;

import static dev.zab.core.Traffic.*;
import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class MessagesTest {
    private static final String PREFIX = "§e§lZAB §8| ";
    @Rule public TemporaryFolder dir = new TemporaryFolder();
    private final List<String> console = new ArrayList<>();

    private Zab core() {
        return new Zab(6, 5, 40, 10, true, 3, Collections.emptySet(), dir.getRoot(),
                console::add, () -> 0);
    }

    @Test
    public void allSixRecordsAnnounceOnConsecutiveTicksInOrder() {
        Zab z = core();
        long[] rates = new long[LABEL.length];
        Arrays.fill(rates, 2);
        z.updateDisplay(rates, 2, STEP);
        assertNull(z.pollEvent());
        String[] labels = {"§9CPS", "§aIPSEC", "§6Logins", "§ePings", "§dMOTD", "§5Handshakes"};
        for (int tick = 2; tick <= 3; tick++) {
            int n = tick == 2 ? 3 : 10;
            Arrays.fill(rates, n);
            z.updateDisplay(rates, n, STEP * tick);
            String suffix = tick == 2 ? "§a0 §7→ §a3" : "§a3 §7→ §e10";
            for (String label : labels) assertEquals(PREFIX + label + " §7peak: " + suffix, z.pollEvent());
            assertNull(z.pollEvent());
        }
        z.updateDisplay(rates, -1, STEP * 4);
        assertNull(z.pollEvent());
        z.flushConsole();
        assertEquals(12, console.size());
        assertEquals("ZAB | CPS peak: 0 → 3", console.get(0));
        assertEquals("ZAB | Handshakes peak: 3 → 10", console.get(11));
        assertEquals(PREFIX + "§7Traffic peaks reset.", z.command(new String[]{"reset"}).get(0));
        z.updateDisplay(rates, 10, STEP * 5);
        for (String label : labels) assertEquals(PREFIX + label + " §7peak: §a0 §7→ §e10", z.pollEvent());
    }

    @Test
    public void attackTransitionsAndColorThresholds() {
        Zab z = core();
        long[] rates = new long[LABEL.length];
        rates[CPS] = 1000;
        z.updateDisplay(rates, 1, STEP);
        assertEquals(PREFIX + "§cUnder attack, new players must reconnect to verify.", z.pollEvent());
        assertEquals(PREFIX + "§9CPS §7peak: §a0 §7→ §c1,000", z.pollEvent());
        rates[CPS] = 300000;
        z.updateDisplay(rates, 1, 2 * STEP);
        assertEquals(PREFIX + "§9CPS §7peak: §c1,000 §7→ §4300,000", z.pollEvent());
        rates[CPS] = 0;
        z.updateDisplay(rates, 0, 202 * STEP);
        assertEquals(PREFIX + "§aAttack ended.", z.pollEvent());
        z.setMode("off");
        rates[CPS] = 40;
        z.updateDisplay(rates, 1, 203 * STEP);
        assertEquals(PREFIX + "§cUnder attack.", z.pollEvent());
        assertNull(z.pollEvent());
    }

    @Test
    public void classicStatsAndExtraCountersRemainSeparate() {
        Zab z = core();
        long[] rates = new long[LABEL.length];
        rates[LOGIN] = 100;
        z.updateDisplay(rates, 1000, STEP);
        List<String> stats = z.command(new String[]{"stats"});
        assertEquals(9, stats.size());
        assertEquals(PREFIX + "§aIPSEC: §a0 §8(§7peak §c1,000§8)", stats.get(1));
        assertEquals(PREFIX + "§6Logins: §a0 §8(§7peak §6100§8)", stats.get(2));
        assertEquals(PREFIX + "§7Bytes/s: §a0", stats.get(7));
        assertEquals(PREFIX + "§7Blacklist: §aon §8| §7Attack: §ano §8| §7Blocked IPs: §f0 §8| §7Verified IPs: §f0", stats.get(8));
        z.traffic.count(UNKNOWN);
        assertTrue(z.command(new String[]{"stats", "full"}).stream()
                .anyMatch(line -> line.contains("Unknown") && line.endsWith("§f1")));
        assertEquals(8, z.command(new String[0]).size());
        assertEquals(Arrays.asList("verbose", "antiafk", "blacklist", "barely", "peak", "stats", "reset", "unblock"),
                Zab.complete(new String[]{""}));
    }
}
