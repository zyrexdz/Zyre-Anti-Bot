package dev.zab.core;

import static dev.zab.core.Traffic.*;

import static org.junit.Assert.*;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

public class TrafficTest {
    @Rule public TemporaryFolder dir = new TemporaryFolder();

    @Test
    public void rawCountsAcrossWorkersAndDelayedUpdates() throws Exception {
        AtomicLong clock = new AtomicLong();
        Traffic t = new Traffic(clock::get);
        ExecutorService workers = Executors.newFixedThreadPool(8);
        try {
            List<Future<?>> runs = new ArrayList<>();
            for (int i = 0; i < 8; i++)
                runs.add(
                        workers.submit(
                                () -> {
                                    for (int j = 0; j < 125000; j++) {
                                        t.count(CPS);
                                        t.count(j % 2 == 0 ? LOGIN : STATUS);
                                    }
                                }));
            for (Future<?> run : runs) run.get(10, TimeUnit.SECONDS);
        } finally {
            workers.shutdownNow();
        }
        clock.set(STEP);
        Traffic.Snapshot s = t.read();
        assertEquals(1000000, s.rate[CPS]);
        assertEquals(500000, s.rate[LOGIN]);
        assertEquals(500000, s.rate[STATUS]);
        clock.set(STEP * 20);
        assertEquals(1000000, t.read().rate[CPS]);
        clock.set(STEP * 21);
        assertEquals(0, t.read().rate[CPS]);
        clock.set(STEP * 128);
        t.count(CPS);
        clock.addAndGet(STEP);
        assertEquals(1, t.read().rate[CPS]);
        assertEquals(1000001, t.read().total[CPS]);
    }

    @Test
    public void boundedAdmissionAndReconnect() {
        Admission a = new Admission(2, 1, 64, 2);
        assertTrue(a.acquire());
        assertTrue(a.acquire());
        assertFalse(a.acquire());
        long time = STEP * 50;
        assertEquals(0, a.check("one", time, true));
        assertTrue(a.challenge("one", time));
        assertTrue(a.challenge("one", time + STEP * 10));
        assertFalse(a.challenge("one", time + STEP * 31));
        assertEquals(0, a.check("one", time + STEP, true));
        assertEquals(1, a.check("one", time + STEP * 2, true));
        assertEquals(1, a.distinct(time + STEP * 2));
        assertEquals(1, a.distinct(time + STEP * 22));
        assertEquals(0, a.distinct(time + STEP * 23));
        assertTrue(a.unblock("one"));
        assertEquals(0, a.check("one", time + STEP * 3, true));
        int passed = 0;
        for (int i = 0; i < 1000; i++) if (a.check("key" + i, time + STEP * 4, true) == 0) passed++;
        assertTrue(passed <= 63);
        assertEquals(-1, a.distinct(time + STEP * 4));
        assertEquals(0, a.maintain(time + STEP * 2000));
    }

    @Test
    public void separateBudgetsRefill() {
        Admission a = new Admission(6, 1, 128, 8);
        for (int i = 0; i < 32; i++) assertTrue(a.forward(true, STEP));
        assertFalse(a.forward(true, STEP));
        assertTrue(a.forward(false, STEP));
        assertTrue(a.forward(true, STEP * 2));
    }

    @Test
    public void storeExpiresAndSkipsCleanWrites() throws Exception {
        Path path = dir.getRoot().toPath().resolve("verified.txt");
        VerifiedStore v = new VerifiedStore(dir.getRoot(), 2, s -> fail(s));
        long now = System.currentTimeMillis();
        v.verify("a", now);
        v.verify("b", now);
        v.verify("c", now);
        v.save();
        assertEquals(2, Files.readAllLines(path).size());
        Files.setLastModifiedTime(path, java.nio.file.attribute.FileTime.fromMillis(1234000));
        v.save();
        assertEquals(1234000, Files.getLastModifiedTime(path).toMillis());
        VerifiedStore copy = new VerifiedStore(dir.getRoot(), 2, s -> fail(s));
        copy.load();
        assertFalse(copy.contains("a", now));
        assertTrue(copy.contains("b", now));
        assertFalse(copy.contains("b", now + TimeUnit.DAYS.toMillis(2)));
    }

    @Test
    public void modeAndResetDoNotChangeTotals() {
        Zab z =
                new Zab(
                        2,
                        5,
                        40,
                        10,
                        true,
                        3,
                        Collections.singleton("trusted"),
                        dir.getRoot(),
                        s -> {},
                        () -> 0);
        z.setMode("off");
        assertTrue(z.connect("one"));
        z.command(new String[] {"peak", "on"});
        assertTrue(z.isBlacklistOn());
        assertTrue(z.isPeak());
        z.command(new String[] {"barely", "on"});
        assertFalse(z.isPeak());
        assertTrue(z.isBarely());
        assertTrue(z.connect("one"));
        assertTrue(z.connect("one"));
        assertFalse(z.connect("one"));
        assertTrue(z.connect("trusted"));
        z.command(new String[] {"reset"});
        assertEquals(5, z.traffic.read().total[CPS]);
        assertEquals(1, z.traffic.read().total[BLOCKED]);
    }
}
