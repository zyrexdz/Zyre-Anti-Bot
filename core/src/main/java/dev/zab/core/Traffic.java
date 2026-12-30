package dev.zab.core;

import java.util.Arrays;
import java.util.function.LongSupplier;

/** Count at observation time. Never extrapolate a short interval or smear a late tick. */
final class Traffic {
    static final int CPS = 0,
            LOGIN = 1,
            STATUS = 2,
            MOTD = 3,
            HANDSHAKE = 4,
            BLOCKED = 5,
            UNKNOWN = 6,
            START = 7,
            BYTES = 8,
            REJOIN = 9,
            TIMEOUT = 10,
            CAPACITY = 11,
            PASSED = 12;
    static final String[] LABEL = {
        "CPS",
        "Login intent",
        "Ping intent",
        "MOTD",
        "Handshake",
        "Blocked",
        "Unknown",
        "Login Start",
        "Inspected bytes",
        "Rejoin prompts",
        "Timeouts",
        "Capacity drops",
        "Forwarded"
    };
    static final long STEP = 50_000_000L;
    private static final int WINDOW = 20, RING = 64;
    private final Stripe[] stripes = new Stripe[32];
    private final LongSupplier clock;
    private final long origin;

    Traffic(LongSupplier clock) {
        this.clock = clock;
        origin = Math.floorDiv(clock.getAsLong(), STEP) * STEP;
        for (int i = 0; i < stripes.length; i++) stripes[i] = new Stripe();
    }

    private static final class Stripe {
        final long[] total = new long[LABEL.length];
        final long[][] slots = new long[RING][LABEL.length];
        final long[] stamps = new long[RING];

        Stripe() {
            Arrays.fill(stamps, -1);
        }
    }

    void count(int metric) {
        add(metric, 1);
    }

    void add(int metric, long amount) {
        Stripe s = stripes[(int) Thread.currentThread().getId() & (stripes.length - 1)];
        synchronized (s) {
            long stamp = (clock.getAsLong() - origin) / STEP;
            int i = (int) stamp & (RING - 1);
            if (s.stamps[i] != stamp) {
                Arrays.fill(s.slots[i], 0);
                s.stamps[i] = stamp;
            }
            s.slots[i][metric] += amount;
            s.total[metric] += amount;
        }
    }

    static final class Snapshot {
        final long[] rate = new long[LABEL.length], total = new long[LABEL.length];
        final long end;

        Snapshot(long end) {
            this.end = end;
        }
    }

    Snapshot read() {
        long end = (clock.getAsLong() - origin) / STEP;
        Snapshot result = new Snapshot(origin + end * STEP);
        for (Stripe s : stripes) {
            synchronized (s) {
                for (int k = 0; k < LABEL.length; k++) result.total[k] += s.total[k];
                for (long t = Math.max(0, end - WINDOW); t < end; t++) {
                    int i = (int) t & (RING - 1);
                    if (s.stamps[i] != t) continue;
                    long[] slot = s.slots[i];
                    for (int k = 0; k < LABEL.length; k++) result.rate[k] += slot[k];
                }
            }
        }
        return result;
    }
}
