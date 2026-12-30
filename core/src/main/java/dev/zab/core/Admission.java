package dev.zab.core;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/** Small independent access-ordered maps. Each operation touches a bounded number of entries. */
final class Admission {
    static final int ALLOW = 0, DENY = 1, FULL = 2;
    private static final long SECOND = 1_000_000_000L;

    private static final class Record {
        long seen = Long.MIN_VALUE, window, prompt;
        int count;
    }

    private static final class Shard {
        final LinkedHashMap<String, Record> records = new LinkedHashMap<>(64, .75f, true);
        final LinkedHashMap<String, Long> blocks = new LinkedHashMap<>();
        final long[] stamps = new long[32], distinct = new long[32];
        long missing = Long.MIN_VALUE;
        long latest = Long.MIN_VALUE;

        void expire(long now, int budget) {
            Iterator<Record> it = records.values().iterator();
            while (budget-- > 0 && it.hasNext()) {
                Record r = it.next();
                if (now - r.seen < 61 * SECOND) break;
                it.remove();
            }
            Iterator<Long> b = blocks.values().iterator();
            for (int i = 0; i < 16 && b.hasNext(); i++) {
                if (b.next() > now) break;
                b.remove();
            }
        }
    }

    private final Shard[] shards = new Shard[64];
    private final int limit, maxPerIp;
    private final long duration;
    final AtomicInteger inFlight = new AtomicInteger();
    private final int maxFlight;
    final int inspectionLimit;
    private final Budget loginBudget, statusBudget;

    // Separate downstream work budgets. Rejections still count toward every observed metric.
    private static final class Budget {
        final int perSecond;
        double tokens;
        long last;

        Budget(int rate) {
            perSecond = Math.max(1, rate);
            tokens = perSecond;
        }

        synchronized boolean take(long now) {
            if (last != 0 && now > last)
                tokens = Math.min(perSecond, tokens + (now - last) * (perSecond / 1e9));
            last = Math.max(now, last);
            if (tokens < 1) return false;
            tokens--;
            return true;
        }
    }

    boolean forward(boolean login, long now) {
        return (login ? loginBudget : statusBudget).take(now);
    }

    Admission(int maxPerIp, int minutes, int addresses, int maxFlight) {
        for (int i = 0; i < shards.length; i++) shards[i] = new Shard();
        this.limit = Math.max(1, addresses / shards.length);
        this.maxPerIp = Math.max(1, maxPerIp);
        this.duration = Math.max(1, minutes) * 60 * SECOND;
        this.maxFlight = Math.max(1, maxFlight);
        inspectionLimit = Math.max(1, this.maxFlight / 4);
        loginBudget = new Budget(Math.max(32, this.maxFlight / 4));
        statusBudget = new Budget(Math.max(128, this.maxFlight));
    }

    private Shard shard(String ip) {
        int h = ip.hashCode();
        return shards[(h ^ (h >>> 16)) & (shards.length - 1)];
    }

    boolean acquire() {
        int n;
        do {
            n = inFlight.get();
            if (n >= maxFlight) return false;
        } while (!inFlight.compareAndSet(n, n + 1));
        return true;
    }

    int check(String ip, long now, boolean enforce) {
        Shard s = shard(ip);
        synchronized (s) {
            now = s.latest = Math.max(now, s.latest);
            Record r = s.records.get(ip);
            if (r == null) {
                if (s.records.size() >= limit) s.expire(now, 8);
                if (s.records.size() >= limit) {
                    // Only retire inactive accounting entries. Keep live challenges and blocks.
                    Iterator<Record> it = s.records.values().iterator();
                    if (it.hasNext()) {
                        Record oldest = it.next();
                        if (now - oldest.seen > 2 * SECOND
                                && (oldest.prompt == 0 || now - oldest.prompt > 60 * SECOND))
                            it.remove();
                    }
                }
                if (s.records.size() >= limit) {
                    s.missing = now;
                    return enforce ? FULL : ALLOW;
                }
                r = new Record();
                s.records.put(ip, r);
            }
            long bucket = Math.floorDiv(now, Traffic.STEP);
            // Mark the windows containing this IP, extending an existing interval only
            // by the newly covered buckets. This preserves the last completed window.
            long next =
                    r.seen == Long.MIN_VALUE
                            ? bucket
                            : Math.max(bucket, Math.floorDiv(r.seen, Traffic.STEP) + 20);
            for (long t = next; t < bucket + 20; t++) {
                int idx = (int) t & 31;
                if (s.stamps[idx] != t) {
                    s.stamps[idx] = t;
                    s.distinct[idx] = 0;
                }
                s.distinct[idx]++;
            }
            r.seen = now;
            if (!enforce) return ALLOW;
            Long until = s.blocks.get(ip);
            if (until != null) {
                if (until > now) return DENY;
                s.blocks.remove(ip);
            }
            if (r.count == 0 || now - r.window >= SECOND) {
                r.window = now;
                r.count = 0;
            }
            if (++r.count <= maxPerIp) return ALLOW;
            block(s, ip, now);
            return DENY;
        }
    }

    private void block(Shard s, String ip, long now) {
        s.blocks.remove(ip);
        if (s.blocks.size() >= limit) {
            Iterator<String> it = s.blocks.keySet().iterator();
            it.next();
            it.remove();
        }
        s.blocks.put(ip, now + duration);
    }

    void punish(String ip, long now) {
        Shard s = shard(ip);
        synchronized (s) {
            block(s, ip, now);
        }
    }

    boolean unblock(String ip) {
        Shard s = shard(ip);
        synchronized (s) {
            Record r = s.records.get(ip);
            if (r != null) {
                r.count = 0;
                r.prompt = 0;
            }
            return s.blocks.remove(ip) != null;
        }
    }

    boolean challenge(String ip, long now) {
        Shard s = shard(ip);
        synchronized (s) {
            Record r = s.records.get(ip);
            if (r == null) return true;
            long age = now - r.prompt;
            if (r.prompt == 0 || age > 60 * SECOND) {
                r.prompt = now;
                return true;
            }
            if (age < SECOND * 3 / 2) return true;
            r.prompt = 0;
            return false;
        }
    }

    // Use the same completed 50 ms boundary as the traffic snapshot.
    long distinct(long now) {
        long end = Math.floorDiv(now, Traffic.STEP) - 1, sum = 0;
        int idx = (int) end & 31;
        for (Shard s : shards)
            synchronized (s) {
                if (s.missing != Long.MIN_VALUE && now - s.missing < SECOND + Traffic.STEP)
                    return -1;
                if (s.stamps[idx] == end) sum += s.distinct[idx];
            }
        return sum;
    }

    int blockCount() {
        int count = 0;
        for (Shard shard : shards) {
            synchronized (shard) { count += shard.blocks.size(); }
        }
        return count;
    }

    int maintain(long now) {
        int n = 0;
        for (Shard s : shards)
            synchronized (s) {
                s.expire(now, 64);
                n += s.blocks.size();
            }
        return n;
    }
}
