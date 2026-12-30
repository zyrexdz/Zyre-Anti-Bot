package dev.zab.core;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/** Only successful joins are persisted. File I/O never runs under the address lock. */
final class VerifiedStore {
    private static final long TTL = 24 * 60 * 60 * 1000L;
    private final ConcurrentHashMap<String, Long> entries = new ConcurrentHashMap<>();
    private final LinkedHashSet<String> order = new LinkedHashSet<>();
    private final Path path;
    private final int limit;
    private final Consumer<String> log;
    private boolean dirty;

    VerifiedStore(File directory, int limit, Consumer<String> log) {
        path = directory.toPath().resolve("verified.txt");
        this.limit = limit;
        this.log = log;
    }

    int size() {
        return entries.size();
    }

    boolean contains(String ip, long now) {
        Long end = entries.get(ip);
        return end != null && end > now;
    }

    synchronized void verify(String ip, long now) {
        put(ip, now + TTL);
        dirty = true;
    }

    private void put(String ip, long end) {
        order.remove(ip);
        if (order.size() >= limit) {
            Iterator<String> it = order.iterator();
            entries.remove(it.next());
            it.remove();
            dirty = true;
        }
        order.add(ip);
        entries.put(ip, end);
    }

    void load() {
        if (!Files.exists(path)) return;
        long now = System.currentTimeMillis();
        try (BufferedReader in = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            while ((line = in.readLine()) != null) {
                String[] fields = line.trim().split("\\s+", 2);
                if (fields[0].isEmpty() || fields[0].length() > 128) continue;
                long end = now + TTL;
                if (fields.length == 1) dirty = true;
                else
                    try {
                        end = Math.min(end, Long.parseLong(fields[1]));
                    } catch (NumberFormatException invalid) {
                        dirty = true;
                        continue;
                    }
                if (end > now) put(fields[0], end);
                else dirty = true;
            }
            List<Map.Entry<String, Long>> byExpiry = new ArrayList<>(entries.entrySet());
            byExpiry.sort(Map.Entry.comparingByValue());
            order.clear();
            for (Map.Entry<String, Long> entry : byExpiry) order.add(entry.getKey());
        } catch (IOException e) {
            log.accept("Could not load verified.txt: " + e.getMessage());
        }
    }

    void save() {
        synchronized (this) {
            long now = System.currentTimeMillis();
            for (Iterator<String> it = order.iterator(); it.hasNext(); ) {
                String ip = it.next();
                if (entries.get(ip) > now) break;
                entries.remove(ip);
                it.remove();
                dirty = true;
            }
            if (!dirty) return;
            dirty = false;
        }
        Path temp = path.resolveSibling("verified.txt.tmp");
        try {
            Files.createDirectories(path.getParent());
            try (BufferedWriter out = Files.newBufferedWriter(temp, StandardCharsets.UTF_8)) {
                // A concurrent join marks the next save dirty again. Keep reads lock-free.
                for (Map.Entry<String, Long> e : entries.entrySet()) {
                    out.write(e.getKey());
                    out.write(' ');
                    out.write(e.getValue().toString());
                    out.newLine();
                }
            }
            try {
                Files.move(
                        temp,
                        path,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, path, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            synchronized (this) {
                dirty = true;
            }
            log.accept("Could not save verified.txt: " + e.getMessage());
        }
    }
}
