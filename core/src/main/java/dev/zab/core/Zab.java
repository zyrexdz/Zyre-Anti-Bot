package dev.zab.core;

import static dev.zab.core.Traffic.*;

import java.io.File;
import java.text.NumberFormat;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.IntSupplier;

public final class Zab {
    public static final String PREFIX = "§e§lZAB §8| ";
    private static final List<String> MODES = Arrays.asList("on", "off", "peak", "barely");
    private static final List<String> COMMANDS =
            Arrays.asList(
                    "verbose",
                    "stats",
                    "reset",
                    "unblock",
                    "blacklist",
                    "peak",
                    "barely",
                    "antiafk");
    private final ScheduledExecutorService ticker = executor("ZAB-Stats"),
            storage = executor("ZAB-Storage");
    private final Queue<String> events = new ArrayBlockingQueue<>(64);
    final Traffic traffic = new Traffic(System::nanoTime);
    final Admission gate;
    final AtomicInteger listeners = new AtomicInteger();
    private final VerifiedStore verified;
    private final Set<String> trusted;
    private final int attackCps, minPeak;
    private final long cooldown;
    private final boolean verifyAttack;
    private final AntiAfkBot antiAfk;
    private final Consumer<String> log;
    private volatile String mode = "on", bar = buildBar(new long[LABEL.length], 0, false);
    private volatile boolean attack;
    private long lastBusy, lastNotice;
    private volatile long lastUpdate;
    private volatile int blocks;
    private final long[] peak = new long[LABEL.length];
    private long announced;

    private static ScheduledExecutorService executor(String name) {
        return Executors.newSingleThreadScheduledExecutor(
                task -> {
                    Thread t = new Thread(task, name);
                    t.setDaemon(true);
                    return t;
                });
    }

    public Zab(
            int max,
            int minutes,
            int threshold,
            int end,
            boolean verify,
            int minPeak,
            Set<String> trusted,
            File dir,
            Consumer<String> log,
            IntSupplier port) {
        this(max, minutes, threshold, end, verify, minPeak, trusted, dir, log, port, 0, 0);
    }

    public Zab(
            int max,
            int minutes,
            int threshold,
            int end,
            boolean verify,
            int minPeak,
            Set<String> trusted,
            File dir,
            Consumer<String> log,
            IntSupplier port,
            int addresses,
            int probes) {
        int heap = (int) Math.min(16384, Runtime.getRuntime().maxMemory() >> 20);
        int limit =
                addresses > 0
                        ? Math.max(64, addresses)
                        : Math.min(524288, Math.max(8192, heap * 64));
        int slots =
                probes > 0
                        ? probes
                        : Math.max(
                                128,
                                Math.min(heap, Runtime.getRuntime().availableProcessors() * 512));
        this.log = log;
        this.trusted = new HashSet<>(trusted);
        this.minPeak = Math.max(1, minPeak);
        gate = new Admission(max, minutes, limit, slots);
        verified = new VerifiedStore(dir, Math.min(limit, 65536), log);
        antiAfk = new AntiAfkBot(log, port);
        attackCps = Math.max(1, threshold);
        cooldown = TimeUnit.SECONDS.toNanos(Math.max(1, end));
        verifyAttack = verify;
    }

    public void start() {
        verified.load();
        ticker.scheduleAtFixedRate(
                () -> {
                    try {
                        tick();
                    } catch (RuntimeException e) {
                        log.accept("Stats error: " + e);
                    }
                },
                0,
                50,
                TimeUnit.MILLISECONDS);
        storage.scheduleWithFixedDelay(
                () -> blocks = gate.maintain(System.nanoTime()), 1, 1, TimeUnit.SECONDS);
        storage.scheduleWithFixedDelay(verified::save, 60, 60, TimeUnit.SECONDS);
    }

    public void stop() {
        ticker.shutdownNow();
        antiAfk.stop();
        storage.execute(verified::save);
        storage.shutdown();
        try {
            if (!storage.awaitTermination(3, TimeUnit.SECONDS))
                log.accept("Verification save still finishing");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public AntiAfkBot getAntiAfk() {
        return antiAfk;
    }

    public boolean checks(String ip) {
        return isBlacklistOn() && !trusted.contains(ip);
    }

    public boolean isBlacklistOn() {
        return !mode.equals("off");
    }

    public boolean isPeak() {
        return mode.equals("peak");
    }

    public boolean isBarely() {
        return mode.equals("barely");
    }

    public void setMode(String value) {
        String next = value == null ? "on" : value.toLowerCase(Locale.ROOT);
        mode = MODES.contains(next) ? next : "on";
    }

    boolean admit(String ip) {
        int result = gate.check(ip, System.nanoTime(), checks(ip));
        if (result == Admission.FULL) traffic.count(CAPACITY);
        if (result != Admission.ALLOW) traffic.count(BLOCKED);
        return result == Admission.ALLOW;
    }

    public boolean connect(String ip) {
        traffic.count(CPS);
        return admit(ip);
    }

    public void punish(String ip) {
        gate.punish(ip, System.nanoTime());
        traffic.count(BLOCKED);
    }

    boolean canForward(boolean login) {
        return !attack || gate.forward(login, System.nanoTime());
    }

    boolean needsReconnect(String ip) {
        return attack
                && verifyAttack
                && checks(ip)
                && !verified.contains(ip, System.currentTimeMillis())
                && gate.challenge(ip, System.nanoTime());
    }

    public void verify(String ip) {
        if (!trusted.contains(ip)) verified.verify(ip, System.currentTimeMillis());
    }

    public String pollEvent() {
        return events.poll();
    }

    private void tick() {
        Snapshot s = traffic.read();
        long now = System.nanoTime();
        if (lastUpdate == s.end) return;
        long[] r = s.rate;
        if (r[CPS] >= attackCps) lastBusy = now;
        boolean busy = lastBusy != 0 && now - lastBusy < cooldown;
        if (busy != attack) {
            attack = busy;
            events.offer(PREFIX + (busy ? "§cHigh traffic" : "§aTraffic normal"));
        }
        synchronized (peak) {
            for (int i = 0; i < peak.length; i++) peak[i] = Math.max(peak[i], r[i]);
            if (peak[CPS] > announced
                    && peak[CPS] >= minPeak
                    && now - lastNotice >= 1_000_000_000L) {
                announced = peak[CPS];
                lastNotice = now;
                events.offer(PREFIX + "§bCPS peak §f" + announced);
            }
        }
        bar = buildBar(r, gate.distinct(s.end), attack);
        lastUpdate = s.end;
    }

    private static final ThreadLocal<NumberFormat> HUD_NUMBERS =
            ThreadLocal.withInitial(() -> NumberFormat.getIntegerInstance(Locale.US));

    private static String stat(String label, long value) {
        if (value < 0) return label + ": §7?";
        String color = value < 10 ? "§a" : value < 100 ? "§e" : value < 1000 ? "§6"
                : value < 10000 ? "§c" : "§4";
        return label + ": " + color + HUD_NUMBERS.get().format(value);
    }

    // Both platform adapters share the original boss bar and action bar layout.
    static String buildBar(long[] r, long ips, boolean attack) {
        StringBuilder sb = new StringBuilder(220).append(PREFIX)
                .append(stat("§9CPS", r[CPS])).append(" §8• ")
                .append(stat("§aIPSEC", ips)).append(" §8• ")
                .append(stat("§6LOGINS", r[LOGIN])).append(" §8• ")
                .append(stat("§ePINGS", r[STATUS])).append(" §8• ")
                .append(stat("§dMOTD'S", r[MOTD])).append(" §8• ")
                .append(stat("§5HANDSHAKE/S", r[HANDSHAKE]));
        if (r[BLOCKED] > 0) sb.append(" §8• ").append(stat("§cBLOCKED", r[BLOCKED]));
        if (attack) sb.append(" §8• §4§lATTACK");
        else if (r[CPS] == 0 && ips == 0) sb.append(" §8• §5Waiting for attacks…");
        return sb.toString();
    }

    public String actionBar() {
        if (listeners.get() == 0) return "§cZAB • NO ACTIVE LISTENER • traffic unavailable";
        if (System.nanoTime() - lastUpdate > 250_000_000L) return "§cSTALE §r" + bar;
        return bar;
    }

    private List<String> stats() {
        Snapshot s = traffic.read();
        List<String> lines = new ArrayList<>();
        lines.add(
                PREFIX
                        + "§f"
                        + mode
                        + " §7| listeners §f"
                        + listeners.get()
                        + " §7| busy §f"
                        + attack
                        + " §7| pending §f"
                        + gate.inFlight.get()
                        + " §7| blocked IPs §f"
                        + blocks
                        + " §7| verified §f"
                        + verified.size());
        if (listeners.get() == 0) lines.add(PREFIX + "§cNo active listener. Traffic unavailable.");
        lines.add(PREFIX + "§7Last completed second / peak / total since start");
        synchronized (peak) {
            for (int i = 0; i < LABEL.length; i++)
                lines.add(
                        PREFIX
                                + "§b"
                                + LABEL[i]
                                + " §f"
                                + s.rate[i]
                                + " §8/ §f"
                                + Math.max(s.rate[i], peak[i])
                                + " §8/ §f"
                                + s.total[i]);
        }
        long ips = gate.distinct(s.end);
        lines.add(
                PREFIX
                        + "§aDistinct IPs §f"
                        + (ips < 0 ? "unavailable (capacity)" : Long.toString(ips))
                        + " §7| Unk = intent unavailable");
        return lines;
    }

    public List<String> command(String[] args) {
        String sub = args.length == 0 ? "" : args[0].toLowerCase(Locale.ROOT);
        String arg = args.length < 2 ? "" : args[1].toLowerCase(Locale.ROOT);
        String message;
        switch (sub) {
            case "stats":
                return stats();
            case "reset":
                synchronized (peak) {
                    System.arraycopy(traffic.read().rate, 0, peak, 0, peak.length);
                    announced = peak[CPS];
                }
                message = "Peaks reset. Lifetime totals preserved.";
                break;
            case "blacklist":
                if (MODES.contains(arg)) setMode(arg);
                message = "Mode §f" + mode + " §7(on, peak, barely, off)";
                break;
            case "barely":
            case "peak":
                if (arg.equals("on") || (arg.isEmpty() && !mode.equals(sub))) setMode(sub);
                else if (mode.equals(sub) && (arg.equals("off") || arg.isEmpty())) setMode("on");
                message = "Mode §f" + mode;
                break;
            case "unblock":
                message =
                        arg.isEmpty()
                                ? "/zab unblock <ip>"
                                : (gate.unblock(arg) ? "Unblocked " : "No block for ") + arg;
                break;
            case "antiafk":
                if (arg.equals("off")) return Collections.singletonList(antiAfk.stop());
                if (arg.equals("status"))
                    return Collections.singletonList(PREFIX + antiAfk.status());
                int port = 0;
                for (int i = 1; i < args.length; i++) {
                    if (args[i].equalsIgnoreCase("on")) continue;
                    if (AntiAfkBot.versionToProtocol(args[i]) > 0)
                        antiAfk.setTargetVersion(args[i]);
                    else
                        try {
                            int p = Integer.parseInt(args[i]);
                            if (p > 1000 && p <= 65535) port = p;
                        } catch (NumberFormatException ignored) {
                            return Collections.singletonList(PREFIX + "Unknown version");
                        }
                }
                return Collections.singletonList(
                        arg.equals("on") || port > 0 ? antiAfk.start(port) : antiAfk.toggle());
            default:
                return Arrays.asList(
                        PREFIX + "/zab verbose [top|down] §7• live arrivals and intents",
                        PREFIX + "/zab stats §7• rates, peaks, totals",
                        PREFIX + "/zab reset §7• reset peaks",
                        PREFIX + "/zab blacklist <on|peak|barely|off>",
                        PREFIX + "/zab unblock <ip>",
                        PREFIX + "/zab antiafk [on|off|status] [version]");
        }
        return Collections.singletonList(PREFIX + "§7" + message);
    }

    public static List<String> complete(String[] args) {
        if (args.length == 0 || args.length > 2) return Collections.emptyList();
        List<String> choices = COMMANDS;
        if (args.length == 2)
            switch (args[0].toLowerCase(Locale.ROOT)) {
                case "blacklist":
                    choices = MODES;
                    break;
                case "peak":
                case "barely":
                    choices = Arrays.asList("on", "off");
                    break;
                case "verbose":
                    choices = Arrays.asList("top", "down");
                    break;
                case "antiafk":
                    choices = Arrays.asList("on", "off", "status");
                    break;
                default:
                    return Collections.emptyList();
            }
        List<String> result = new ArrayList<>();
        for (String option : choices)
            if (option.startsWith(args[args.length - 1].toLowerCase(Locale.ROOT)))
                result.add(option);
        return result;
    }
}
