package dev.zab.core;

import static dev.zab.core.Traffic.*;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.*;

import java.io.ByteArrayOutputStream;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.IntConsumer;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public final class NettyHook {
    private static final String ACCEPTOR = "zab-acceptor", PROBE = "zab-probe";
    private static final int MAX = 8192, WAIT = 0, PASS = 1, DROP = 2, RECONNECT = 3;
    private static final byte[] REJOIN_PACKET = disconnect();
    private final Zab zab;
    private final Traffic counts;
    private final Acceptor acceptor = new Acceptor();
    private final Set<Channel> channels = new HashSet<>();
    private final AtomicInteger inspecting = new AtomicInteger();
    private volatile boolean stopped;

    public NettyHook(Zab zab) {
        this.zab = zab;
        counts = zab.traffic;
    }

    public int inject(Collection<?> listeners) {
        return inject(listeners, count -> {});
    }

    public synchronized int inject(Collection<?> listeners, IntConsumer onInstalled) {
        if (stopped) return 0;
        Object[] snapshot;
        synchronized (listeners) {
            snapshot = listeners.toArray();
        }
        channels.removeIf(c -> !c.isOpen());
        List<Channel> targets = new ArrayList<>();
        for (Object value : snapshot) {
            if (value instanceof ChannelFuture) value = ((ChannelFuture) value).channel();
            if (!(value instanceof ServerChannel)) continue;
            Channel ch = (Channel) value;
            if (!ch.isActive() || !ch.isRegistered() || ch.pipeline().get(ACCEPTOR) != null)
                continue;
            channels.add(ch);
            targets.add(ch);
        }
        AtomicInteger installed = new AtomicInteger();
        AtomicInteger remaining = new AtomicInteger(targets.size());
        for (Channel ch : targets) {
            Runnable install = () -> {
                try {
                    if (!stopped && ch.isActive() && ch.pipeline().get(ACCEPTOR) == null) {
                        ch.pipeline().addFirst(ACCEPTOR, acceptor);
                        installed.incrementAndGet();
                    }
                } finally {
                    if (remaining.decrementAndGet() == 0 && installed.get() > 0) {
                        onInstalled.accept(installed.get());
                    }
                }
            };
            if (ch.eventLoop().inEventLoop()) install.run();
            else ch.eventLoop().execute(install);
        }
        return targets.size();
    }

    public synchronized void eject() {
        stopped = true;
        for (Channel ch : channels) {
            if (ch.pipeline().get(ACCEPTOR) == acceptor) ch.pipeline().remove(ACCEPTOR);
        }
        channels.clear();
    }

    private static byte[] disconnect() {
        String message = "{\"text\":\"ZAB Anti Bot\",\"bold\":true,\"color\":\"yellow\",\"extra\":["
                + "{\"text\":\"\\n\\nVerifying connection\\u2026\\n\",\"color\":\"gray\",\"bold\":false},"
                + "{\"text\":\"Please reconnect to join.\",\"color\":\"green\"}]}";
        byte[] text = message.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0);
        writeVarInt(body, text.length);
        body.write(text, 0, text.length);
        ByteArrayOutputStream frame = new ByteArrayOutputStream();
        writeVarInt(frame, body.size());
        frame.write(body.toByteArray(), 0, body.size());
        return frame.toByteArray();
    }

    private static void writeVarInt(ByteArrayOutputStream out, int value) {
        while ((value & ~0x7F) != 0) {
            out.write((value & 0x7F) | 0x80);
            value >>>= 7;
        }
        out.write(value);
    }

    @ChannelHandler.Sharable
    private final class Acceptor extends ChannelInboundHandlerAdapter {
        @Override
        public void handlerAdded(ChannelHandlerContext ctx) {
            zab.listeners.incrementAndGet();
        }

        @Override
        public void handlerRemoved(ChannelHandlerContext ctx) {
            zab.listeners.decrementAndGet();
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (!(msg instanceof Channel) || stopped) {
                ctx.fireChannelRead(msg);
                return;
            }
            counts.count(CPS);
            Channel child = (Channel) msg;
            SocketAddress raw = child.remoteAddress();
            InetAddress addr =
                    raw instanceof InetSocketAddress
                            ? ((InetSocketAddress) raw).getAddress()
                            : null;
            String ip = addr == null ? String.valueOf(raw) : addr.getHostAddress();
            boolean allowed = zab.admit(ip);
            if (!allowed) {
                // Isolate rejected connections. They never reach Minecraft's initializer.
                if (inspecting.incrementAndGet() > zab.gate.inspectionLimit) {
                    inspecting.decrementAndGet();
                    counts.count(UNKNOWN);
                    child.unsafe().closeForcibly();
                    return;
                }
            } else if (!zab.gate.acquire()) {
                counts.count(UNKNOWN);
                if (zab.checks(ip)) {
                    counts.count(BLOCKED);
                    counts.count(CAPACITY);
                    child.unsafe().closeForcibly();
                } else {
                    counts.count(PASSED);
                    ctx.fireChannelRead(msg);
                }
                return;
            }
            Probe probe = new Probe(ip, !allowed, !zab.checks(ip));
            try {
                // The normal child has no event loop until the server registers it.
                child.pipeline().addLast(PROBE, probe);
                child.closeFuture().addListener(probe.closeListener);
                if (!allowed) {
                    ctx.channel()
                            .eventLoop()
                            .register(child)
                            .addListener(
                                    (ChannelFutureListener)
                                            f -> {
                                                if (!f.isSuccess()) {
                                                    probe.finish();
                                                    child.unsafe().closeForcibly();
                                                }
                                            });
                    return;
                }
            } catch (RuntimeException failure) {
                probe.finish();
                child.unsafe().closeForcibly();
                ctx.fireExceptionCaught(failure);
                return;
            }
            ctx.fireChannelRead(msg);
        }
    }

    final class Probe extends ChannelInboundHandlerAdapter {
        private final String ip;
        private final boolean blocked, passive;
        private final AtomicBoolean finished = new AtomicBoolean();
        private final ChannelFutureListener closeListener = f -> finish();
        private ScheduledFuture<?> timer;
        private ByteBuf held;
        private boolean classified, terminal;
        private int state, pos, value;

        Probe(String ip, boolean blocked, boolean passive) {
            this.ip = ip;
            this.blocked = blocked;
            this.passive = passive;
        }

        void finish() {
            if (!finished.compareAndSet(false, true)) return;
            if (!classified) counts.count(UNKNOWN);
            if (blocked) inspecting.decrementAndGet();
            else zab.gate.inFlight.decrementAndGet();
        }

        @Override
        public void channelActive(ChannelHandlerContext ctx) {
            timer =
                    ctx.executor()
                            .schedule(
                                    () -> {
                                        if (terminal) return;
                                        if (!blocked && (passive || !zab.checks(ip) || stopped))
                                            pass(ctx, null);
                                        else {
                                            if (!blocked) {
                                                counts.count(TIMEOUT);
                                                counts.count(BLOCKED);
                                            }
                                            terminal = true;
                                            ctx.close();
                                        }
                                    },
                                    blocked ? (zab.isPeak() || zab.isBarely() ? 1000 : 300) : 5000,
                                    TimeUnit.MILLISECONDS);
            ctx.fireChannelActive();
        }

        @Override
        public void handlerRemoved(ChannelHandlerContext ctx) {
            ctx.channel().closeFuture().removeListener(closeListener);
            if (timer != null) timer.cancel(false);
            if (held != null) {
                held.release();
                held = null;
            }
            finish();
        }

        @Override
        public void exceptionCaught(ChannelHandlerContext ctx, Throwable cause) {
            if (passive) ctx.fireExceptionCaught(cause);
            else ctx.close();
        }

        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) {
            if (!(msg instanceof ByteBuf)) {
                ctx.fireChannelRead(msg);
                return;
            }
            ByteBuf data = (ByteBuf) msg;
            if (terminal) {
                data.release();
                return;
            }
            counts.add(BYTES, data.readableBytes());
            if (!blocked && !passive && (!zab.checks(ip) || stopped)) {
                pass(ctx, data);
                return;
            }
            int copied = 0;
            ByteBuf input;
            if (held == null) input = data.slice();
            else {
                copied = Math.min(data.readableBytes(), MAX - held.writerIndex());
                held.writeBytes(data, data.readerIndex(), copied);
                input = held;
            }
            int verdict = parse(input);
            if (verdict == WAIT && input.readableBytes() >= MAX) verdict = DROP;
            if (verdict == WAIT) {
                if (held == null) {
                    held = ctx.alloc().buffer(Math.max(64, input.readableBytes()), MAX);
                    held.writeBytes(input, 0, input.readableBytes());
                }
                if (passive) ctx.fireChannelRead(data);
                else data.release();
                return;
            }
            if (passive) {
                pass(ctx, data);
                return;
            }
            if (verdict == PASS && !blocked) {
                if (!zab.canForward(state == 2)) {
                    counts.count(BLOCKED);
                    counts.count(CAPACITY);
                    terminal = true;
                    data.release();
                    ctx.close();
                    return;
                }
                if (copied > 0) data.skipBytes(copied);
                pass(ctx, data);
                return;
            }
            terminal = true;
            data.release();
            if (!blocked && verdict == RECONNECT) {
                counts.count(REJOIN);
                ctx.writeAndFlush(Unpooled.wrappedBuffer(REJOIN_PACKET))
                        .addListener(ChannelFutureListener.CLOSE);
            } else {
                if (!blocked) zab.punish(ip);
                ctx.close();
            }
        }

        private void pass(ChannelHandlerContext ctx, ByteBuf data) {
            terminal = true;
            ByteBuf first = held;
            held = null;
            ctx.pipeline().remove(this);
            counts.count(PASSED);
            if (first != null) {
                if (passive) first.release();
                else ctx.fireChannelRead(first);
            }
            if (data != null) {
                if (data.isReadable()) ctx.fireChannelRead(data);
                else data.release();
            }
        }

        private int varInt(ByteBuf b, int at, int limit) {
            int v = 0;
            for (int n = 0; n < 5; n++) {
                if (at + n >= limit) return 0;
                byte x = b.getByte(at + n);
                v |= (x & 127) << (7 * n);
                if (x >= 0) {
                    value = v;
                    return n + 1;
                }
            }
            return -1;
        }

        private int parse(ByteBuf b) {
            int len = b.writerIndex();
            if (len == 0) return WAIT;
            // Legacy server-list ping. A multi-byte frame length may also start with FE.
            if (state == 0
                    && b.getUnsignedByte(0) == 254
                    && (len == 1
                            || (b.getUnsignedByte(1) == 1
                                    && (len == 2 || b.getUnsignedByte(2) == 250)))) {
                classified = true;
                counts.count(STATUS);
                counts.count(MOTD);
                return PASS;
            }
            for (; ; ) {
                int n = varInt(b, pos, len);
                if (n == 0) return WAIT;
                if (n < 0 || value <= 0 || value > MAX) return DROP;
                int start = pos + n, end = start + value;
                if (end > len) return WAIT;
                n = varInt(b, start, end);
                if (n <= 0) return DROP;
                int id = value, at = start + n;
                if (state == 1) {
                    if (id == 0) {
                        counts.count(MOTD);
                        return PASS;
                    }
                    return id == 1 ? PASS : DROP;
                }
                if (state == 2) {
                    if (id != 0) return DROP;
                    counts.count(START);
                    n = varInt(b, at, end);
                    if (n <= 0 || value < 1 || value > 16 || at + n + value > end) return DROP;
                    for (int i = 0; i < value; i++) {
                        int c = b.getUnsignedByte(at + n + i);
                        if (!(c == '_'
                                || (c >= 'a' && c <= 'z')
                                || (c >= 'A' && c <= 'Z')
                                || (c >= '0' && c <= '9')
                                || (i == 0 && (c == '.' || c == '*')))) return DROP;
                    }
                    return !blocked && !passive && zab.needsReconnect(ip) ? RECONNECT : PASS;
                }
                if (id != 0) return DROP;
                n = varInt(b, at, end);
                if (n <= 0) return DROP;
                at += n; // Protocol ID is deliberately version-independent.
                n = varInt(b, at, end);
                if (n <= 0 || value < 0 || value > MAX) return DROP;
                at += n + value + 2;
                n = varInt(b, at, end);
                if (n <= 0 || at + n != end || value < 1 || value > 3) return DROP;
                state = value == 1 ? 1 : 2;
                classified = true;
                counts.count(HANDSHAKE);
                counts.count(state == 1 ? STATUS : LOGIN);
                pos = end;
                // For rejected clients the same parser can still count a split follow-up
                // packet. The dedicated inspection budget and short deadline bound this wait.
            }
        }
    }
}
