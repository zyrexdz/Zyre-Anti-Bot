package dev.zab.core;

import static dev.zab.core.Traffic.*;

import static org.junit.Assert.*;

import io.netty.bootstrap.ServerBootstrap;
import io.netty.buffer.*;
import io.netty.channel.*;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.nio.NioServerSocketChannel;

import org.junit.*;
import org.junit.rules.TemporaryFolder;

import java.net.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

public class NettyHookTest {
    @Rule public TemporaryFolder dir = new TemporaryFolder();
    private Zab z;
    private NettyHook hook;

    @Before
    public void setup() {
        z =
                new Zab(
                        1,
                        5,
                        40,
                        10,
                        true,
                        3,
                        Collections.emptySet(),
                        dir.getRoot(),
                        s -> {},
                        () -> 0,
                        4096,
                        4);
        hook = new NettyHook(z);
    }

    static void varInt(ByteBuf out, int n) {
        while (n > 127) {
            out.writeByte(n | 128);
            n >>>= 7;
        }
        out.writeByte(n);
    }

    static byte[] bytes(ByteBuf b) {
        byte[] result = new byte[b.readableBytes()];
        b.getBytes(b.readerIndex(), result);
        return result;
    }

    static byte[] packets(int version, int state) {
        ByteBuf hello = Unpooled.buffer(), data = Unpooled.buffer(), out = Unpooled.buffer();
        hello.writeByte(0);
        varInt(hello, version);
        hello.writeByte(9)
                .writeBytes(new byte[] {'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't'})
                .writeShort(25565)
                .writeByte(state);
        data.writeByte(0);
        if (state != 1) {
            data.writeByte(4).writeBytes(new byte[] {'A', 'l', 'e', 'x'});
            if (version == 759 || version == 760) data.writeBoolean(false);
            if (version >= 760 && version < 764) data.writeBoolean(false);
            if (version >= 764) data.writeZero(16);
        }
        varInt(out, hello.readableBytes());
        out.writeBytes(hello);
        varInt(out, data.readableBytes());
        out.writeBytes(data);
        byte[] bytes = bytes(out);
        hello.release();
        data.release();
        out.release();
        return bytes;
    }

    private EmbeddedChannel probe(boolean blocked, boolean passive) {
        assertTrue(z.gate.acquire());
        return new EmbeddedChannel(hook.new Probe("local", blocked, passive));
    }

    @Test
    public void javaHandshakeMatrix() {
        int[] ids = {
            4, 5, 47, 107, 108, 109, 110, 210, 315, 316, 335, 338, 340, 393, 401, 404, 477, 480,
            485, 490, 498, 573, 575, 578, 735, 736, 751, 753, 754, 755, 756, 757, 758, 759, 760,
            761, 762, 763, 764, 765, 766, 767, 768, 769, 770, 771, 772, 773, 774, 775, 776, 777,
            778, 779
        };
        int logins = 0, status = 0;
        for (int id : ids)
            for (int state = 1; state <= (id >= 766 ? 3 : 2); state++) {
                byte[] all = packets(id, state);
                for (int cut = 0; cut < all.length; cut++) {
                    // Old Netty EmbeddedEventLoop does not implement scheduling. The parser
                    // test attaches after activation. The loopback test exercises actual
                    // activation.
                    assertTrue(z.gate.acquire());
                    EmbeddedChannel ch = new EmbeddedChannel(new ChannelInboundHandlerAdapter());
                    ch.pipeline().addFirst("probe", hook.new Probe("local", false, false));
                    if (cut > 0) ch.writeInbound(Unpooled.copiedBuffer(all, 0, cut));
                    ch.writeInbound(Unpooled.copiedBuffer(all, cut, all.length - cut));
                    ByteBuf received = ch.readInbound();
                    assertNotNull(received);
                    assertArrayEquals(all, bytes(received));
                    received.release();
                    assertNull(ch.readInbound());
                    assertTrue(ch.isOpen());
                    assertFalse(ch.finish());
                    if (state == 1) status++;
                    else logins++;
                }
            }
        long[] totals = z.traffic.read().total;
        assertEquals(logins, totals[LOGIN]);
        assertEquals(logins, totals[START]);
        assertEquals(status, totals[STATUS]);
        assertEquals(status, totals[MOTD]);
        assertEquals(status + logins, totals[HANDSHAKE]);
        assertEquals(0, totals[UNKNOWN]);
        assertEquals(0, z.gate.inFlight.get());
        System.out.println(
                "Java fixtures: "
                        + ids.length
                        + " protocol IDs, "
                        + logins
                        + " login/transfer and "
                        + status
                        + " status deliveries");
    }

    @Test
    public void monitorNeverClosesOrReplays() {
        z.setMode("off");
        EmbeddedChannel ch = probe(false, true);
        byte[] data = packets(779, 2);
        for (byte b : data) {
            ch.writeInbound(Unpooled.wrappedBuffer(new byte[] {b}));
            ByteBuf read = ch.readInbound();
            assertEquals(b, read.readByte());
            read.release();
        }
        assertNull(ch.readInbound());
        ch.finishAndReleaseAll();
        ch = probe(false, true);
        ch.advanceTimeBy(6, TimeUnit.SECONDS);
        ch.runScheduledPendingTasks();
        assertTrue(ch.isOpen());
        ch.finishAndReleaseAll();
        assertEquals(0, z.gate.inFlight.get());
    }

    @Test
    public void timeoutReleasesBudgetAndReportsUnknown() {
        EmbeddedChannel ch = probe(false, false);
        ch.advanceTimeBy(6, TimeUnit.SECONDS);
        ch.runScheduledPendingTasks();
        assertFalse(ch.isOpen());
        ch.finishAndReleaseAll();
        assertEquals(0, z.gate.inFlight.get());
        assertEquals(1, z.traffic.read().total[UNKNOWN]);
        assertEquals(1, z.traffic.read().total[TIMEOUT]);
    }

    @Test
    public void disableDuringReadKeepsBytesInOrder() {
        EmbeddedChannel ch = probe(false, false);
        byte[] all = packets(779, 2);
        ch.writeInbound(Unpooled.copiedBuffer(all, 0, 5));
        z.setMode("off");
        ch.writeInbound(Unpooled.copiedBuffer(all, 5, all.length - 5));
        ByteBuf first = ch.readInbound(), second = ch.readInbound();
        assertArrayEquals(Arrays.copyOfRange(all, 0, 5), bytes(first));
        assertArrayEquals(Arrays.copyOfRange(all, 5, all.length), bytes(second));
        first.release();
        second.release();
        assertFalse(ch.finish());
    }

    @Test
    public void originalHudLayoutAndColors() {
        long[] rates = new long[LABEL.length];
        assertEquals("§e§lZAB §8| §9CPS: §a0 §8• §aIPSEC: §a0 §8• §6LOGINS: §a0 §8• §ePINGS: §a0"
                + " §8• §dMOTD'S: §a0 §8• §5HANDSHAKE/S: §a0 §8• §5Waiting for attacks…",
                Zab.buildBar(rates, 0, false));
        rates[CPS] = 300000;
        rates[LOGIN] = 100;
        rates[STATUS] = 10;
        rates[MOTD] = 9;
        rates[HANDSHAKE] = 1000;
        rates[BLOCKED] = 299950;
        rates[START] = 80;
        rates[UNKNOWN] = 20;
        assertEquals("§e§lZAB §8| §9CPS: §4300,000 §8• §aIPSEC: §410,000 §8• §6LOGINS: §6100"
                + " §8• §ePINGS: §e10 §8• §dMOTD'S: §a9 §8• §5HANDSHAKE/S: §c1,000"
                + " §8• §cBLOCKED: §4299,950 §8• §4§lATTACK",
                Zab.buildBar(rates, 10000, true));
    }

    @Test
    public void capacityAndHudIncludeEveryArrival() throws Exception {
        NioEventLoopGroup group = new NioEventLoopGroup(1);
        Channel server =
                new ServerBootstrap()
                        .group(group)
                        .channel(NioServerSocketChannel.class)
                        .childHandler(
                                new ChannelInitializer<Channel>() {
                                    protected void initChannel(Channel ch) {
                                        ch.close();
                                    }
                                })
                        .bind("127.0.0.1", 0)
                        .sync()
                        .channel();
        z.start();
        try {
            hook.inject(Collections.singleton(server));
            server.eventLoop().submit(() -> {}).sync();
            for (int i = 0; i < 4; i++) assertTrue(z.gate.acquire());
            try (Socket socket = new Socket()) {
                socket.connect(server.localAddress(), 2000);
                socket.setSoTimeout(2000);
                assertEquals(-1, socket.getInputStream().read());
            }
            for (int i = 0; i < 40 && !z.actionBar().contains("§cBLOCKED: §a1"); i++) Thread.sleep(10);
            String hud = z.actionBar();
            assertTrue(hud, hud.contains("§9CPS: §a1"));
            assertTrue(hud, hud.contains("§cBLOCKED: §a1"));
            assertTrue(hud, hud.contains("§6LOGINS: §a0"));
            assertEquals(1, z.traffic.read().total[UNKNOWN]);
            assertEquals(1, z.traffic.read().total[CAPACITY]);
        } finally {
            hook.eject();
            server.close().sync();
            group.shutdownGracefully(0, 2, TimeUnit.SECONDS).sync();
            z.stop();
        }
    }

    @Test
    public void actualListenerCountsAllowedAndRejected() throws Exception {
        NioEventLoopGroup group = new NioEventLoopGroup(1);
        AtomicInteger initialized = new AtomicInteger();
        Channel server =
                new ServerBootstrap()
                        .group(group)
                        .channel(NioServerSocketChannel.class)
                        .childHandler(
                                new ChannelInitializer<Channel>() {
                                    @Override
                                    protected void initChannel(Channel ch) {
                                        initialized.incrementAndGet();
                                        ch.pipeline()
                                                .addLast(
                                                        new SimpleChannelInboundHandler<ByteBuf>() {
                                                            @Override
                                                            protected void channelRead0(
                                                                    ChannelHandlerContext ctx,
                                                                    ByteBuf b) {
                                                                ctx.close();
                                                            }
                                                        });
                                    }
                                })
                        .bind("127.0.0.1", 0)
                        .sync()
                        .channel();
        try {
            hook.inject(Collections.singleton(server));
            server.eventLoop().submit(() -> {}).sync();
            assertEquals(1, z.listeners.get());
            for (int state : new int[] {1, 2})
                try (Socket s = new Socket()) {
                    s.connect(server.localAddress(), 2000);
                    s.setSoTimeout(2000);
                    s.getOutputStream().write(packets(779, state));
                    assertEquals(-1, s.getInputStream().read());
                }
            server.eventLoop().submit(() -> {}).sync();
            long[] totals = z.traffic.read().total;
            assertEquals(2, totals[CPS]);
            assertEquals(1, totals[LOGIN]);
            assertEquals(1, totals[STATUS]);
            assertEquals(1, totals[BLOCKED]);
            assertEquals(0, totals[UNKNOWN]);
            assertEquals(1, initialized.get());
            assertEquals(0, z.gate.inFlight.get());
        } finally {
            hook.eject();
            server.close().sync();
            group.shutdownGracefully(0, 2, TimeUnit.SECONDS).sync();
        }
        assertEquals(0, z.listeners.get());
    }
}
