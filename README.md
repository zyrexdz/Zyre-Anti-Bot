# Zyre Anti Bot 1.1.2

A Minecraft Java Edition plugin for the public TCP listener on BungeeCord or a Bukkit-compatible server. It measures incoming connections before making admission decisions, bounds pending work, and asks unfamiliar players to reconnect during high traffic.

<p align="center">
  <img src="assets/proof.png" alt="ZAB in-game statistics showing a recorded peak above 300,000 connections per second" />
  <br />
  <em>In-game peak recorded before v1.1.0. Sustained capacity varies by server.</em>
</p>

## Install

1. Stop the server. Back up `plugins/ZAB` and the old JAR. Remove the old ZAB JAR from `plugins`.
2. Install **one** build on the public entry point. Use `ZAB-Bungee-1.1.2.jar` on BungeeCord or `ZAB-Bukkit-1.1.2.jar` on a standalone Paper or Spigot server. A plugin on a backend sees the proxy's socket addresses. Restrict backend access to your authorized proxy.
3. Restart. Run `/zab stats full` and confirm the listener count covers the expected public TCP listeners. Check the server list and a real login before opening to players. If listener discovery fails, the adapters retry and the HUD reports that stats are unavailable.
4. Run `/zab verbose` for the action bar or `/zab verbose top` for a boss bar on compatible clients. Repeat to disable. Commands require `zab.admin`.

An existing configuration can be retained. The new limits default to automatic sizing when absent. The first save migrates plain IP lines in `verified.txt` to IP and expiration time. Keep a backup to roll back to 1.0.0. Verification now expires after 24 hours and is bounded to the smaller of the configured tracking budget and 65,536 addresses.

## What the live counters mean

`/zab verbose` uses the last 20 completed 50 ms intervals. It refreshes about every 100 ms on BungeeCord and every two ticks on Bukkit. The plugin does not extrapolate bursts, smooth the counts, or apply a display cap. A delayed update cannot be guaranteed to reach an in-game client on time. `STALE` indicates an old snapshot. `/zab stats` shows the original colored rates and peaks. `/zab stats full` includes totals since startup and listener diagnostics. `/zab reset` only resets peaks.

With verbose enabled, chat shows each new CPS, IPSEC, Logins, Pings, MOTD and Handshakes record at or above `min-peak`. Each message shows the previous and new value. The console also receives these announcements and the attack start and end messages.

| Label | What gets counted |
|---|---|
| CPS | Every accepted child channel seen by ZAB, including trusted, blocked and unclassified arrivals. |
| IPSEC | Distinct remote addresses in the window. A question mark means the tracking budget was exhausted. |
| LOGINS | Handshakes requesting login or transfer, including inspected rejections. |
| PINGS | Server-list status intents and legacy pings. |
| MOTD'S | Observed status requests and legacy pings. |
| HANDSHAKE/S | Parsed modern handshakes. |
| BLOCKED | Admission denials, enforcement timeouts, invalid initial traffic and capacity rejections. Shown when nonzero. |

`/zab stats full` also reports Login Start frames, reconnect prompts and Unknown connections whose intent could not be identified.

The time of each event is measured independently. An arrival and the corresponding login can fall in different seconds. In-flight connections may still be waiting for data. The byte count covers inspected initial buffers only. Some labels overlap and must not be added together.

The plugin cannot count attempts stopped by the OS, host firewall, upstream provider or another proxy. Compare provider and host metrics separately. A rejected socket may never provide a handshake. In that case it is impossible to determine a login or ping. Use CPS and Unknown together. Upstream traffic protection is needed if network bandwidth or TCP capacity is exhausted.

## Protection and configuration

Leave `blacklist-mode` on `"on"` for normal service. `/zab blacklist <on|peak|barely|off>` changes it at runtime. `/zab peak` and `/zab barely` are shortcuts. All modes have the same raw arrival counters. Rejected connections use a separate bounded inspection pool and never go to Minecraft's initializer. Normal mode allows 300 ms to inspect them. Diagnostic modes allow 1 second. Excess rejections close immediately. Off mode observes and forwards passively.

- `max-tracked-ips` and `max-pending-handshakes` default to 0 for automatic sizing. For a small host, keep automatic limits and watch memory and legitimate joins. For larger networks, monitor each public proxy separately. The caps are per JVM. Address tracking uses 64 independent partitions. A full partition can refuse new addresses before the overall maximum. Active inspection is limited to 8 KiB of retained initial data per pending channel, with a five-second normal deadline. Rejected inspection slots are a quarter of the normal budget.
- `max-connections-per-ip` defaults to 6 per one-second window and `block-minutes` defaults to 5. Shared addresses can be affected. `/zab unblock <ip>` clears a block and resets that address's counter. Only add infrastructure you control to `trusted-ips`. Trusted connections remain counted.
- `attack-cps` defaults to 40. This triggers elevated protection. `attack-end-seconds` defaults to 10. Under elevated protection, separate refillable budgets limit login and status work sent onward. Login allowance per second is one quarter of the pending budget with a minimum of 32. Status allowance is the pending budget with a minimum of 128. Each budget allows an initial burst of the same size. Monitor capacity drops and legitimate joins before changing limits.
- `attack-verify` defaults to true. A reconnect after approximately two seconds can permit a join. Successful joins refresh verification. This is a friction check and cannot prove human identity. `min-peak` only affects peak notifications.
- ZAB leaves host networking and logging settings alone. Set file limits and network policies at the host level.

## Compatibility and tests

Handshake and initial login tests cover 54 Java protocol IDs from 1.7.2 to 26.4.1, including transfers on supported versions. Actual playable versions depend on the proxy, server and translation plugins. The plugin does not translate protocols. Legacy ping recognition does not provide pre-1.7 gameplay support. Bedrock UDP traffic and native Velocity deployments are outside these two adapters. BungeeCord's standard 1.8 and newer client range applies on the tested build. Verify any special proxy headers or nonstandard login formats separately.

The optional `/zab antiafk [on|off|status] [version]` client is separate from protection. Leave it off unless your host permits it. Its gameplay packet mappings have not been validated for all releases. Automatic AuthMe chat commands are limited to protocol 758 and earlier.

Version references include the [Mojang Java manifest](https://piston-meta.mojang.com/mc/game/version_manifest_v2.json), [BungeeCord protocol constants](https://github.com/SpigotMC/BungeeCord/blob/master/protocol/src/main/java/net/md_5/bungee/protocol/ProtocolConstants.java), [BungeeCord login layout](https://github.com/SpigotMC/BungeeCord/blob/master/protocol/src/main/java/net/md_5/bungee/protocol/packet/LoginRequest.java) and [PrismarineJS protocol data](https://github.com/PrismarineJS/minecraft-data/blob/master/data/pc/common/protocolVersions.json).

Build with Maven 3.9 and JDK 17 using `mvn clean package`. The JARs in `bukkit/target` and `bungee/target` target Java 8 bytecode. Use the Java runtime required by your server. Tests use local memory, temporary files and a loopback listener. No sustained production CPS rating is claimed.

MIT license. See `LICENSE`.
