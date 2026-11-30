package dev.packguard.mixin;

import dev.packguard.PackScanner;
import dev.packguard.ScreenUtil;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import net.minecraft.ChatFormatting;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConfirmScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.multiplayer.ClientCommonPacketListenerImpl;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.MutableComponent;
import net.minecraft.network.protocol.common.ClientboundResourcePackPushPacket;
import net.minecraft.network.protocol.common.ServerboundResourcePackPacket;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(ClientCommonPacketListenerImpl.class)
public abstract class ClientCommonMixin {
    @Shadow @Final protected Minecraft minecraft;
    @Shadow @Final protected Connection connection;

    @Unique private static boolean packguard$bypass = false;
    @Unique private static final AtomicLong packguard$seq = new AtomicLong();

    @Unique
    private static boolean packguard$connected(Object conn) {
        try { return (boolean) conn.getClass().getMethod("isConnected").invoke(conn); }
        catch (Throwable t) { return true; }
    }

    @Unique
    private static String packguard$host(String url) {
        try { String h = java.net.URI.create(url).getHost(); return h == null ? "?" : h; }
        catch (Throwable t) { return "?"; }
    }

    @Unique
    private static Component packguard$message(boolean required, String host, PackScanner.Result r) {
        MutableComponent msg = Component.empty();
        if (required) msg.append(Component.literal("The server REQUIRES this pack.\n").withStyle(ChatFormatting.GRAY));
        msg.append(Component.literal("Pack host: " + host + "\n").withStyle(ChatFormatting.GRAY));
        List<String> fs = r.findings();
        if (fs.isEmpty()) {
            msg.append(Component.literal("No executables or disguised files found.\n").withStyle(ChatFormatting.GREEN));
        }
        for (int i = 0; i < fs.size() && i < 8; i++) {
            String line = fs.get(i);
            ChatFormatting c = line.startsWith("[X]") ? ChatFormatting.RED
                    : line.startsWith("[!]") ? ChatFormatting.YELLOW : ChatFormatting.GRAY;
            msg.append(Component.literal(line + "\n").withStyle(c));
        }
        if (fs.size() > 8) msg.append(Component.literal("... +" + (fs.size() - 8) + " more\n").withStyle(ChatFormatting.GRAY));
        String sha = r.sha1() == null ? "?" : r.sha1().substring(0, Math.min(12, r.sha1().length()));
        msg.append(Component.literal("SHA-1: " + sha + "...").withStyle(ChatFormatting.DARK_GRAY));
        return msg;
    }

    @Inject(method = "handleResourcePackPush", at = @At("HEAD"), cancellable = true)
    private void packguard$intercept(ClientboundResourcePackPushPacket packet, CallbackInfo ci) {
        if (packguard$bypass) return;
        ci.cancel(); // hold the pack: nothing is loaded until the scan finishes and you decide

        final Minecraft mc = this.minecraft;
        final Connection conn = this.connection;
        final ClientCommonPacketListenerImpl self = (ClientCommonPacketListenerImpl) (Object) this;
        final long myId = packguard$seq.incrementAndGet();
        final String host = packguard$host(packet.url());

        PackScanner.scan(packet.url(), packet.hash()).thenAccept(result -> mc.execute(() -> {
            // Drop stale results: you already left this server, or a newer pack request replaced this one.
            if (!packguard$connected(conn) || packguard$seq.get() != myId) return;

            final Screen previous = ScreenUtil.get(mc);
            final boolean bad = result.level() == PackScanner.Level.DANGEROUS
                    || result.level() == PackScanner.Level.ERROR;

            Component title = switch (result.level()) {
                case SAFE -> Component.literal("\u2714 SAFE - no problems found")
                        .withStyle(ChatFormatting.GREEN, ChatFormatting.BOLD);
                case SUSPICIOUS -> Component.literal("\u26A0 SUSPICIOUS - check the details")
                        .withStyle(ChatFormatting.YELLOW, ChatFormatting.BOLD);
                case DANGEROUS -> Component.literal("\u2716 DANGEROUS - do NOT load this pack")
                        .withStyle(ChatFormatting.RED, ChatFormatting.BOLD);
                case ERROR -> Component.literal("? COULD NOT VERIFY this pack")
                        .withStyle(ChatFormatting.GOLD, ChatFormatting.BOLD);
            };

            ScreenUtil.set(mc, new ConfirmScreen(accept -> {
                ScreenUtil.set(mc, previous);
                if (accept) {
                    // Re-send the pack with the hash of the file we scanned: the game then
                    // rejects any swapped file ("clean on scan, malicious on download").
                    var safePacket = new ClientboundResourcePackPushPacket(
                            packet.id(), packet.url(), result.sha1(), packet.required(), packet.prompt());
                    packguard$bypass = true;
                    try { self.handleResourcePackPush(safePacket); }
                    finally { packguard$bypass = false; }
                } else {
                    conn.send(new ServerboundResourcePackPacket(
                            packet.id(), ServerboundResourcePackPacket.Action.DECLINED));
                }
            }, title, packguard$message(packet.required(), host, result),
                    Component.literal(bad ? "Load anyway (NOT recommended)" : "Load pack"),
                    Component.literal("Decline")));
        }));
    }
}
