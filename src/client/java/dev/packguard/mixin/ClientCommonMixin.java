package dev.packguard.mixin;

import dev.packguard.PackScanner;
import dev.packguard.ScreenUtil;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConfirmScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.multiplayer.ClientCommonPacketListenerImpl;
import net.minecraft.network.Connection;
import net.minecraft.network.chat.Component;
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

    @Inject(method = "handleResourcePackPush", at = @At("HEAD"), cancellable = true)
    private void packguard$intercept(ClientboundResourcePackPushPacket packet, CallbackInfo ci) {
        if (packguard$bypass) return;
        ci.cancel(); // hold the pack: nothing is loaded until the scan finishes and you decide

        final Minecraft mc = this.minecraft;
        final ClientCommonPacketListenerImpl self = (ClientCommonPacketListenerImpl) (Object) this;

        PackScanner.scan(packet.url(), packet.hash()).thenAccept(result -> mc.execute(() -> {
            final Screen previous = ScreenUtil.get(mc);
            final boolean bad = result.level() == PackScanner.Level.DANGEROUS
                    || result.level() == PackScanner.Level.ERROR;

            Component title = Component.literal(switch (result.level()) {
                case SAFE -> "PackGuard: no problems found";
                case SUSPICIOUS -> "PackGuard: SUSPICIOUS pack";
                case DANGEROUS -> "PackGuard: DANGEROUS pack";
                case ERROR -> "PackGuard: could not verify pack";
            });
            Component msg = Component.literal(
                    (packet.required() ? "The server REQUIRES this pack.\n" : "") + result.summary());

            ScreenUtil.set(mc, new ConfirmScreen(accept -> {
                ScreenUtil.set(mc, previous);
                if (accept) {
                    // Re-send the pack with the hash of the file we scanned: the game then
                    // rejects any swapped file (stops "clean on scan, malicious on download").
                    var safePacket = new ClientboundResourcePackPushPacket(
                            packet.id(), packet.url(), result.sha1(), packet.required(), packet.prompt());
                    packguard$bypass = true;
                    try { self.handleResourcePackPush(safePacket); }
                    finally { packguard$bypass = false; }
                } else {
                    connection.send(new ServerboundResourcePackPacket(
                            packet.id(), ServerboundResourcePackPacket.Action.DECLINED));
                }
            }, title, msg,
                    Component.literal(bad ? "Load anyway (NOT recommended)" : "Load pack"),
                    Component.literal("Decline")));
        }));
    }
}
