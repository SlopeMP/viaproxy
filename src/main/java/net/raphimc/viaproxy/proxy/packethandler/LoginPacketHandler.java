/*
 * This file is part of ViaProxy - https://github.com/RaphiMC/ViaProxy
 * Copyright (C) 2021-2026 RK_01/RaphiMC and contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package net.raphimc.viaproxy.proxy.packethandler;

import com.mojang.authlib.GameProfile;
import com.mojang.authlib.yggdrasil.ProfileResult;
import com.viaversion.viaversion.api.Via;
import com.viaversion.viaversion.api.protocol.version.ProtocolVersion;
import com.viaversion.viaversion.protocols.v26_3to26_4.crypto.SessionKeys26_4;
import com.viaversion.viaversion.protocols.v26_3to26_4.provider.ConnectionOptionsProvider;
import io.netty.channel.ChannelFutureListener;
import net.raphimc.netminecraft.constants.ConnectionState;
import net.raphimc.netminecraft.constants.MCPipeline;
import net.raphimc.netminecraft.netty.crypto.AESEncryption;
import net.raphimc.netminecraft.netty.crypto.CryptUtil;
import net.raphimc.netminecraft.packet.Packet;
import net.raphimc.netminecraft.packet.impl.login.*;
import net.raphimc.vialegacy.api.util.GameProfileUtil;
import net.raphimc.viaproxy.ViaProxy;
import net.raphimc.viaproxy.plugins.events.ClientLoggedInEvent;
import net.raphimc.viaproxy.plugins.events.ShouldVerifyOnlineModeEvent;
import net.raphimc.viaproxy.proxy.LoginState;
import net.raphimc.viaproxy.proxy.external_interface.AuthLibServices;
import net.raphimc.viaproxy.proxy.session.ProxyConnection;
import net.raphimc.viaproxy.proxy.util.ChannelUtil;
import net.raphimc.viaproxy.proxy.util.CloseAndReturn;
import net.raphimc.viaproxy.util.logging.Logger;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

public class LoginPacketHandler extends PacketHandler {

    private static volatile KeyPair keyPair;
    private static final Random RANDOM = new Random();
    private static volatile ExecutorService httpExecutor;

    private static KeyPair keyPair() {
        KeyPair pair = keyPair;
        if (pair == null) {
            synchronized (LoginPacketHandler.class) {
                pair = keyPair;
                if (pair == null) {
                    keyPair = pair = CryptUtil.generateKeyPair();
                }
            }
        }
        return pair;
    }

    private static ExecutorService httpExecutor() {
        ExecutorService executor = httpExecutor;
        if (executor == null) {
            synchronized (LoginPacketHandler.class) {
                executor = httpExecutor;
                if (executor == null) {
                    httpExecutor = executor = Executors.newWorkStealingPool(4);
                }
            }
        }
        return executor;
    }

    public static void shutdownHttpExecutor() {
        ExecutorService executor;
        synchronized (LoginPacketHandler.class) {
            executor = httpExecutor;
            httpExecutor = null;
        }
        if (executor != null) {
            executor.shutdownNow();
            try {
                executor.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private final byte[] verifyToken = new byte[4];
    private LoginState loginState = LoginState.FIRST_PACKET;
    private KeyPair clientKeyPair;
    private long clientSalt;
    private AESEncryption clientEncryption;

    public LoginPacketHandler(ProxyConnection proxyConnection) {
        super(proxyConnection);

        RANDOM.nextBytes(this.verifyToken);
    }

    @Override
    public boolean handleC2P(Packet packet, List<ChannelFutureListener> listeners) throws GeneralSecurityException {
        if (packet instanceof C2SLoginHelloPacket loginHelloPacket) {
            if (this.loginState != LoginState.FIRST_PACKET) throw CloseAndReturn.INSTANCE;
            this.loginState = LoginState.SENT_HELLO;

            if (loginHelloPacket.expiresAt != null && loginHelloPacket.expiresAt.isBefore(Instant.now())) {
                throw new IllegalStateException("Expired public key");
            }

            proxyConnection.setLoginHelloPacket(loginHelloPacket);
            if (ViaProxy.getConfig().onlineMode() && loginHelloPacket.uuid != null) {
                proxyConnection.setGameProfile(new GameProfile(loginHelloPacket.uuid, loginHelloPacket.name));
            } else {
                proxyConnection.setGameProfile(new GameProfile(GameProfileUtil.getOfflinePlayerUuid(loginHelloPacket.name), loginHelloPacket.name));
            }

            if (ViaProxy.getConfig().onlineMode() && !ViaProxy.EVENT_MANAGER.call(new ShouldVerifyOnlineModeEvent(this.proxyConnection)).isCancelled()) {
                if (this.proxyConnection.getClientVersion().newerThanOrEqualTo(ProtocolVersion.v26_4)) {
                    this.clientKeyPair = SessionKeys26_4.createKeyPair();
                    this.clientSalt = SessionKeys26_4.createSalt();
                    this.proxyConnection.getC2P().writeAndFlush(new S2CLoginHelloPacket(this.clientSalt, SessionKeys26_4.DEFAULT_SERVER_NAME, this.clientKeyPair.getPublic().getEncoded(), true)).addListener(ChannelFutureListener.FIRE_EXCEPTION_ON_FAILURE);
                } else {
                    this.proxyConnection.getC2P().writeAndFlush(new S2CLoginHelloPacket("", keyPair().getPublic().getEncoded(), this.verifyToken, true)).addListener(ChannelFutureListener.FIRE_EXCEPTION_ON_FAILURE);
                }
            } else {
                ViaProxy.EVENT_MANAGER.call(new ClientLoggedInEvent(this.proxyConnection));
                prepareLogin();
                this.proxyConnection.getChannel().writeAndFlush(this.proxyConnection.getLoginHelloPacket()).addListener(ChannelFutureListener.FIRE_EXCEPTION_ON_FAILURE);
            }

            return false;
        } else if (packet instanceof C2SLoginKeyPacket loginKeyPacket) {
            if (this.loginState != LoginState.SENT_HELLO) throw CloseAndReturn.INSTANCE;
            this.loginState = LoginState.SENT_KEY;

            final String serverHash;
            if (this.proxyConnection.getClientVersion().newerThanOrEqualTo(ProtocolVersion.v26_4)) {
                if (this.clientKeyPair == null) throw CloseAndReturn.INSTANCE;
                final SessionKeys26_4 sessionKeys = SessionKeys26_4.create(true, this.clientKeyPair, SessionKeys26_4.DEFAULT_SERVER_NAME,
                        SessionKeys26_4.decodePublicKey(loginKeyPacket.publicKey), this.proxyConnection.getLoginHelloPacket().name,
                        this.proxyConnection.getClientVersion().getOriginalVersion(), this.clientSalt, true);
                this.clientKeyPair = null;
                if (!MessageDigest.isEqual(sessionKeys.integrityDigest(), loginKeyPacket.signature)) {
                    this.proxyConnection.kickClient("§cInvalid key signature!");
                }
                this.clientEncryption = new AESEncryption(sessionKeys.serverboundCipher(Cipher.DECRYPT_MODE), sessionKeys.clientboundCipher(Cipher.ENCRYPT_MODE));
                serverHash = sessionKeys.authenticationDigest();
            } else {
                if (loginKeyPacket.encryptedNonce != null) {
                    if (!Arrays.equals(this.verifyToken, CryptUtil.decryptData(keyPair().getPrivate(), loginKeyPacket.encryptedNonce))) {
                        Logger.u_err("auth", this.proxyConnection, "Invalid verify token");
                        this.proxyConnection.kickClient("§cInvalid verify token!");
                    }
                } else {
                    final C2SLoginHelloPacket loginHelloPacket = this.proxyConnection.getLoginHelloPacket();
                    if (loginHelloPacket.key == null || !CryptUtil.verifySignedNonce(loginHelloPacket.key, this.verifyToken, loginKeyPacket.salt, loginKeyPacket.signature)) {
                        Logger.u_err("auth", this.proxyConnection, "Invalid verify token");
                        this.proxyConnection.kickClient("§cInvalid verify token!");
                    }
                }

                final SecretKey secretKey = CryptUtil.decryptSecretKey(keyPair().getPrivate(), loginKeyPacket.encryptedSecretKey);
                this.proxyConnection.getC2P().attr(MCPipeline.ENCRYPTION_ATTRIBUTE_KEY).set(new AESEncryption(secretKey));
                serverHash = new BigInteger(CryptUtil.computeServerIdHash("", keyPair().getPublic(), secretKey)).toString(16);
            }

            httpExecutor().submit(() -> {
                final String profileName = this.proxyConnection.getGameProfile().name();
                try {
                    final ProfileResult profileResult = AuthLibServices.SESSION_SERVICE.hasJoinedServer(profileName, serverHash, null);
                    if (profileResult == null) {
                        Logger.u_err("auth", this.proxyConnection, "Invalid session");
                        this.proxyConnection.kickClient("§cInvalid session! Please restart minecraft (and the launcher) and try again.");
                    } else {
                        this.proxyConnection.authenticate(profileResult.profile());
                    }
                    Logger.u_info("auth", this.proxyConnection, "Authenticated as " + this.proxyConnection.getGameProfile().id().toString());
                } catch (CloseAndReturn ignored) {
                    return;
                } catch (Throwable e) {
                    Logger.LOGGER.error("Failed to make session request for user '{}'!", profileName, e);
                    try {
                        this.proxyConnection.kickClient("§cFailed to authenticate with Mojang servers! Please try again later.");
                    } catch (Throwable ignored) {
                    }
                    return;
                }

                this.proxyConnection.getC2P().eventLoop().execute(() -> {
                    if (this.proxyConnection.isClosed()) return;
                    if (this.clientEncryption != null) {
                        this.loginState = LoginState.SENT_OPTIONS;
                        this.proxyConnection.getC2P().writeAndFlush(new S2CLoginApplyOptionsPacket(ConnectionOptionsProvider.ENCRYPTION)).addListener(ChannelFutureListener.FIRE_EXCEPTION_ON_FAILURE);
                        return;
                    }
                    ViaProxy.EVENT_MANAGER.call(new ClientLoggedInEvent(proxyConnection));
                    prepareLogin();
                    this.proxyConnection.getChannel().writeAndFlush(this.proxyConnection.getLoginHelloPacket()).addListener(ChannelFutureListener.FIRE_EXCEPTION_ON_FAILURE);
                });
            });
            return false;
        } else if (packet instanceof C2SLoginOptionsAppliedPacket) {
            if (this.loginState != LoginState.SENT_OPTIONS || this.clientEncryption == null) throw CloseAndReturn.INSTANCE;
            this.loginState = LoginState.OPTIONS_APPLIED;
            this.proxyConnection.getC2P().attr(MCPipeline.ENCRYPTION_ATTRIBUTE_KEY).set(this.clientEncryption);
            this.clientEncryption = null;
            ViaProxy.EVENT_MANAGER.call(new ClientLoggedInEvent(this.proxyConnection));
            prepareLogin();
            this.proxyConnection.getChannel().writeAndFlush(this.proxyConnection.getLoginHelloPacket()).addListener(ChannelFutureListener.FIRE_EXCEPTION_ON_FAILURE);
            return false;
        }

        return true;
    }

    @Override
    public boolean handleP2S(Packet packet, List<ChannelFutureListener> listeners) throws GeneralSecurityException, ExecutionException, InterruptedException {
        if (packet instanceof S2CLoginHelloPacket) {
            throw new IllegalStateException("Authentication must terminate at the frontend");
        } else if (packet instanceof S2CLoginApplyOptionsPacket applyOptionsPacket) {
            final ConnectionOptionsProvider provider = Via.getManager().getProviders().get(ConnectionOptionsProvider.class);
            final int threshold = this.proxyConnection.getPacketHandler(CompressionPacketHandler.class).getServerCompressionThreshold();
            provider.applyInbound(this.proxyConnection.getUserConnection(), applyOptionsPacket.options, threshold);
            this.proxyConnection.getChannel().writeAndFlush(new C2SLoginOptionsAppliedPacket()).addListener(ChannelFutureListener.FIRE_EXCEPTION_ON_FAILURE);
            provider.applyOutbound(this.proxyConnection.getUserConnection(), applyOptionsPacket.options, threshold);
            return false;
        } else if (packet instanceof S2CLoginGameProfilePacket loginGameProfilePacket) {
            final ConnectionState nextState = this.proxyConnection.getClientVersion().newerThanOrEqualTo(ProtocolVersion.v1_20_2) ? ConnectionState.CONFIGURATION : ConnectionState.PLAY;

            this.proxyConnection.setGameProfile(new GameProfile(loginGameProfilePacket.uuid, loginGameProfilePacket.name));
            Logger.u_info("session", this.proxyConnection, "Connected successfully! Switching to " + nextState + " state");

            ChannelUtil.disableAutoRead(this.proxyConnection.getChannel());
            listeners.add(f -> {
                if (f.isSuccess() && nextState != ConnectionState.CONFIGURATION) {
                    this.proxyConnection.setC2pConnectionState(nextState);
                    this.proxyConnection.setP2sConnectionState(nextState);
                    ChannelUtil.restoreAutoRead(this.proxyConnection.getChannel());
                }
            });
        }

        return true;
    }

    private void prepareLogin() {
        GameProfile profile = this.proxyConnection.getGameProfile();
        this.proxyConnection.getLoginHelloPacket().name = profile.name();
        this.proxyConnection.getLoginHelloPacket().uuid = profile.id();
    }
}
