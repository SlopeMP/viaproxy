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
package net.raphimc.viaproxy;

import io.netty.channel.Channel;
import io.netty.channel.group.ChannelGroup;
import io.netty.channel.group.DefaultChannelGroup;
import io.netty.util.ResourceLeakDetector;
import io.netty.util.concurrent.GlobalEventExecutor;
import io.netty.util.internal.PlatformDependent;
import net.lenni0451.classtransform.TransformerManager;
import net.lenni0451.classtransform.additionalclassprovider.GuavaClassPathProvider;
import net.lenni0451.classtransform.mixinstranslator.MixinsTranslator;
import net.lenni0451.lambdaevents.LambdaManager;
import net.lenni0451.lambdaevents.generator.LambdaMetaFactoryGenerator;
import net.lenni0451.reflect.JavaBypass;
import net.raphimc.netminecraft.constants.MCPipeline;
import net.raphimc.netminecraft.netty.connection.NetServer;
import net.raphimc.viaproxy.plugins.events.Client2ProxyHandlerCreationEvent;
import net.raphimc.viaproxy.plugins.events.ProxyStartEvent;
import net.raphimc.viaproxy.plugins.events.ProxyStopEvent;
import net.raphimc.viaproxy.plugins.events.ViaProxyLoadedEvent;
import net.raphimc.viaproxy.protocoltranslator.ProtocolTranslator;
import net.raphimc.viaproxy.protocoltranslator.viaproxy.ViaProxyConfig;
import net.raphimc.viaproxy.proxy.client2proxy.Client2ProxyChannelInitializer;
import net.raphimc.viaproxy.proxy.client2proxy.Client2ProxyHandler;
import net.raphimc.viaproxy.proxy.session.ProxyConnection;
import net.raphimc.viaproxy.saves.SaveManager;
import net.raphimc.viaproxy.util.AddressUtil;
import net.raphimc.viaproxy.util.logging.Logger;

import java.io.File;
import java.lang.instrument.Instrumentation;

public class ViaProxy {

    public static final String VERSION = "3.5.2-SNAPSHOT";
    public static final String IMPL_VERSION = "embedded";

    public static final LambdaManager EVENT_MANAGER = LambdaManager.threadSafe(new LambdaMetaFactoryGenerator(JavaBypass.TRUSTED_LOOKUP));
    private static /*final*/ File CWD;
    private static /*final*/ SaveManager SAVE_MANAGER;
    private static /*final*/ ViaProxyConfig CONFIG;
    private static /*final*/ ChannelGroup CLIENT_CHANNELS;

    private static NetServer currentProxyServer;

    public static void initialize(File directory, Instrumentation instrumentation,
                                  java.net.InetSocketAddress frontend, io.netty.channel.local.LocalAddress backend,
                                  int protocol, boolean online, boolean bungee, boolean haproxy) {
        CWD = directory;
        final TransformerManager transformers = new TransformerManager(new GuavaClassPathProvider());
        transformers.addTransformerPreprocessor(new MixinsTranslator());
        transformers.addTransformer("net.raphimc.viaproxy.injection.mixins.**");
        transformers.hookInstrumentation(instrumentation);
        loadNetty();
        ProtocolTranslator.init();
        SAVE_MANAGER = new SaveManager();
        CONFIG = new ViaProxyConfig();
        CONFIG.getFrontend().setBindAddress(frontend);
        CONFIG.getFrontend().setOnlineMode(online);
        CONFIG.getFrontend().setHaProxy(haproxy);
        CONFIG.getBackend().setAddress(backend);
        CONFIG.getBackend().setVersion(com.viaversion.viaversion.api.protocol.version.ProtocolVersion.getProtocol(protocol));
        CONFIG.getProxy().setPassthroughBungeeCordPlayerInfo(bungee);
        CONFIG.getProxy().setRewriteTransferPackets(false);
        CONFIG.getProxy().setRewriteHandshakePacket(false);
        EVENT_MANAGER.call(new ViaProxyLoadedEvent());
    }

    public static void startProxy() {
        if (currentProxyServer != null) {
            throw new IllegalStateException("Proxy is already running");
        }
        try {
            Logger.LOGGER.info("Starting proxy server");
            currentProxyServer = new NetServer(new Client2ProxyChannelInitializer(() -> EVENT_MANAGER.call(new Client2ProxyHandlerCreationEvent(new Client2ProxyHandler(), false)).getHandler()));
            EVENT_MANAGER.call(new ProxyStartEvent());
            Logger.LOGGER.info("Binding proxy server to {}", AddressUtil.toString(CONFIG.getFrontend().getBindAddress()));
            currentProxyServer.bind(CONFIG.getFrontend().getBindAddress(), false);
        } catch (Throwable e) {
            currentProxyServer = null;
            throw e;
        }
    }

    public static void stopProxy() {
        if (currentProxyServer != null) {
            Logger.LOGGER.info("Stopping proxy server");
            EVENT_MANAGER.call(new ProxyStopEvent());

            currentProxyServer.getChannel().close();
            currentProxyServer = null;

            for (Channel channel : CLIENT_CHANNELS) {
                try {
                    ProxyConnection.fromChannel(channel).kickClient("§cServer stopping");
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static void loadNetty() {
        ResourceLeakDetector.setLevel(ResourceLeakDetector.Level.DISABLED);
        if (System.getProperty("io.netty.allocator.type") == null) {
            System.setProperty("io.netty.allocator.type", PlatformDependent.isAndroid() ? "unpooled" : "pooled");
        }
        MCPipeline.useOptimizedPipeline();
        CLIENT_CHANNELS = new DefaultChannelGroup(GlobalEventExecutor.INSTANCE);
    }

    public static File getCwd() {
        return CWD;
    }

    public static SaveManager getSaveManager() {
        return SAVE_MANAGER;
    }

    public static ViaProxyConfig getConfig() {
        return CONFIG;
    }

    public static ChannelGroup getConnectedClients() {
        return CLIENT_CHANNELS;
    }

    public static NetServer getCurrentProxyServer() {
        return currentProxyServer;
    }

}
