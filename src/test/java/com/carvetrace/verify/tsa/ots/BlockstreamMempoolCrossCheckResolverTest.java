/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa.ots;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@link BlockstreamMempoolCrossCheckResolver}. Spins up two in-process HTTP servers
 * (one for "blockstream", one for "mempool") so we can script their responses deterministically
 * without touching the live network.
 */
class BlockstreamMempoolCrossCheckResolverTest {

    private HttpServer blockstream;
    private HttpServer mempool;
    private final AtomicReference<HttpHandler> blockstreamHandler = new AtomicReference<>();
    private final AtomicReference<HttpHandler> mempoolHandler = new AtomicReference<>();

    private static final String HASH_949900 =
            "0000000000000000000088b9cf8db2071ef1ef4708e8492f4ad18c2a61abfcff";
    private static final String HASH_DIFFERENT =
            "1111111111111111111188b9cf8db2071ef1ef4708e8492f4ad18c2a61abfcff";

    @BeforeEach
    void start() throws IOException {
        blockstream = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mempool = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        blockstream.createContext(
                "/api/block-height/",
                ex -> {
                    HttpHandler h = blockstreamHandler.get();
                    if (h != null) h.handle(ex);
                });
        mempool.createContext(
                "/api/block-height/",
                ex -> {
                    HttpHandler h = mempoolHandler.get();
                    if (h != null) h.handle(ex);
                });
        blockstream.start();
        mempool.start();
    }

    @AfterEach
    void stop() {
        blockstream.stop(0);
        mempool.stop(0);
    }

    private BlockstreamMempoolCrossCheckResolver resolver() {
        return new BlockstreamMempoolCrossCheckResolver(
                "http://127.0.0.1:" + blockstream.getAddress().getPort(),
                "http://127.0.0.1:" + mempool.getAddress().getPort(),
                null,
                Duration.ofSeconds(5));
    }

    private static HttpHandler textResponder(int status, String body) {
        return ex -> {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "text/plain");
            ex.sendResponseHeaders(status, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        };
    }

    @Test
    void both_agree_returns_hash() throws Exception {
        blockstreamHandler.set(textResponder(200, HASH_949900));
        mempoolHandler.set(textResponder(200, HASH_949900));
        assertEquals(HASH_949900, resolver().resolveBlockHash(949_900L));
    }

    @Test
    void both_agree_with_trailing_whitespace_is_normalised() throws Exception {
        // Real Blockstream often returns the hash with a trailing newline. Resolver must trim.
        blockstreamHandler.set(textResponder(200, HASH_949900 + "\n"));
        mempoolHandler.set(textResponder(200, HASH_949900 + "  \n"));
        assertEquals(HASH_949900, resolver().resolveBlockHash(949_900L));
    }

    @Test
    void blockstream_404_throws_IOException() {
        blockstreamHandler.set(textResponder(404, "Not Found"));
        mempoolHandler.set(textResponder(200, HASH_949900));
        IOException e =
                assertThrows(IOException.class, () -> resolver().resolveBlockHash(949_900L));
        assertTrue(e.getMessage().contains("blockstream"));
        assertTrue(e.getMessage().contains("404"));
    }

    @Test
    void mempool_500_throws_IOException() {
        blockstreamHandler.set(textResponder(200, HASH_949900));
        mempoolHandler.set(textResponder(500, "boom"));
        IOException e =
                assertThrows(IOException.class, () -> resolver().resolveBlockHash(949_900L));
        assertTrue(e.getMessage().contains("mempool"));
    }

    @Test
    void disagreeing_explorers_throw_DisagreementException() {
        blockstreamHandler.set(textResponder(200, HASH_949900));
        mempoolHandler.set(textResponder(200, HASH_DIFFERENT));
        BitcoinBlockHashResolver.DisagreementException e =
                assertThrows(
                        BitcoinBlockHashResolver.DisagreementException.class,
                        () -> resolver().resolveBlockHash(949_900L));
        assertTrue(e.getMessage().contains("949900"));
        assertTrue(e.getMessage().contains(HASH_949900));
        assertTrue(e.getMessage().contains(HASH_DIFFERENT));
    }

    @Test
    void non_hex_body_rejected_as_IOException() {
        // An HTML error page or anything else that's not 64-hex must be refused, not
        // silently passed through.
        blockstreamHandler.set(textResponder(200, "<html>oops</html>"));
        mempoolHandler.set(textResponder(200, HASH_949900));
        IOException e =
                assertThrows(IOException.class, () -> resolver().resolveBlockHash(949_900L));
        assertTrue(e.getMessage().contains("non-hash body"));
    }

    @Test
    void negative_height_is_rejected_locally_no_http() {
        // Defensive : we don't even reach the network for nonsense input.
        IOException e = assertThrows(IOException.class, () -> resolver().resolveBlockHash(-1L));
        assertTrue(e.getMessage().contains("invalid block height"));
    }
}
