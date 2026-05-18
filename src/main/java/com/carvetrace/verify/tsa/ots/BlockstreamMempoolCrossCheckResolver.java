/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa.ots;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.regex.Pattern;

/**
 * Default {@link BitcoinBlockHashResolver} : queries Blockstream.info and Mempool.space in sequence
 * and requires both to return the same 64-hex block hash. Mirrors the library's own 2-explorer
 * cross-check policy (see {@code docs/security-known-limitations.md} SEC-009).
 *
 * <p>Endpoints :
 *
 * <ul>
 *   <li>{@code GET https://blockstream.info/api/block-height/{N}} → 64-hex hash as plain text
 *   <li>{@code GET https://mempool.space/api/block-height/{N}} → 64-hex hash as plain text
 * </ul>
 *
 * <p>Either explorer can be substituted via the constructor — useful for tests that point at an
 * in-process mock server.
 */
public final class BlockstreamMempoolCrossCheckResolver implements BitcoinBlockHashResolver {

    public static final String DEFAULT_BLOCKSTREAM = "https://blockstream.info";
    public static final String DEFAULT_MEMPOOL = "https://mempool.space";

    private static final Pattern HEX64 = Pattern.compile("^[0-9a-f]{64}$");
    private static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(15);

    private final String blockstreamBase;
    private final String mempoolBase;
    private final HttpClient http;
    private final Duration timeout;

    public BlockstreamMempoolCrossCheckResolver() {
        this(DEFAULT_BLOCKSTREAM, DEFAULT_MEMPOOL, null, DEFAULT_TIMEOUT);
    }

    /** Test-visible constructor : pass mock-server URLs and (optionally) a custom HttpClient. */
    public BlockstreamMempoolCrossCheckResolver(
            String blockstreamBase, String mempoolBase, HttpClient http, Duration timeout) {
        this.blockstreamBase = blockstreamBase;
        this.mempoolBase = mempoolBase;
        this.timeout = timeout == null ? DEFAULT_TIMEOUT : timeout;
        this.http =
                http == null ? HttpClient.newBuilder().connectTimeout(this.timeout).build() : http;
    }

    @Override
    public String resolveBlockHash(long blockHeight) throws IOException {
        if (blockHeight <= 0) {
            throw new IOException("invalid block height: " + blockHeight);
        }
        String bs =
                fetchAndValidate(
                        blockstreamBase + "/api/block-height/" + blockHeight, "blockstream");
        String mp = fetchAndValidate(mempoolBase + "/api/block-height/" + blockHeight, "mempool");
        if (!bs.equals(mp)) {
            throw new DisagreementException(
                    "block-hash disagreement at height "
                            + blockHeight
                            + " : blockstream="
                            + bs
                            + " mempool="
                            + mp);
        }
        return bs;
    }

    private String fetchAndValidate(String url, String label) throws IOException {
        HttpRequest req =
                HttpRequest.newBuilder()
                        .uri(URI.create(url))
                        .timeout(timeout)
                        .header("User-Agent", "carvetrace-verify-ots/0.3")
                        .GET()
                        .build();
        HttpResponse<String> resp;
        try {
            resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException(label + " request interrupted", e);
        }
        if (resp.statusCode() != 200) {
            throw new IOException(label + " returned HTTP " + resp.statusCode() + " for " + url);
        }
        String body = resp.body() == null ? "" : resp.body().trim().toLowerCase();
        if (!HEX64.matcher(body).matches()) {
            throw new IOException(
                    label + " returned non-hash body for " + url + " : '" + truncate(body) + "'");
        }
        return body;
    }

    private static String truncate(String s) {
        return s.length() <= 80 ? s : s.substring(0, 80) + "…";
    }
}
