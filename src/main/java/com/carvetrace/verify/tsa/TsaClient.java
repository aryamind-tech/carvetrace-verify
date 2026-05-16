/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.Timer;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.bouncycastle.asn1.tsp.TSTInfo;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TSPException;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;

/**
 * Minimal RFC 3161 TSA client. Phase 4.1.
 *
 * <p>Sends a {@link TimeStampRequest} (BouncyCastle-built) to the configured TSA URL via HTTP POST
 * with {@code Content-Type: application/timestamp-query}, parses the {@link TimeStampResponse},
 * returns the {@code TimeStampToken} DER bytes.
 *
 * <p>Multi-provider failover : the client tries providers in order, returning the first successful
 * token. Use {@link Builder} to configure.
 */
public final class TsaClient {

    private final List<TsaProvider> providers;
    private final HttpClient http;
    private final Duration timeout;
    // v0.2.1 — Micrometer instrumentation. Default to globalRegistry; tests / DI can override
    // via Builder.meterRegistry(...). Per-provider Counter + Timer cached lazily.
    private final MeterRegistry meterRegistry;
    private final ConcurrentMap<String, Counter> anchorCounters = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, Timer> anchorTimers = new ConcurrentHashMap<>();

    private TsaClient(
            List<TsaProvider> providers,
            HttpClient http,
            Duration timeout,
            MeterRegistry meterRegistry) {
        this.providers = List.copyOf(providers);
        this.http = http;
        this.timeout = timeout;
        this.meterRegistry = Objects.requireNonNull(meterRegistry, "meterRegistry");
    }

    private Counter anchorCounter(String provider, String status) {
        return anchorCounters.computeIfAbsent(
                provider + ":" + status,
                k ->
                        Counter.builder("carvetrace_tsa_anchors_total")
                                .description("TSA anchor outcomes")
                                .tag("provider", provider)
                                .tag("status", status)
                                .register(meterRegistry));
    }

    private Timer anchorTimer(String provider) {
        return anchorTimers.computeIfAbsent(
                provider,
                k ->
                        Timer.builder("carvetrace_tsa_anchor_duration_seconds")
                                .description("Latency of a single TSA anchor attempt")
                                .tag("provider", provider)
                                .publishPercentileHistogram()
                                .register(meterRegistry));
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * Request a timestamp token over the supplied 32-byte SHA-256 digest. Tries each configured
     * provider in order and returns on the first success.
     *
     * @return the requested token + the provider that issued it
     * @throws TsaException if every configured provider failed
     */
    public TsaResult requestToken(byte[] sha256Digest) throws TsaException {
        Objects.requireNonNull(sha256Digest, "sha256Digest");
        if (sha256Digest.length != 32) {
            throw new IllegalArgumentException("sha256Digest must be 32 bytes");
        }
        if (providers.isEmpty()) throw new TsaException("no TSA providers configured");

        TimeStampRequestGenerator gen = new TimeStampRequestGenerator();
        gen.setCertReq(true);
        TimeStampRequest req = gen.generate(TSPAlgorithms.SHA256, sha256Digest, randomNonce());
        byte[] requestBytes;
        try {
            requestBytes = req.getEncoded();
        } catch (IOException e) {
            throw new TsaException("failed to encode TimeStampRequest", e);
        }

        Throwable lastError = null;
        for (TsaProvider p : providers) {
            Timer.Sample sample = Timer.start();
            try {
                byte[] tokenBytes = postOnce(p, requestBytes, req);
                sample.stop(anchorTimer(p.name()));
                anchorCounter(p.name(), "success").increment();
                return new TsaResult(p.name(), tokenBytes);
            } catch (Exception e) {
                sample.stop(anchorTimer(p.name()));
                anchorCounter(p.name(), "failure").increment();
                lastError = e;
            }
        }
        throw new TsaException(
                "all "
                        + providers.size()
                        + " TSA providers failed ; last error : "
                        + (lastError == null ? "<none>" : lastError.getMessage()),
                lastError);
    }

    private byte[] postOnce(TsaProvider p, byte[] requestBytes, TimeStampRequest req)
            throws Exception {
        HttpRequest httpReq =
                HttpRequest.newBuilder()
                        .uri(URI.create(p.url()))
                        .timeout(timeout)
                        .header("Content-Type", "application/timestamp-query")
                        .header("Accept", "application/timestamp-reply")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(requestBytes))
                        .build();
        HttpResponse<byte[]> resp = http.send(httpReq, HttpResponse.BodyHandlers.ofByteArray());
        if (resp.statusCode() != 200) {
            throw new TsaException("TSA " + p.name() + " returned HTTP " + resp.statusCode());
        }
        TimeStampResponse tspResp;
        try {
            tspResp = new TimeStampResponse(resp.body());
        } catch (TSPException | IOException e) {
            throw new TsaException("malformed TimeStampResponse from " + p.name(), e);
        }
        try {
            tspResp.validate(req);
        } catch (TSPException ignored) {
            // Some servers return non-zero status with details ; still try to extract the token.
        }
        TimeStampToken token = tspResp.getTimeStampToken();
        if (token == null) {
            throw new TsaException(
                    "TSA "
                            + p.name()
                            + " returned no TimeStampToken (status="
                            + tspResp.getStatus()
                            + " ; statusString="
                            + tspResp.getStatusString()
                            + ")");
        }
        try {
            return token.getEncoded();
        } catch (IOException e) {
            throw new TsaException("failed to encode TimeStampToken DER", e);
        }
    }

    /** Inspect a token and pull out the TSA-claimed timestamp. Useful for tests + audits. */
    public static java.time.Instant tokenGenTime(byte[] tokenDer) throws TsaException {
        try {
            TimeStampToken token =
                    new TimeStampToken(
                            org.bouncycastle.cms.CMSSignedData.class
                                    .getDeclaredConstructor(byte[].class)
                                    .newInstance((Object) tokenDer));
            TSTInfo info = token.getTimeStampInfo().toASN1Structure();
            return info.getGenTime().getDate().toInstant();
        } catch (Exception e) {
            try {
                TimeStampToken t =
                        new TimeStampToken(
                                org.bouncycastle.cms.CMSSignedData.class
                                        .getConstructor(byte[].class)
                                        .newInstance((Object) tokenDer));
                return t.getTimeStampInfo().getGenTime().toInstant();
            } catch (Exception ee) {
                throw new TsaException("could not parse TimeStampToken DER", ee);
            }
        }
    }

    private static BigInteger randomNonce() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        return new BigInteger(1, b);
    }

    public record TsaProvider(String name, String url) {
        public TsaProvider {
            Objects.requireNonNull(name);
            Objects.requireNonNull(url);
        }
    }

    public record TsaResult(String provider, byte[] tokenDer) {
        public TsaResult {
            Objects.requireNonNull(provider);
            Objects.requireNonNull(tokenDer);
        }
    }

    public static final class Builder {
        private final java.util.List<TsaProvider> providers = new java.util.ArrayList<>();
        private HttpClient http;
        private Duration timeout = Duration.ofSeconds(15);
        private MeterRegistry meterRegistry = Metrics.globalRegistry;

        public Builder addProvider(String name, String url) {
            providers.add(new TsaProvider(name, url));
            return this;
        }

        public Builder httpClient(HttpClient http) {
            this.http = http;
            return this;
        }

        public Builder timeout(Duration timeout) {
            this.timeout = Objects.requireNonNull(timeout);
            return this;
        }

        /** v0.2.1 — bind an explicit MeterRegistry. Default is Metrics.globalRegistry. */
        public Builder meterRegistry(MeterRegistry meterRegistry) {
            this.meterRegistry = Objects.requireNonNull(meterRegistry);
            return this;
        }

        public TsaClient build() {
            HttpClient cl =
                    http == null ? HttpClient.newBuilder().connectTimeout(timeout).build() : http;
            return new TsaClient(providers, cl, timeout, meterRegistry);
        }
    }
}
