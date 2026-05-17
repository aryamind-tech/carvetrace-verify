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
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * VCP.ALIGNMENT Axis 4 — OpenTimestamps client. Anchors a 32-byte SHA-256 digest in the Bitcoin
 * blockchain via a public OTS calendar server.
 *
 * <p>Companion to {@link TsaClient} (RFC 3161). OpenTimestamps is a DECENTRALISED timestamping
 * protocol — the calendar server returns a partial proof immediately ; full Bitcoin-block-confirmed
 * proof requires an async upgrade after ~1-6 hours (the BTC confirmation window). The partial proof
 * itself is cryptographically committed by the calendar server and is a valid timestamping artefact
 * in its own right.
 *
 * <p>Operator gate : {@code carvetrace.tsa.opentimestamps.enabled=true} ; OFF by default. RFC 3161
 * remains the primary timestamping mechanism. OpenTimestamps adds defence-in-depth across two
 * fundamentally different trust models (centralised eIDAS TSP vs decentralised PoW). It does NOT
 * replace RFC 3161.
 *
 * <p>Verification of the partial proof against the calendar server's signature is structurally
 * supported by the protocol but NOT implemented in v0.3 — the proof bytes are stored verbatim ;
 * full upgrade-and-verify lives in a future {@code carvetrace tsa upgrade-ots} command.
 */
public final class OpenTimestampsClient {

    /** Default OpenTimestamps calendar — operated by Eternity Wall, public, free. */
    public static final String DEFAULT_CALENDAR_URL =
            "https://alice.btc.calendar.opentimestamps.org/digest";

    private final List<String> calendarUrls;
    private final HttpClient http;
    private final Duration timeout;
    private final MeterRegistry meterRegistry;

    private OpenTimestampsClient(
            List<String> calendarUrls,
            HttpClient http,
            Duration timeout,
            MeterRegistry meterRegistry) {
        this.calendarUrls = List.copyOf(calendarUrls);
        this.http = http;
        this.timeout = timeout;
        this.meterRegistry = meterRegistry;
    }

    public static Builder builder() {
        return new Builder();
    }

    /**
     * Request an OTS partial proof over {@code sha256Digest}. Tries each configured calendar URL in
     * order ; returns on the first success ; throws if every calendar fails.
     */
    public OtsResult requestProof(byte[] sha256Digest) throws OpenTimestampsException {
        Objects.requireNonNull(sha256Digest, "sha256Digest");
        if (sha256Digest.length != 32) {
            throw new IllegalArgumentException("sha256Digest must be 32 bytes");
        }
        if (calendarUrls.isEmpty()) {
            throw new OpenTimestampsException("no OpenTimestamps calendars configured");
        }
        Throwable last = null;
        for (String url : calendarUrls) {
            Timer.Sample sample = Timer.start();
            try {
                byte[] proof = postDigest(url, sha256Digest);
                sample.stop(timerFor(url));
                counterFor(url, "success").increment();
                return new OtsResult(url, proof);
            } catch (Exception e) {
                sample.stop(timerFor(url));
                counterFor(url, "failure").increment();
                last = e;
            }
        }
        throw new OpenTimestampsException(
                "all "
                        + calendarUrls.size()
                        + " OTS calendars failed ; last error : "
                        + (last == null ? "<none>" : last.getMessage()),
                last);
    }

    private byte[] postDigest(String url, byte[] digest) throws Exception {
        HttpRequest req =
                HttpRequest.newBuilder()
                        .uri(URI.create(url))
                        .timeout(timeout)
                        .header("Content-Type", "application/octet-stream")
                        .header("User-Agent", "carvetrace-verify-ots/0.3")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(digest))
                        .build();
        HttpResponse<byte[]> resp = http.send(req, HttpResponse.BodyHandlers.ofByteArray());
        if (resp.statusCode() != 200) {
            throw new OpenTimestampsException(
                    "OTS calendar " + url + " returned HTTP " + resp.statusCode());
        }
        byte[] body = resp.body();
        if (body == null || body.length == 0) {
            throw new OpenTimestampsException("OTS calendar " + url + " returned empty body");
        }
        return body;
    }

    private Timer timerFor(String url) {
        return Timer.builder("carvetrace_ots_request_duration_seconds")
                .description("Latency of an OpenTimestamps calendar request")
                .tag("calendar", url)
                .publishPercentileHistogram()
                .register(meterRegistry);
    }

    private Counter counterFor(String url, String outcome) {
        return Counter.builder("carvetrace_ots_requests_total")
                .description("OTS calendar requests by outcome")
                .tag("calendar", url)
                .tag("outcome", outcome)
                .register(meterRegistry);
    }

    /** Result of a successful OTS request. */
    public record OtsResult(String calendar, byte[] proof) {
        public OtsResult {
            Objects.requireNonNull(calendar);
            Objects.requireNonNull(proof);
        }
    }

    /** Builder for {@link OpenTimestampsClient}. */
    public static final class Builder {
        private final List<String> urls = new ArrayList<>();
        private HttpClient http;
        private Duration timeout = Duration.ofSeconds(15);
        private MeterRegistry meterRegistry = Metrics.globalRegistry;

        public Builder addCalendar(String url) {
            urls.add(Objects.requireNonNull(url));
            return this;
        }

        public Builder addDefaultCalendars() {
            urls.add(DEFAULT_CALENDAR_URL);
            urls.add("https://bob.btc.calendar.opentimestamps.org/digest");
            urls.add("https://finney.calendar.eternitywall.com/digest");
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

        public Builder meterRegistry(MeterRegistry meterRegistry) {
            this.meterRegistry = Objects.requireNonNull(meterRegistry);
            return this;
        }

        public OpenTimestampsClient build() {
            HttpClient cl =
                    http == null ? HttpClient.newBuilder().connectTimeout(timeout).build() : http;
            return new OpenTimestampsClient(urls, cl, timeout, meterRegistry);
        }
    }

    /** Checked exception for OTS-side failures. */
    public static final class OpenTimestampsException extends IOException {
        public OpenTimestampsException(String message) {
            super(message);
        }

        public OpenTimestampsException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
