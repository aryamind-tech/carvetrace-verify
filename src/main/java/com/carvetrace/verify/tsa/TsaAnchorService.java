/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.google.protobuf.ByteString;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Metrics;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Supplier;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Stream;

/**
 * Periodic TSA anchoring service. CARVETRACE.V01.SHIP Phase 4.2.
 *
 * <p>Holds a {@link TsaClient} + a chain-head supplier + a directory where it persists each
 * resulting {@link TsaAnchor} as a binary proto file. Exposes a single {@link #anchor()} method
 * that callers can wire into a scheduler ({@link java.util.concurrent.ScheduledExecutorService},
 * Spring {@code @Scheduled}, or any cron) — the service itself is scheduler-agnostic.
 *
 * <p>Anchor file layout :
 *
 * <pre>
 *   anchorsDir/anchor-&lt;hlc&gt;.tsaa
 * </pre>
 *
 * <p>where {@code hlc} is the time of the chain head being anchored, in epoch millis. The Phase 4.3
 * {@link TsaAnchorReader} scans this directory to populate {@code CanonicalReport} 's {@code
 * tsa_anchors} field.
 */
public final class TsaAnchorService {

    private static final Logger LOG = Logger.getLogger(TsaAnchorService.class.getName());

    private final TsaClient client;
    private final Supplier<byte[]> chainHeadSupplier;
    private final Path anchorsDir;
    // v0.2.1 — Micrometer: tracks epoch-millis of the latest successful anchor; the gauge
    // computes age-seconds at scrape time. -1 sentinel = "no anchor yet."
    private final AtomicLong lastAnchorEpochMillis = new AtomicLong(-1L);
    // v0.2.9 — recon finding §5.5: readAll silently swallows parse errors. Surface them.
    private final Counter parseFailureCounter;

    public TsaAnchorService(TsaClient client, Supplier<byte[]> chainHeadSupplier, Path anchorsDir)
            throws IOException {
        this(client, chainHeadSupplier, anchorsDir, Metrics.globalRegistry);
    }

    /** v0.2.1 overload accepting an explicit MeterRegistry. */
    public TsaAnchorService(
            TsaClient client,
            Supplier<byte[]> chainHeadSupplier,
            Path anchorsDir,
            MeterRegistry meterRegistry)
            throws IOException {
        this.client = Objects.requireNonNull(client, "client");
        this.chainHeadSupplier = Objects.requireNonNull(chainHeadSupplier, "chainHeadSupplier");
        this.anchorsDir = Objects.requireNonNull(anchorsDir, "anchorsDir");
        Files.createDirectories(anchorsDir);
        Objects.requireNonNull(meterRegistry, "meterRegistry");
        Gauge.builder(
                        "carvetrace_tsa_anchor_age_seconds",
                        lastAnchorEpochMillis,
                        last -> {
                            long v = last.get();
                            return v < 0
                                    ? Double.POSITIVE_INFINITY
                                    : (System.currentTimeMillis() - v) / 1000.0;
                        })
                .description("Seconds since the most recent successful TSA anchor")
                .register(meterRegistry);
        this.parseFailureCounter =
                Counter.builder("carvetrace_tsa_anchor_file_parse_failures_total")
                        .description(
                                "Anchor files that failed to parse during readAll (corrupted on disk)")
                        .register(meterRegistry);
    }

    /**
     * Take the current chain head, request a TSA timestamp over its SHA-256, persist the resulting
     * {@link TsaAnchor} to the anchors directory.
     *
     * @return the TsaAnchor that was persisted
     * @throws TsaException if the TSA request fails (no providers available or all failed)
     * @throws IOException if writing the anchor file fails
     */
    public TsaAnchor anchor() throws TsaException, IOException {
        byte[] head = chainHeadSupplier.get();
        if (head == null || head.length != 32) {
            throw new TsaException("chainHeadSupplier returned an invalid head (must be 32 bytes)");
        }
        // The TSA hashes its own input ; we already give it the chain head bytes (which are
        // themselves a SHA-256 digest). The TSA's MessageImprint will carry SHA-256(head).
        byte[] toTimestamp;
        try {
            toTimestamp = MessageDigest.getInstance("SHA-256").digest(head);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        TsaClient.TsaResult r = client.requestToken(toTimestamp);
        long anchorHlc = Instant.now().toEpochMilli();
        TsaAnchor anchor =
                TsaAnchor.newBuilder()
                        .setAnchorTimeHlc(anchorHlc)
                        .setChainHeadAtAnchor(ByteString.copyFrom(head))
                        .setTsaTokenDer(ByteString.copyFrom(r.tokenDer()))
                        .setTsaProvider(r.provider())
                        .build();
        Path target = anchorsDir.resolve("anchor-" + anchorHlc + ".tsaa");
        Files.write(target, anchor.toByteArray());
        lastAnchorEpochMillis.set(anchorHlc);
        return anchor;
    }

    /** Anchors directory accessor — exposed for the Phase 4.3 reader. */
    public Path anchorsDir() {
        return anchorsDir;
    }

    /**
     * Read every persisted anchor from the configured directory, sorted by anchor_time_hlc.
     *
     * <p>Backward-compatible signature : returns the successful entries only. Parse failures are
     * counted in {@code carvetrace_tsa_anchor_file_parse_failures_total} and logged at {@link
     * Level#WARNING}. For a structured result that names the offending files, use {@link
     * #readAllWithFailures()}.
     */
    public List<TsaAnchor> readAll() throws IOException {
        return readAllWithFailures().anchors();
    }

    /**
     * v0.2.9 — structured variant that names each parse failure. Closes RECON_TAMPER_PROTECTIONS §5
     * finding 5 (the v0.2.3 readAll silently swallowed parse errors).
     */
    public ReadResult readAllWithFailures() throws IOException {
        List<TsaAnchor> out = new ArrayList<>();
        List<ParseFailure> failures = new ArrayList<>();
        if (!Files.isDirectory(anchorsDir)) {
            return new ReadResult(List.of(), List.of());
        }
        try (Stream<Path> walk = Files.list(anchorsDir)) {
            for (Path p : walk.filter(p -> p.getFileName().toString().endsWith(".tsaa")).toList()) {
                try {
                    out.add(TsaAnchor.parseFrom(Files.readAllBytes(p)));
                } catch (Exception e) {
                    parseFailureCounter.increment();
                    String msg = e.getClass().getSimpleName() + ": " + e.getMessage();
                    LOG.log(
                            Level.WARNING,
                            "TSA anchor file " + p + " failed to parse — skipping. " + msg);
                    failures.add(new ParseFailure(p, msg));
                }
            }
        }
        out.sort((a, b) -> Long.compare(a.getAnchorTimeHlc(), b.getAnchorTimeHlc()));
        return new ReadResult(out, failures);
    }

    /** Outcome of {@link #readAllWithFailures}. */
    public record ReadResult(List<TsaAnchor> anchors, List<ParseFailure> parseFailures) {}

    /** One {@code .tsaa} file that failed to parse with the captured reason. */
    public record ParseFailure(Path path, String reason) {}
}
