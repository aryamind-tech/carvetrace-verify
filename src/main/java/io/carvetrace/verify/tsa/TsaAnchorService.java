/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package io.carvetrace.verify.tsa;

import com.google.protobuf.ByteString;
import io.carvetrace.protocol.report.proto.TsaAnchor;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;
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

    private final TsaClient client;
    private final Supplier<byte[]> chainHeadSupplier;
    private final Path anchorsDir;

    public TsaAnchorService(TsaClient client, Supplier<byte[]> chainHeadSupplier, Path anchorsDir)
            throws IOException {
        this.client = Objects.requireNonNull(client, "client");
        this.chainHeadSupplier = Objects.requireNonNull(chainHeadSupplier, "chainHeadSupplier");
        this.anchorsDir = Objects.requireNonNull(anchorsDir, "anchorsDir");
        Files.createDirectories(anchorsDir);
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
        return anchor;
    }

    /** Anchors directory accessor — exposed for the Phase 4.3 reader. */
    public Path anchorsDir() {
        return anchorsDir;
    }

    /** Read every persisted anchor from the configured directory, sorted by anchor_time_hlc. */
    public List<TsaAnchor> readAll() throws IOException {
        List<TsaAnchor> out = new ArrayList<>();
        if (!Files.isDirectory(anchorsDir)) return out;
        try (Stream<Path> walk = Files.list(anchorsDir)) {
            for (Path p : walk.filter(p -> p.getFileName().toString().endsWith(".tsaa")).toList()) {
                try {
                    out.add(TsaAnchor.parseFrom(Files.readAllBytes(p)));
                } catch (Exception e) {
                    // Skip malformed entries — don't let one bad file kill the report.
                }
            }
        }
        out.sort((a, b) -> Long.compare(a.getAnchorTimeHlc(), b.getAnchorTimeHlc()));
        return out;
    }
}
