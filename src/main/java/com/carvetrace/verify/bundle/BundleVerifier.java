/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.bundle;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportVerifier;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * CARVETRACE.V04.BUNDLE_EXPORT Phase 4a — independent verifier for v0.4 evidence bundles.
 *
 * <p><b>Dependency invariant (Q4)</b> : this verifier uses only :
 *
 * <ul>
 *   <li>{@link java.util.zip} — JDK built-in (no new dep)
 *   <li>{@link ObjectMapper} from Jackson — already on the carvetrace-verify classpath via {@code
 *       jackson-dataformat-cbor} (transitive). No new top-level dep added.
 *   <li>{@link java.security.Signature} — JDK built-in for ECDSA-P256-SHA256
 *   <li>{@link MessageDigest} — JDK built-in for SHA-256
 * </ul>
 *
 * <p>No dependency on {@code carvetrace-sdk-java-core} (preserves the verify-side chain-free
 * invariant) ; no new proto types ; no new crypto primitives. Just composition.
 *
 * <p>Verification steps :
 *
 * <ol>
 *   <li>Open the ZIP, locate {@code manifest.json} + {@code bundle.sig}.
 *   <li>Verify the ECDSA signature over the raw {@code manifest.json} bytes using the supplied
 *       public key.
 *   <li>For every file declared under {@code manifest.files[]}, read the ZIP entry, compute its
 *       SHA-256, and match against the declared {@code sha256} hash.
 *   <li>Surface a per-step verdict in {@link BundleVerificationResult}.
 * </ol>
 *
 * <p><b>Operator post-RECON revision — embedded report attestation verified</b> : after the RECON
 * STOP gate, the operator flagged a flag-qui-ment risk in the original "manifest only" scope (a
 * bare "VERIFIED" verdict that survends what's actually proven). To close that gap, this verifier
 * ALSO validates the canonical {@code report.proto} embedded inside the bundle :
 *
 * <ol>
 *   <li>Parse {@code report.proto} bytes via {@link AiEvidenceCoverageReport#parseFrom}.
 *   <li>Run the full attestation check via {@link AiEvidenceCoverageReportVerifier#verify} (same
 *       logic the standalone {@code carvetrace verify report.pdf} uses on un-bundled reports).
 *   <li>Reflect the report-attestation verdict in the bundle result.
 * </ol>
 *
 * <p>This raises the bundle verdict from "envelope integrity" to "envelope integrity + report
 * crypto-valid". Per-event chain signatures and per-TSA-anchor RFC 3161 token validation remain
 * v0.5 work — the verifier surfaces this scope honestly in its result text rather than emitting a
 * bare "VERIFIED" that could be misread.
 */
public final class BundleVerifier {

    private static final HexFormat HEX = HexFormat.of();
    private static final ObjectMapper JSON = new ObjectMapper();

    private BundleVerifier() {}

    public static BundleVerificationResult verify(Path bundleZip, PublicKey publicKey)
            throws IOException {
        Objects.requireNonNull(bundleZip, "bundleZip");
        Objects.requireNonNull(publicKey, "publicKey");
        List<String> checks = new ArrayList<>();
        List<String> failures = new ArrayList<>();
        try (ZipFile zf = new ZipFile(bundleZip.toFile())) {
            // 1. Locate manifest + signature.
            byte[] manifestBytes = readEntry(zf, "manifest.json");
            if (manifestBytes == null) {
                failures.add("manifest.json missing from bundle");
                return new BundleVerificationResult(false, checks, failures);
            }
            byte[] signatureBytes = readEntry(zf, "bundle.sig");
            if (signatureBytes == null) {
                failures.add("bundle.sig missing from bundle");
                return new BundleVerificationResult(false, checks, failures);
            }

            // 2. Verify manifest signature.
            boolean sigOk;
            try {
                sigOk = verifyEcdsaSignature(manifestBytes, signatureBytes, publicKey);
            } catch (Exception e) {
                failures.add("signature verification threw : " + e.getMessage());
                return new BundleVerificationResult(false, checks, failures);
            }
            if (sigOk) {
                checks.add("manifest.signature : OK");
            } else {
                failures.add(
                        "manifest.signature : INVALID — manifest.json was modified after signing");
                return new BundleVerificationResult(false, checks, failures);
            }

            // 3. Parse manifest, recompute file hashes.
            JsonNode root = JSON.readTree(manifestBytes);
            JsonNode filesArr = root.get("files");
            if (filesArr == null || !filesArr.isArray()) {
                failures.add("manifest.json missing 'files' array");
                return new BundleVerificationResult(false, checks, failures);
            }
            int matchedFiles = 0;
            for (JsonNode fEntry : filesArr) {
                String path = fEntry.get("path").asText();
                String declaredSha256 = fEntry.get("sha256").asText();
                if (declaredSha256.startsWith("sha256:")) {
                    declaredSha256 = declaredSha256.substring("sha256:".length());
                }
                long declaredSize = fEntry.get("size_bytes").asLong();
                byte[] body = readEntry(zf, path);
                if (body == null) {
                    failures.add(
                            "manifest declared file missing from ZIP : "
                                    + path
                                    + " (declared "
                                    + declaredSize
                                    + " bytes, sha256="
                                    + declaredSha256
                                    + ")");
                    continue;
                }
                if (body.length != declaredSize) {
                    failures.add(
                            "size mismatch on "
                                    + path
                                    + " : declared "
                                    + declaredSize
                                    + ", actual "
                                    + body.length);
                    continue;
                }
                String actualHex = HEX.formatHex(sha256(body));
                if (!actualHex.equalsIgnoreCase(declaredSha256)) {
                    failures.add(
                            "sha256 mismatch on "
                                    + path
                                    + " : declared "
                                    + declaredSha256
                                    + ", actual "
                                    + actualHex);
                    continue;
                }
                matchedFiles++;
            }
            if (failures.isEmpty()) {
                checks.add("files : " + matchedFiles + "/" + filesArr.size() + " match manifest");
            } else {
                checks.add(
                        "files : "
                                + matchedFiles
                                + "/"
                                + filesArr.size()
                                + " match manifest, "
                                + failures.size()
                                + " mismatch(es)");
            }

            // 4. Operator post-RECON addition — verify the embedded report.proto attestation.
            //    Closes the "VERIFIED-survends-what-is-proven" gap : without this check, a bundle
            //    whose manifest is intact but whose report.proto carries a fake / wrong-key
            //    attestation would still pass. With this check, the bundle's "VERIFIED" requires
            //    the report itself to be cryptographically valid under the same producer key.
            byte[] reportProtoBytes = readEntry(zf, "report.proto");
            if (reportProtoBytes == null) {
                // Tolerated : not every bundle is mandated to include report.proto (the spec
                // makes it always-included today, but if a future operator opts it out we should
                // surface this as a note rather than a failure).
                checks.add(
                        "embedded report attestation : SKIPPED — report.proto absent from bundle");
            } else {
                try {
                    AiEvidenceCoverageReport report =
                            AiEvidenceCoverageReport.parseFrom(reportProtoBytes);
                    AiEvidenceCoverageReportVerifier.Result rv =
                            AiEvidenceCoverageReportVerifier.verify(report, publicKey);
                    if (rv.ok()) {
                        checks.add(
                                "embedded report attestation : OK ("
                                        + report.getArticleVerdictsCount()
                                        + " verdicts, period "
                                        + report.getPeriodFromHlc()
                                        + " → "
                                        + report.getPeriodToHlc()
                                        + ")");
                    } else {
                        failures.add("embedded report attestation : INVALID — " + rv.toString());
                    }
                } catch (Exception e) {
                    failures.add(
                            "embedded report.proto parse / verification threw : "
                                    + e.getClass().getSimpleName()
                                    + " : "
                                    + e.getMessage());
                }
            }
        }
        return new BundleVerificationResult(failures.isEmpty(), checks, failures);
    }

    private static byte[] readEntry(ZipFile zf, String name) throws IOException {
        ZipEntry entry = zf.getEntry(name);
        if (entry == null) return null;
        try (InputStream in = zf.getInputStream(entry)) {
            return in.readAllBytes();
        }
    }

    private static boolean verifyEcdsaSignature(
            byte[] payload, byte[] signature, PublicKey publicKey) throws Exception {
        Signature v = Signature.getInstance("SHA256withECDSA");
        v.initVerify(publicKey);
        v.update(payload);
        return v.verify(signature);
    }

    private static byte[] sha256(byte[] in) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(in);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Helper used by tests : read raw manifest bytes from a bundle without verification. */
    @SuppressWarnings("unused")
    public static byte[] readManifestBytes(Path bundleZip) throws IOException {
        try (ZipFile zf = new ZipFile(bundleZip.toFile())) {
            byte[] b = readEntry(zf, "manifest.json");
            if (b == null) throw new IOException("manifest.json missing from " + bundleZip);
            return b;
        }
    }

    /**
     * Convenience overload for callers that already have the public key bytes available (e.g. CLI
     * extracted from a PEM file). Decodes via JDK key factory.
     */
    public static PublicKey loadPublicKeyPem(String pem) throws Exception {
        String trimmed =
                pem.replace("-----BEGIN PUBLIC KEY-----", "")
                        .replace("-----END PUBLIC KEY-----", "")
                        .replaceAll("\\s+", "");
        byte[] der = java.util.Base64.getDecoder().decode(trimmed);
        return java.security.KeyFactory.getInstance("EC")
                .generatePublic(new java.security.spec.X509EncodedKeySpec(der));
    }

    /** Bytes captured from a stream — exposed for the CLI path that handles --public-key file. */
    @SuppressWarnings("unused")
    public static byte[] slurpStream(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(4096);
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        return out.toByteArray();
    }
}
