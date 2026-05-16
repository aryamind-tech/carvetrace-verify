/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.carvetrace.verify.cli;

import com.carvetrace.verify.CtpFile;
import com.carvetrace.verify.CtpFileReader;
import com.carvetrace.verify.CtpParseException;
import com.carvetrace.verify.CtpVerifier;
import com.carvetrace.verify.VerificationReport;
import com.carvetrace.verify.analysis.AnalysisInterpreter;
import com.carvetrace.verify.analysis.AnalysisSummary;
import com.carvetrace.verify.evidence.EvidenceSummary;
import com.carvetrace.verify.evidence.EvidenceSummaryPdfRenderer;
import com.carvetrace.verify.evidence.EvidenceSummaryRenderer;
import com.carvetrace.verify.spec.CtpWitnessProof;
import com.carvetrace.verify.spec.ProofSubject;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Callable;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/**
 * {@code carvetrace-verify} — standalone CLI verifier for {@code .ctp} files.
 *
 * <p>Per spec v2.3 §"Carvetrace Modular Architecture", verification MUST work without any
 * Carvetrace infrastructure. This CLI's runtime dependencies are deliberately minimal —
 * protobuf-java, jackson-cbor, BouncyCastle, picocli, plus carvetrace-protocol's preimage/event
 * types — all in carvetrace-verify's compile classpath. There is no transitive dependency on
 * Carvetrace Store, Carvetrace Witness, or any commercial Carvetrace module.
 *
 * <p>Exit codes: {@code 0} VERIFIED, {@code 1} verification failed, {@code 2} usage error, {@code
 * 3} file error.
 */
@Command(
        name = "carvetrace-verify",
        description =
                "Verify an .ctp (CarveTrace witness proof) file. Exit 0 = VERIFIED, 1 = FAILED.",
        mixinStandardHelpOptions = true,
        version = "carvetrace-verify 0.1.0")
public final class CarveTraceVerifyCli implements Callable<Integer> {

    // PDFBox + OpenHTMLToPDF emit cosmetic WARNING/INFO chatter on every PDF render
    // (font fallback to LiberationSans for the standard 14 base fonts, CSS word-break
    // unrecognized-property notices) routed to System.err. PDFBox goes through
    // java.util.logging directly; OpenHTMLToPDF goes through its own XRLog framework
    // which sets explicit levels on per-facility child loggers (parent inheritance is
    // not enough). A strong reference to the PDFBox Logger is required because
    // java.util.logging.Logger objects without a held reference can be GC'd, dropping
    // their level configuration. XRLog has its own kill-switch API.
    private static final java.util.logging.Logger PDFBOX_LOGGER =
            java.util.logging.Logger.getLogger("org.apache.pdfbox");

    static {
        PDFBOX_LOGGER.setLevel(java.util.logging.Level.SEVERE);
        com.openhtmltopdf.util.XRLog.setLoggingEnabled(false);
    }

    @Spec CommandLine.Model.CommandSpec spec;

    @Parameters(
            index = "0",
            arity = "0..1",
            description = "Path to the .ctp file to verify (required unless a subcommand is used).")
    Path owpFile;

    @Option(
            names = "--public-key",
            description =
                    "Optional pinned producer public key (PEM SubjectPublicKeyInfo). When omitted,"
                            + " the verifier extracts the key from the .ctp's ProducerIdentity.")
    Path publicKeyFile;

    @Option(names = "--verbose", description = "Print every check and its detailed attribution.")
    boolean verbose;

    @Option(names = "--json", description = "Emit the verification report as JSON to stdout.")
    boolean json;

    @Option(
            names = "--verdict-json",
            description =
                    "Emit the format-2 verdict JSON (CTP_EVIDENCE_DESIGN §3) for the input file"
                            + " and exit. Mutually exclusive with --json / --metadata-only."
                            + " The output is the compact, sorted-key form the cross-impl harness"
                            + " compares byte-for-byte across Java / Python / Rust verifiers.")
    boolean verdictJson;

    @Option(
            names = "--strict",
            description =
                    "Fail (exit 1) on any T31 advisory warning. Default is to print warnings"
                            + " and continue with whatever the cryptographic checks return.")
    boolean strict;

    @Option(
            names = "--metadata-only",
            description =
                    "Print the .ctp header + ProofSubject metadata (event count, HLC range,"
                            + " producer, log) WITHOUT running cryptographic verification."
                            + " Exit 0 on parse success, 3 on file error. NOTE: success here"
                            + " means the bytes parsed, NOT that the proof verified — use"
                            + " full verification (omit this flag) for evidence-grade checks.")
    boolean metadataOnly;

    /** D53.1 / 09.17 Phase 3 — opt-in evidence-summary rendering. */
    enum SummaryFormat {
        none,
        html,
        pdf,
        both
    }

    @Option(
            names = "--summary",
            description =
                    "Emit an evidence summary alongside the plain verification result. Modes:"
                            + " none (default — unchanged behaviour), html (HTML to --summary-out or"
                            + " stdout), pdf (PDF bytes to --summary-out, required), both (writes"
                            + " <prefix>.html and <prefix>.pdf to --summary-out).",
            defaultValue = "none")
    SummaryFormat summary;

    @Option(
            names = "--summary-out",
            description =
                    "Output path for --summary. Required for pdf / both modes; optional for html"
                            + " (defaults to stdout).")
    Path summaryOut;

    /** Exit codes per the §"Acceptance criteria" of prompt 05.03. */
    public static final int EXIT_VERIFIED = 0;

    public static final int EXIT_FAILED = 1;
    public static final int EXIT_USAGE = 2;
    public static final int EXIT_FILE_ERROR = 3;

    @Override
    public Integer call() {
        PrintWriter out = spec.commandLine().getOut();
        PrintWriter err = spec.commandLine().getErr();

        if (owpFile == null) {
            spec.commandLine().usage(err);
            return EXIT_USAGE;
        }
        if (!Files.isRegularFile(owpFile)) {
            err.println("error: file not found or not readable: " + owpFile);
            return EXIT_FILE_ERROR;
        }

        if (verdictJson) {
            return emitVerdictJson(out, err);
        }

        CtpFile parsed;
        try {
            parsed = CtpFileReader.read(owpFile);
        } catch (CtpParseException e) {
            return emitParseFailure(out, err, e);
        } catch (IOException e) {
            err.println("error: could not read " + owpFile + ": " + e.getMessage());
            return EXIT_FILE_ERROR;
        }

        if (metadataOnly) {
            return emitMetadataOnly(out, parsed);
        }

        PublicKey pinnedKey = null;
        if (publicKeyFile != null) {
            try {
                pinnedKey = loadPublicKey(publicKeyFile);
            } catch (Exception e) {
                err.println(
                        "error: could not load --public-key "
                                + publicKeyFile
                                + ": "
                                + e.getMessage());
                return EXIT_USAGE;
            }
        }

        VerificationReport report = CtpVerifier.verify(parsed, pinnedKey, /* trusted= */ null);

        if (json) {
            out.println(toJson(parsed, report));
        } else {
            renderText(out, parsed, report);
        }

        // D53.1 / 09.17 Phase 3 — opt-in evidence summary. The summary is a SEPARATE artefact
        // from the plain text/JSON output above; it does not replace it. Default --summary=none
        // preserves all pre-09.17 behaviour byte-for-byte.
        if (summary != null && summary != SummaryFormat.none) {
            try {
                emitSummary(parsed, report, err);
            } catch (IOException e) {
                err.println("error: could not write evidence summary: " + e.getMessage());
                return EXIT_FILE_ERROR;
            }
        }

        if (report.result() == VerificationReport.Result.VERIFIED) {
            if (strict && !report.warnings().isEmpty()) {
                return EXIT_FAILED;
            }
            return EXIT_VERIFIED;
        }
        return EXIT_FAILED;
    }

    /**
     * Resolve the "verification time" stamped onto the rendered evidence summary. By default this
     * is the wall clock at the moment {@code emitSummary} runs. The {@code
     * CARVETRACE_VERIFY_NOW_OVERRIDE} environment variable forces a specific value (interpreted as
     * Unix seconds since epoch); the override exists for long-archive forensic-replay testing — see
     * {@code carvetrace/docs/test-plans/e2e/scenarios/06-long-archive-replay/}. The override
     * affects ONLY the rendered summary's "verification time" metadata; no verdict-affecting code
     * path consults this value (chain integrity / signature / Merkle / schema verification are all
     * time-independent in v0.1.0; per F-15-PARTIAL framework, anchor cert-chain validation is
     * deferred and equally time-independent here).
     */
    private static Instant resolveVerificationTime() {
        String override = System.getenv("CARVETRACE_VERIFY_NOW_OVERRIDE");
        if (override != null && !override.isBlank()) {
            try {
                long epochSec = Long.parseLong(override.trim());
                return Instant.ofEpochSecond(epochSec);
            } catch (NumberFormatException nfe) {
                System.err.println(
                        "warning: ignoring malformed CARVETRACE_VERIFY_NOW_OVERRIDE='"
                                + override
                                + "' (expected Unix epoch seconds); falling back to system clock");
            }
        }
        return Instant.now(Clock.systemUTC());
    }

    /**
     * Render and write the evidence summary in the requested format. Errors propagate to the caller
     * so the CLI can map them to exit code {@link #EXIT_FILE_ERROR}.
     */
    private void emitSummary(CtpFile parsed, VerificationReport report, PrintWriter err)
            throws IOException {
        byte[] fileBytes = Files.readAllBytes(owpFile);
        EvidenceSummary.RenderContext ctx =
                new EvidenceSummary.RenderContext(
                        owpFile.getFileName().toString(),
                        resolveVerificationTime(),
                        "carvetrace-verify 0.1.0",
                        fileBytes);
        EvidenceSummary es = EvidenceSummary.of(report, parsed, ctx);

        switch (summary) {
            case html -> {
                String html = EvidenceSummaryRenderer.render(es);
                if (summaryOut == null) {
                    System.out.print(html);
                } else {
                    Files.writeString(summaryOut, html, StandardCharsets.UTF_8);
                }
            }
            case pdf -> {
                if (summaryOut == null) {
                    err.println("error: --summary pdf requires --summary-out <file>");
                    throw new IOException("--summary pdf requires --summary-out");
                }
                Files.write(summaryOut, EvidenceSummaryPdfRenderer.render(es));
            }
            case both -> {
                if (summaryOut == null) {
                    err.println("error: --summary both requires --summary-out <prefix>");
                    throw new IOException("--summary both requires --summary-out");
                }
                String prefix = summaryOut.toString();
                if (prefix.toLowerCase(Locale.ROOT).endsWith(".html")
                        || prefix.toLowerCase(Locale.ROOT).endsWith(".pdf")) {
                    prefix = prefix.substring(0, prefix.lastIndexOf('.'));
                }
                Path htmlOut = summaryOut.getFileSystem().getPath(prefix + ".html");
                Path pdfOut = summaryOut.getFileSystem().getPath(prefix + ".pdf");
                Files.writeString(
                        htmlOut, EvidenceSummaryRenderer.render(es), StandardCharsets.UTF_8);
                Files.write(pdfOut, EvidenceSummaryPdfRenderer.render(es));
            }
            case none -> {
                /* unreachable due to caller guard */
            }
        }
    }

    /**
     * F-STORE-QUERY-ERGONOMICS item 10 — render parsed header + subject metadata without running
     * cryptographic verification. Exit code 0 means the bytes parsed; it does NOT mean the proof
     * verified. The {@code metadata only} banner makes this contract explicit so an operator never
     * mistakes a successful parse for a successful verification.
     */
    private int emitMetadataOnly(PrintWriter out, CtpFile parsed) {
        var subject = parsed.proof().getSubject();
        var producer = parsed.proof().getProducer();
        if (json) {
            out.println(toJsonMetadata(parsed, subject, producer));
        } else {
            out.println("Carvetrace Proof Metadata (no cryptographic verification performed)");
            out.println("============================================================");
            out.println("File:           " + owpFile);
            out.println("Header version: " + parsed.headerVersion());
            out.println("Payload size:   " + parsed.payloadLength() + " bytes");
            out.println("Content type:   " + parsed.contentType());
            out.println("Encoding:       " + parsed.encoding());
            out.println("Hash alg:       " + parsed.hashAlgorithm());
            out.println("Producer:       " + subject.getProducerId());
            out.println("Producer key:   " + producer.getKeyFingerprint());
            out.println("Log:            " + subject.getLog());
            out.println("Event count:    " + subject.getEventCount());
            out.println(
                    "HLC range:      "
                            + formatHlc(subject.getFromHlc())
                            + " .. "
                            + formatHlc(subject.getToHlc()));
            out.println();
            out.println("NOTE: --metadata-only skips cryptographic verification. To verify");
            out.println("the proof's integrity, re-run without --metadata-only.");
        }
        return EXIT_VERIFIED;
    }

    /** Compact JSON encoding for --metadata-only --json. */
    private static String toJsonMetadata(
            CtpFile parsed,
            com.carvetrace.verify.spec.ProofSubject subject,
            com.carvetrace.verify.spec.ProducerIdentity producer) {
        StringBuilder sb = new StringBuilder(256);
        sb.append("{");
        sb.append("\"metadata_only\":true,");
        sb.append("\"header_version\":").append(parsed.headerVersion()).append(",");
        sb.append("\"payload_size\":").append(parsed.payloadLength()).append(",");
        sb.append("\"content_type\":\"").append(escapeJson(parsed.contentType())).append("\",");
        sb.append("\"encoding\":\"").append(escapeJson(parsed.encoding())).append("\",");
        sb.append("\"hash_alg\":\"").append(escapeJson(parsed.hashAlgorithm())).append("\",");
        sb.append("\"producer_id\":\"").append(escapeJson(subject.getProducerId())).append("\",");
        sb.append("\"producer_key_fingerprint\":\"")
                .append(escapeJson(producer.getKeyFingerprint()))
                .append("\",");
        sb.append("\"log\":\"").append(escapeJson(subject.getLog())).append("\",");
        sb.append("\"event_count\":").append(subject.getEventCount()).append(",");
        sb.append("\"from_hlc\":").append(subject.getFromHlc()).append(",");
        sb.append("\"to_hlc\":").append(subject.getToHlc());
        sb.append("}");
        return sb.toString();
    }

    private static String escapeJson(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    /**
     * Slice B verdict-JSON mode: load the file, frame-parse it (accepts both v1 and v2 content
     * types), dispatch through {@link com.carvetrace.verify.envelope.EnvelopeVerifier}, and emit
     * the §3 verdict JSON in compact form to stdout. Trust stores: empty by default; operators with
     * bundled trust-roots resources wire them in via the {@code CARVETRACE_SIGNER_TRUST} and {@code
     * CARVETRACE_TSA_TRUST} env vars (each pointing to a PEM file). For Slice B's use case
     * (fixtures generated in-process for the cross-impl harness), the harness builds the trust
     * stores itself via the Java fixture generator and passes the relevant PEM file paths.
     */
    private int emitVerdictJson(PrintWriter out, PrintWriter err) {
        try {
            byte[] bytes = Files.readAllBytes(owpFile);
            com.carvetrace.verify.envelope.EnvelopeFileReader.Frame frame =
                    com.carvetrace.verify.envelope.EnvelopeFileReader.parse(bytes);
            com.carvetrace.verify.envelope.SignerTrustStore signerTrust = loadSignerTrust(err);
            com.carvetrace.verify.anchor.TsaTrustStore tsaTrust = loadTsaTrust(err);
            com.carvetrace.verify.envelope.EnvelopeVerifier.Config config =
                    new com.carvetrace.verify.envelope.EnvelopeVerifier.Config(
                            signerTrust,
                            tsaTrust,
                            com.carvetrace.verify.envelope.CoSignerRegistry.empty());
            com.carvetrace.verify.envelope.Verdict verdict =
                    com.carvetrace.verify.envelope.EnvelopeVerifier.verifyFrame(frame, config);
            String json =
                    new com.carvetrace.verify.envelope.VerdictJsonRenderer().renderCompact(verdict);
            // Use print (not println) so no trailing newline — design doc §3.5.
            out.print(json);
            out.flush();
            return verdict.result == com.carvetrace.verify.envelope.Verdict.Result.FAILED
                    ? EXIT_FAILED
                    : EXIT_VERIFIED;
        } catch (CtpParseException e) {
            // Emit a minimal verdict JSON for parse failure so the harness still sees JSON.
            com.carvetrace.verify.envelope.Verdict v = new com.carvetrace.verify.envelope.Verdict();
            v.result = com.carvetrace.verify.envelope.Verdict.Result.FAILED;
            v.checks.put(
                    "chain_integrity", com.carvetrace.verify.envelope.Verdict.CheckStatus.FAIL);
            v.checks.put(
                    "merkle_inclusion", com.carvetrace.verify.envelope.Verdict.CheckStatus.SKIP);
            v.checks.put(
                    "schema_references", com.carvetrace.verify.envelope.Verdict.CheckStatus.SKIP);
            v.checks.put(
                    "signatures_valid", com.carvetrace.verify.envelope.Verdict.CheckStatus.SKIP);
            v.checks.put(
                    "x509_chain_valid", com.carvetrace.verify.envelope.Verdict.CheckStatus.SKIP);
            v.checks.put("tsa_valid", com.carvetrace.verify.envelope.Verdict.CheckStatus.SKIP);
            v.failure =
                    new com.carvetrace.verify.envelope.Verdict.Failure(
                            "chain_integrity", e.getMessage(), "Frame." + e.attribution());
            out.print(new com.carvetrace.verify.envelope.VerdictJsonRenderer().renderCompact(v));
            out.flush();
            return EXIT_FAILED;
        } catch (IOException e) {
            err.println("error: could not read " + owpFile + ": " + e.getMessage());
            return EXIT_FILE_ERROR;
        }
    }

    private com.carvetrace.verify.envelope.SignerTrustStore loadSignerTrust(PrintWriter err) {
        String path = System.getenv("CARVETRACE_SIGNER_TRUST");
        if (path == null || path.isBlank()) {
            return com.carvetrace.verify.envelope.SignerTrustStore.empty();
        }
        try (java.io.InputStream in = Files.newInputStream(Path.of(path))) {
            return com.carvetrace.verify.envelope.SignerTrustStore.empty().addPem(in);
        } catch (Exception e) {
            err.println("warning: CARVETRACE_SIGNER_TRUST PEM load failed: " + e.getMessage());
            return com.carvetrace.verify.envelope.SignerTrustStore.empty();
        }
    }

    private com.carvetrace.verify.anchor.TsaTrustStore loadTsaTrust(PrintWriter err) {
        String path = System.getenv("CARVETRACE_TSA_TRUST");
        if (path == null || path.isBlank()) {
            return com.carvetrace.verify.anchor.TsaTrustStore.empty();
        }
        try (java.io.InputStream in = Files.newInputStream(Path.of(path))) {
            return com.carvetrace.verify.anchor.TsaTrustStore.empty().addPem(in);
        } catch (Exception e) {
            err.println("warning: CARVETRACE_TSA_TRUST PEM load failed: " + e.getMessage());
            return com.carvetrace.verify.anchor.TsaTrustStore.empty();
        }
    }

    private int emitParseFailure(PrintWriter out, PrintWriter err, CtpParseException e) {
        // Render a compact failing report using the parse exception so JSON / text output is
        // consistent with cryptographic failures.
        VerificationReport.Builder rb = new VerificationReport.Builder();
        rb.fail("file_format", e.getMessage(), e.attribution());
        VerificationReport report = rb.build();

        CtpFile placeholder =
                new CtpFile(
                        0,
                        0,
                        "",
                        new byte[0],
                        "",
                        "",
                        new byte[0],
                        CtpWitnessProof.getDefaultInstance());

        if (json) {
            out.println(toJson(placeholder, report));
        } else {
            out.println("Carvetrace Proof Verification");
            out.println("========================");
            out.println("File: " + owpFile);
            out.println();
            out.println("Verifying file format ........... FAIL");
            if (verbose) {
                out.println("  attribution: " + e.attribution());
                out.println("  reason:      " + e.getMessage());
            }
            out.println();
            out.println("Result: VERIFICATION FAILED");
            out.println("Reason: " + e.getMessage() + " (attribution: " + e.attribution() + ")");
        }
        return EXIT_FAILED;
    }

    private void renderText(PrintWriter out, CtpFile parsed, VerificationReport report) {
        CtpWitnessProof proof = parsed.proof();
        ProofSubject subject = proof.getSubject();

        out.println("Carvetrace Proof Verification");
        out.println("========================");
        out.println("File: " + owpFile);
        out.println("Producer: " + subject.getProducerId());
        out.println("Log: " + subject.getLog());
        out.println(
                "Time range: "
                        + formatHlc(subject.getFromHlc())
                        + " .. "
                        + formatHlc(subject.getToHlc()));
        out.println("Events covered: " + subject.getEventCount());
        out.println("Producer key fingerprint: " + proof.getProducer().getKeyFingerprint());
        out.println("Schema version: " + describeSchemaCount(proof));
        out.println();

        for (Map.Entry<String, VerificationReport.CheckStatus> entry : report.checks().entrySet()) {
            String label = entry.getKey();
            String status = entry.getValue().name();
            out.printf("Verifying %-26s %s%n", label.replace('_', ' '), status);
            if (verbose
                    && entry.getValue() == VerificationReport.CheckStatus.FAIL
                    && report.failure() != null
                    && report.failure().check().equals(label)) {
                out.println("  attribution: " + report.failure().attribution());
                out.println("  reason:      " + report.failure().reason());
            }
        }

        AnalysisSummary analysis = AnalysisInterpreter.project(proof);
        java.util.List<String> analysisWarnings = AnalysisInterpreter.warnings(analysis);

        if (verbose && analysis.hasAny()) {
            out.println();
            out.print(AnalysisInterpreter.renderText(analysis));
        }

        if (!report.warnings().isEmpty() || !analysisWarnings.isEmpty()) {
            out.println();
            out.println("Warnings:");
            for (String w : report.warnings()) {
                out.println("  - " + w);
            }
            for (String w : analysisWarnings) {
                out.println("  - " + w);
            }
        }

        out.println();
        if (report.result() == VerificationReport.Result.VERIFIED) {
            out.println("Result: VERIFIED");
        } else {
            out.println("Result: VERIFICATION FAILED");
            if (report.failure() != null) {
                out.println(
                        "Reason: "
                                + report.failure().reason()
                                + " (attribution: "
                                + report.failure().attribution()
                                + ")");
            }
        }
    }

    private String toJson(CtpFile parsed, VerificationReport report) {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enable(SerializationFeature.INDENT_OUTPUT);
        ObjectNode root = mapper.createObjectNode();
        root.put("file", owpFile.toString());
        root.put("result", report.result().name());

        ObjectNode checks = root.putObject("checks");
        for (Map.Entry<String, VerificationReport.CheckStatus> entry : report.checks().entrySet()) {
            checks.put(entry.getKey(), entry.getValue().name());
        }

        ObjectNode subject = root.putObject("subject");
        ProofSubject ps = parsed.proof().getSubject();
        subject.put("producer_id", ps.getProducerId());
        subject.put("log", ps.getLog());
        subject.put("from_hlc", ps.getFromHlc());
        subject.put("to_hlc", ps.getToHlc());
        subject.put("event_count", ps.getEventCount());

        root.put("events_verified", report.eventsVerified());

        AnalysisSummary analysis = AnalysisInterpreter.project(parsed.proof());
        if (analysis.hasAny()) {
            root.set("analysis", AnalysisInterpreter.renderJson(analysis, mapper));
        }

        ArrayNode warnings = root.putArray("warnings");
        for (String w : report.warnings()) {
            warnings.add(w);
        }
        for (String w : AnalysisInterpreter.warnings(analysis)) {
            warnings.add(w);
        }

        if (report.failure() != null) {
            ObjectNode failure = root.putObject("failure");
            failure.put("check", report.failure().check());
            failure.put("reason", report.failure().reason());
            failure.put("attribution", report.failure().attribution());
        }

        try {
            return mapper.writeValueAsString(root);
        } catch (Exception e) {
            return "{\"error\":\"json serialisation failed: " + e.getMessage() + "\"}";
        }
    }

    private static String describeSchemaCount(CtpWitnessProof proof) {
        int count = proof.getSchemas().getSchemasCount();
        if (count == 0) {
            return "(none)";
        }
        if (count == 1) {
            return proof.getSchemas().getSchemas(0).getEventType()
                    + " v"
                    + proof.getSchemas().getSchemas(0).getVersion();
        }
        return count + " schemas";
    }

    private static String formatHlc(long hlc) {
        if (hlc == 0L) {
            return "0";
        }
        try {
            return Instant.ofEpochMilli(hlc).toString();
        } catch (DateTimeException e) {
            return Long.toString(hlc);
        }
    }

    static PublicKey loadPublicKey(Path file) throws IOException, InvalidKeySpecException {
        String pem = Files.readString(file);
        String compact =
                pem.replace("-----BEGIN PUBLIC KEY-----", "")
                        .replace("-----END PUBLIC KEY-----", "")
                        .replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(compact);
        try {
            return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("EC key factory must be available", e);
        }
    }

    /** CLI main entry point. */
    public static void main(String[] args) {
        CommandLine cmd = new CommandLine(new CarveTraceVerifyCli());
        cmd.addSubcommand("verify-content", new VerifyContentCommand());
        int exit = cmd.execute(args);
        System.exit(exit);
    }
}
