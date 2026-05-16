/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.spotlight.render;

import com.carvetrace.protocol.report.proto.SpotlightProof;
import com.google.protobuf.ByteString;
import com.google.protobuf.util.JsonFormat;
import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Calendar;
import java.util.GregorianCalendar;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.TimeZone;
import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.cos.COSString;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentCatalog;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.apache.pdfbox.pdmodel.PDDocumentNameDictionary;
import org.apache.pdfbox.pdmodel.PDEmbeddedFilesNameTreeNode;
import org.apache.pdfbox.pdmodel.common.PDMetadata;
import org.apache.pdfbox.pdmodel.common.filespecification.PDComplexFileSpecification;
import org.apache.pdfbox.pdmodel.common.filespecification.PDEmbeddedFile;

/**
 * Minimal HTML / PDF / Markdown / JSON renderers for {@link SpotlightProof}. Phase 3.2.
 *
 * <p>The spotlight is the canonical artefact ; rendering layers just present it for human
 * consumption + embed the proto bytes for offline verification. {@link #PDF_ATTACHMENT_NAME} MUST
 * be stable so the unified verifier knows where to look.
 */
public final class SpotlightRenderers {

    public static final String PDF_ATTACHMENT_NAME = "carvetrace-spotlight.json";
    public static final String MIME_TYPE = "application/x-carvetrace-spotlight+json";
    public static final String MARKDOWN_BEGIN = "[CARVETRACE-SPOTLIGHT-BEGIN]";
    public static final String MARKDOWN_END = "[CARVETRACE-SPOTLIGHT-END]";

    private SpotlightRenderers() {}

    public static byte[] toJsonEnvelope(SpotlightProof proof) {
        try {
            String inner =
                    JsonFormat.printer()
                            .omittingInsignificantWhitespace()
                            .preservingProtoFieldNames()
                            .print(proof);
            String full =
                    "{\"schema\":\"carvetrace.spotlight-envelope.v1\","
                            + "\"spotlight\":"
                            + inner
                            + "}";
            return full.getBytes(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] renderJson(SpotlightProof proof) {
        return toJsonEnvelope(proof);
    }

    public static byte[] renderMarkdown(SpotlightProof proof) {
        StringBuilder sb = new StringBuilder(2048);
        sb.append("# CarveTrace Spotlight Proof\n\n");
        sb.append("**Transaction:** `").append(proof.getTxId()).append("`\n\n");
        sb.append("## Event\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| HLC | ").append(proof.getEventHlc()).append(" |\n");
        sb.append("| Event hash | `").append(hex(proof.getEventHash())).append("` |\n");
        sb.append("| Parent hash | `").append(hex(proof.getParentHash())).append("` |\n");
        sb.append("| Producer fingerprint | `")
                .append(hex(proof.getProducerKeyFingerprint()))
                .append("` |\n");
        sb.append("| Payload size | ")
                .append(proof.getEventPayload().size())
                .append(" bytes |\n\n");
        sb.append("## Merkle inclusion\n\n");
        sb.append("| Field | Value |\n|---|---|\n");
        sb.append("| Leaf index | ").append(proof.getLeafIndex()).append(" |\n");
        sb.append("| Total leaves in segment | ").append(proof.getTotalLeaves()).append(" |\n");
        sb.append("| Chain root | `").append(hex(proof.getChainRoot())).append("` |\n");
        sb.append("| Path length | ").append(proof.getMerklePath().size()).append(" bytes |\n\n");
        sb.append("## Spotlight envelope\n\n");
        sb.append("```\n").append(MARKDOWN_BEGIN).append("\n");
        sb.append(new String(toJsonEnvelope(proof), StandardCharsets.UTF_8));
        sb.append("\n").append(MARKDOWN_END).append("\n```\n\n");
        sb.append("Verify offline with `carvetrace verify <file>`.\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] renderHtml(SpotlightProof proof) {
        StringBuilder sb = new StringBuilder(4096);
        sb.append("<!DOCTYPE html>\n<html lang=\"en\" xmlns=\"http://www.w3.org/1999/xhtml\">\n");
        sb.append("<head>\n<meta charset=\"utf-8\"/>\n");
        sb.append("<title>CarveTrace Spotlight Proof — ")
                .append(escape(proof.getTxId()))
                .append("</title>\n");
        sb.append(
                "<style>\nbody { font-family: Georgia, serif; font-size: 11pt;"
                        + " max-width: 720px; margin: 24pt auto; padding: 0 16pt; }\n"
                        + "h1 { font-size: 18pt; font-weight: normal; }\n"
                        + "h2 { font-size: 13pt; border-bottom: 1px solid #1a1a1a; padding-bottom: 2pt; }\n"
                        + "table { border-collapse: collapse; width: 100%; margin: 8pt 0; }\n"
                        + "td, th { padding: 4pt 8pt; border: 1px solid #c0c0c0; text-align: left; }\n"
                        + "th { background: #f3f3f3; }\n"
                        + ".hash { font-family: Menlo, Consolas, monospace; font-size: 9pt;"
                        + " word-break: break-all; }\n"
                        + "</style>\n");
        // Embedded spotlight envelope.
        sb.append("<script type=\"").append(MIME_TYPE).append("\" id=\"carvetrace-spotlight\">\n");
        sb.append(new String(toJsonEnvelope(proof), StandardCharsets.UTF_8));
        sb.append("\n</script>\n</head>\n<body>\n");
        sb.append("<h1>CarveTrace Spotlight Proof</h1>\n");
        sb.append("<p><strong>Transaction:</strong> ")
                .append(escape(proof.getTxId()))
                .append("</p>\n");
        sb.append("<h2>Event</h2>\n<table>\n");
        sb.append(row("HLC", String.valueOf(proof.getEventHlc())));
        sb.append(
                row("Event hash", "<span class=\"hash\">" + hex(proof.getEventHash()) + "</span>"));
        sb.append(
                row(
                        "Parent hash",
                        "<span class=\"hash\">" + hex(proof.getParentHash()) + "</span>"));
        sb.append(
                row(
                        "Producer fingerprint",
                        "<span class=\"hash\">"
                                + hex(proof.getProducerKeyFingerprint())
                                + "</span>"));
        sb.append(row("Payload size", proof.getEventPayload().size() + " bytes"));
        sb.append("</table>\n");
        sb.append("<h2>Merkle inclusion</h2>\n<table>\n");
        sb.append(row("Leaf index", String.valueOf(proof.getLeafIndex())));
        sb.append(row("Total leaves", String.valueOf(proof.getTotalLeaves())));
        sb.append(
                row("Chain root", "<span class=\"hash\">" + hex(proof.getChainRoot()) + "</span>"));
        sb.append(row("Path length", proof.getMerklePath().size() + " bytes"));
        sb.append("</table>\n");
        sb.append(
                "<p style=\"font-size:9pt;color:#555;margin-top:24pt;\">"
                        + "Spotlight envelope embedded in the document head. Verify offline with"
                        + " <code>carvetrace verify &lt;file&gt;</code>.</p>\n");
        sb.append("</body>\n</html>\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] renderPdf(SpotlightProof proof) {
        try {
            String html = new String(renderHtml(proof), StandardCharsets.UTF_8);
            ByteArrayOutputStream htmlPdfOut = new ByteArrayOutputStream();
            PdfRendererBuilder builder = new PdfRendererBuilder();
            builder.useFastMode();
            builder.withHtmlContent(html, "https://verify.carvetrace.com/");
            builder.toStream(htmlPdfOut);
            builder.run();

            try (PDDocument doc = PDDocument.load(htmlPdfOut.toByteArray())) {
                pinDocumentInfo(doc, proof);
                attachSpotlight(doc, proof);
                pinDocumentId(doc, proof);
                ByteArrayOutputStream finalOut = new ByteArrayOutputStream();
                doc.save(finalOut);
                return finalOut.toByteArray();
            }
        } catch (IOException e) {
            throw new IllegalStateException("PDF spotlight rendering failed: " + e.getMessage(), e);
        }
    }

    private static void pinDocumentInfo(PDDocument doc, SpotlightProof proof) {
        PDDocumentInformation info = new PDDocumentInformation();
        Calendar cal = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        cal.setTimeInMillis(proof.getGeneratedAtHlc());
        info.setTitle("CarveTrace Spotlight Proof — " + proof.getTxId());
        info.setProducer("CarveTrace v0.1.1 (carvetrace-prove-event)");
        info.setCreator("carvetrace-prove-event");
        info.setSubject("Single-event spotlight proof for tx " + proof.getTxId());
        info.setCreationDate(cal);
        info.setModificationDate(cal);
        info.setKeywords("carvetrace,spotlight,prove-event,merkle");
        doc.setDocumentInformation(info);
        if (doc.getDocumentCatalog().getMetadata() != null) {
            doc.getDocumentCatalog().setMetadata((PDMetadata) null);
        }
    }

    private static void pinDocumentId(PDDocument doc, SpotlightProof proof) {
        COSArray id = new COSArray();
        // Use chain_root as a stable per-spotlight identifier.
        byte[] root = proof.getChainRoot().toByteArray();
        COSString half = new COSString(root);
        id.add(half);
        id.add(half);
        doc.getDocument().getTrailer().setItem(COSName.ID, id);
    }

    private static void attachSpotlight(PDDocument doc, SpotlightProof proof) throws IOException {
        byte[] envelope = toJsonEnvelope(proof);
        PDEmbeddedFile embedded = new PDEmbeddedFile(doc, new ByteArrayInputStream(envelope));
        embedded.setSubtype(MIME_TYPE);
        embedded.setSize(envelope.length);
        Calendar cal = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        cal.setTimeInMillis(proof.getGeneratedAtHlc());
        embedded.setCreationDate(cal);
        embedded.setModDate(cal);

        PDComplexFileSpecification spec = new PDComplexFileSpecification();
        spec.setFile(PDF_ATTACHMENT_NAME);
        spec.setEmbeddedFile(embedded);

        Map<String, PDComplexFileSpecification> embeds = new HashMap<>();
        embeds.put(PDF_ATTACHMENT_NAME, spec);
        PDEmbeddedFilesNameTreeNode tree = new PDEmbeddedFilesNameTreeNode();
        tree.setNames(embeds);

        PDDocumentCatalog catalog = doc.getDocumentCatalog();
        PDDocumentNameDictionary names = catalog.getNames();
        if (names == null) names = new PDDocumentNameDictionary(catalog);
        names.setEmbeddedFiles(tree);
        catalog.setNames(names);
    }

    /** Auto-detect + parse a SpotlightProof from any of the 4 rendered formats. */
    public static SpotlightProof parse(byte[] bytes) throws IOException {
        if (bytes == null || bytes.length < 4) {
            throw new IOException("file too short to detect format");
        }
        // PDF
        if (bytes[0] == '%' && bytes[1] == 'P' && bytes[2] == 'D' && bytes[3] == 'F') {
            try (PDDocument doc = PDDocument.load(bytes)) {
                PDDocumentNameDictionary names = doc.getDocumentCatalog().getNames();
                if (names == null || names.getEmbeddedFiles() == null) {
                    throw new IOException("PDF carries no spotlight attachment");
                }
                PDComplexFileSpecification spec =
                        names.getEmbeddedFiles().getNames().get(PDF_ATTACHMENT_NAME);
                if (spec == null) throw new IOException("PDF lacks " + PDF_ATTACHMENT_NAME);
                try (var in = spec.getEmbeddedFile().createInputStream()) {
                    return parseEnvelope(in.readAllBytes());
                }
            }
        }
        String s = new String(bytes, StandardCharsets.UTF_8);
        // HTML
        if (s.contains(MIME_TYPE)) {
            int idx = s.indexOf(MIME_TYPE);
            int openEnd = s.indexOf('>', idx);
            int close = s.indexOf("</script>", openEnd);
            if (openEnd < 0 || close < 0) throw new IOException("malformed spotlight script tag");
            return parseEnvelope(
                    s.substring(openEnd + 1, close).trim().getBytes(StandardCharsets.UTF_8));
        }
        // Markdown
        if (s.contains(MARKDOWN_BEGIN)) {
            int begin = s.indexOf(MARKDOWN_BEGIN);
            int end = s.indexOf(MARKDOWN_END);
            if (begin < 0 || end < 0) throw new IOException("malformed spotlight markdown block");
            return parseEnvelope(
                    s.substring(begin + MARKDOWN_BEGIN.length(), end)
                            .trim()
                            .getBytes(StandardCharsets.UTF_8));
        }
        // JSON envelope
        if (s.trim().startsWith("{")) return parseEnvelope(bytes);
        throw new IOException(
                "could not detect spotlight format ; expected HTML / PDF / MD / JSON");
    }

    private static SpotlightProof parseEnvelope(byte[] envelopeBytes) throws IOException {
        String json = new String(envelopeBytes, StandardCharsets.UTF_8);
        // The envelope shape is {"schema":"...","spotlight":{...}}. Find the spotlight value.
        String key = "\"spotlight\":";
        int idx = json.indexOf(key);
        if (idx < 0) throw new IOException("spotlight envelope missing 'spotlight' field");
        // Extract the JSON object after the key (find matching braces).
        int start = idx + key.length();
        while (start < json.length() && Character.isWhitespace(json.charAt(start))) start++;
        if (start >= json.length() || json.charAt(start) != '{') {
            throw new IOException("malformed spotlight envelope");
        }
        int depth = 0;
        int end = start;
        while (end < json.length()) {
            char c = json.charAt(end);
            if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) {
                    end++;
                    break;
                }
            }
            end++;
        }
        String inner = json.substring(start, end);
        SpotlightProof.Builder b = SpotlightProof.newBuilder();
        JsonFormat.parser().ignoringUnknownFields().merge(inner, b);
        return b.build();
    }

    private static String row(String k, String v) {
        return "<tr><th>" + k + "</th><td>" + v + "</td></tr>\n";
    }

    private static String hex(ByteString b) {
        return HexFormat.of().formatHex(b.toByteArray());
    }

    private static String escape(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
