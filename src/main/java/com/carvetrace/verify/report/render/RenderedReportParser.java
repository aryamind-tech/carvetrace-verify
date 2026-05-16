/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

import com.google.protobuf.InvalidProtocolBufferException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentCatalog;
import org.apache.pdfbox.pdmodel.PDDocumentNameDictionary;
import org.apache.pdfbox.pdmodel.PDEmbeddedFilesNameTreeNode;
import org.apache.pdfbox.pdmodel.common.filespecification.PDComplexFileSpecification;
import org.apache.pdfbox.pdmodel.common.filespecification.PDEmbeddedFile;

/**
 * Auto-detects the format of a rendered CarveTrace report (HTML / PDF / Markdown / JSON) and
 * extracts the embedded {@link RenderedReport}. Used by Phase 6.1's unified {@code carvetrace
 * verify} command to validate any artefact.
 */
public final class RenderedReportParser {

    public enum Format {
        HTML,
        PDF,
        MARKDOWN,
        JSON,
        UNKNOWN
    }

    private RenderedReportParser() {}

    public static Format detectFormat(byte[] bytes) {
        if (bytes == null || bytes.length < 4) return Format.UNKNOWN;
        // PDF magic
        if (bytes[0] == '%' && bytes[1] == 'P' && bytes[2] == 'D' && bytes[3] == 'F') {
            return Format.PDF;
        }
        String head =
                new String(bytes, 0, Math.min(bytes.length, 256), StandardCharsets.UTF_8)
                        .trim()
                        .toLowerCase();
        if (head.startsWith("<!doctype html") || head.startsWith("<html")) return Format.HTML;
        if (head.startsWith("# ") || head.contains("# carvetrace")) return Format.MARKDOWN;
        if (head.startsWith("{")) return Format.JSON;
        return Format.UNKNOWN;
    }

    public static RenderedReport parse(byte[] bytes) throws IOException {
        Format f = detectFormat(bytes);
        return switch (f) {
            case HTML -> parseHtml(bytes);
            case PDF -> parsePdf(bytes);
            case MARKDOWN -> parseMarkdown(bytes);
            case JSON -> parseJson(bytes);
            case UNKNOWN ->
                    throw new IOException(
                            "could not detect file format ; expected HTML / PDF / Markdown / JSON with"
                                    + " embedded CarveTrace attestation");
        };
    }

    private static RenderedReport parseHtml(byte[] bytes) throws IOException {
        String s = new String(bytes, StandardCharsets.UTF_8);
        String marker = "type=\"" + AttestationEnvelope.MIME_TYPE + "\"";
        int idx = s.indexOf(marker);
        if (idx < 0) {
            throw new IOException(
                    "HTML does not carry an embedded CarveTrace attestation script tag");
        }
        int openEnd = s.indexOf('>', idx);
        int close = s.indexOf("</script>", openEnd);
        if (openEnd < 0 || close < 0) throw new IOException("malformed attestation script tag");
        String json = s.substring(openEnd + 1, close).trim();
        return AttestationEnvelope.fromJson(json.getBytes(StandardCharsets.UTF_8));
    }

    private static RenderedReport parsePdf(byte[] bytes) throws IOException {
        try (PDDocument doc = PDDocument.load(bytes)) {
            PDDocumentCatalog catalog = doc.getDocumentCatalog();
            PDDocumentNameDictionary names = catalog.getNames();
            if (names == null) {
                throw new IOException("PDF has no name dictionary — no embedded files");
            }
            PDEmbeddedFilesNameTreeNode tree = names.getEmbeddedFiles();
            if (tree == null) {
                throw new IOException("PDF has no embedded files");
            }
            PDComplexFileSpecification spec = null;
            if (tree.getNames() != null) {
                spec = tree.getNames().get(AttestationEnvelope.PDF_ATTACHMENT_NAME);
            }
            if (spec == null) {
                throw new IOException(
                        "PDF embedded file '"
                                + AttestationEnvelope.PDF_ATTACHMENT_NAME
                                + "' not found");
            }
            PDEmbeddedFile ef = spec.getEmbeddedFile();
            byte[] envelope;
            try (var in = ef.createInputStream()) {
                envelope = in.readAllBytes();
            }
            return AttestationEnvelope.fromJson(envelope);
        }
    }

    private static RenderedReport parseMarkdown(byte[] bytes)
            throws InvalidProtocolBufferException {
        String s = new String(bytes, StandardCharsets.UTF_8);
        int begin = s.indexOf(MarkdownReportRenderer.ATTESTATION_BEGIN);
        int end = s.indexOf(MarkdownReportRenderer.ATTESTATION_END);
        if (begin < 0 || end < 0 || end <= begin) {
            throw new IllegalArgumentException(
                    "Markdown does not carry the [CARVETRACE-ATTESTATION-BEGIN/END] block");
        }
        String json =
                s.substring(begin + MarkdownReportRenderer.ATTESTATION_BEGIN.length(), end).trim();
        return AttestationEnvelope.fromJson(json.getBytes(StandardCharsets.UTF_8));
    }

    private static RenderedReport parseJson(byte[] bytes) throws InvalidProtocolBufferException {
        // Locate the _attestation_envelope_b64 field — base64-decoded gives the canonical envelope.
        String s = new String(bytes, StandardCharsets.UTF_8);
        String key = "\"_attestation_envelope_b64\":\"";
        int idx = s.indexOf(key);
        if (idx < 0) {
            throw new IllegalArgumentException(
                    "JSON does not carry the _attestation_envelope_b64 field");
        }
        int start = idx + key.length();
        int close = s.indexOf('"', start);
        String b64 = s.substring(start, close);
        byte[] envelope = java.util.Base64.getDecoder().decode(b64);
        return AttestationEnvelope.fromJson(envelope);
    }
}
