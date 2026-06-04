/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentCatalog;
import org.apache.pdfbox.pdmodel.PDDocumentNameDictionary;
import org.apache.pdfbox.pdmodel.PDEmbeddedFilesNameTreeNode;
import org.apache.pdfbox.pdmodel.common.filespecification.PDComplexFileSpecification;
import org.apache.pdfbox.pdmodel.common.filespecification.PDEmbeddedFile;

/**
 * Auto-detects the format of a rendered CarveTrace AI decision audit-trail supplement (HTML / PDF /
 * Markdown / JSON) and extracts the embedded {@link RenderedAiDecisionAuditReport}. Mirrors {@code
 * RenderedTamperReportParser} on the tamper side.
 */
public final class RenderedAiDecisionAuditReportParser {

    public enum Format {
        HTML,
        PDF,
        MARKDOWN,
        JSON,
        UNKNOWN
    }

    private RenderedAiDecisionAuditReportParser() {}

    public static Format detectFormat(byte[] bytes) {
        if (bytes == null || bytes.length < 4) return Format.UNKNOWN;
        if (bytes[0] == '%' && bytes[1] == 'P' && bytes[2] == 'D' && bytes[3] == 'F') {
            return Format.PDF;
        }
        String head =
                new String(bytes, 0, Math.min(bytes.length, 4096), StandardCharsets.UTF_8)
                        .trim()
                        .toLowerCase();
        if (head.startsWith("<!doctype html") || head.startsWith("<html")) return Format.HTML;
        if (head.contains("[carvetrace-annex-iv-attestation-begin")) return Format.MARKDOWN;
        if (head.startsWith("# ")) return Format.MARKDOWN;
        if (head.startsWith("{")) return Format.JSON;
        return Format.UNKNOWN;
    }

    public static RenderedAiDecisionAuditReport parse(byte[] bytes) {
        Format f = detectFormat(bytes);
        try {
            return switch (f) {
                case HTML -> parseHtml(bytes);
                case PDF -> parsePdf(bytes);
                case MARKDOWN -> parseMarkdown(bytes);
                case JSON -> parseJson(bytes);
                case UNKNOWN ->
                        throw new AiDecisionAuditParseException(
                                "could not detect AI decision audit-trail supplement format ; expected HTML / PDF"
                                        + " / Markdown / JSON with embedded CarveTrace"
                                        + " decision-audit attestation");
            };
        } catch (AiDecisionAuditParseException e) {
            throw e;
        } catch (Exception e) {
            throw new AiDecisionAuditParseException(
                    "failed to parse AI decision audit-trail supplement (format="
                            + f
                            + "): "
                            + e.getMessage(),
                    e);
        }
    }

    private static RenderedAiDecisionAuditReport parseHtml(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        String marker = "type=\"" + AiDecisionAuditHtmlRenderer.MIME_TYPE + "\"";
        int idx = s.indexOf(marker);
        if (idx < 0) {
            throw new AiDecisionAuditParseException(
                    "HTML does not carry an embedded CarveTrace audit-trail attestation script tag");
        }
        int openEnd = s.indexOf('>', idx);
        int close = s.indexOf("</script>", openEnd);
        if (openEnd < 0 || close < 0) {
            throw new AiDecisionAuditParseException("malformed audit-trail attestation script tag");
        }
        String b64 = s.substring(openEnd + 1, close).trim();
        return decodeSupplement(b64);
    }

    private static RenderedAiDecisionAuditReport parsePdf(byte[] bytes) throws IOException {
        try (PDDocument doc = PDDocument.load(bytes)) {
            PDDocumentCatalog catalog = doc.getDocumentCatalog();
            PDDocumentNameDictionary names = catalog.getNames();
            if (names == null) {
                throw new AiDecisionAuditParseException(
                        "PDF has no name dictionary — no embedded files");
            }
            PDEmbeddedFilesNameTreeNode tree = names.getEmbeddedFiles();
            if (tree == null) {
                throw new AiDecisionAuditParseException("PDF has no embedded files");
            }
            PDComplexFileSpecification spec = null;
            if (tree.getNames() != null) {
                spec = tree.getNames().get(AiDecisionAuditHtmlRenderer.PDF_ATTACHMENT_NAME);
            }
            if (spec == null) {
                throw new AiDecisionAuditParseException(
                        "PDF embedded file '"
                                + AiDecisionAuditHtmlRenderer.PDF_ATTACHMENT_NAME
                                + "' not found");
            }
            PDEmbeddedFile ef = spec.getEmbeddedFile();
            byte[] supplementBytes;
            try (var in = ef.createInputStream()) {
                supplementBytes = in.readAllBytes();
            }
            try {
                return new RenderedAiDecisionAuditReport(
                        AiDecisionAuditReport.parseFrom(supplementBytes));
            } catch (com.google.protobuf.InvalidProtocolBufferException e) {
                throw new AiDecisionAuditParseException(
                        "PDF embedded supplement bytes are not a valid"
                                + " AiDecisionAuditReport: "
                                + e.getMessage(),
                        e);
            }
        }
    }

    private static RenderedAiDecisionAuditReport parseMarkdown(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        int begin = s.indexOf(AiDecisionAuditMarkdownRenderer.ATTESTATION_BEGIN);
        int end = s.indexOf(AiDecisionAuditMarkdownRenderer.ATTESTATION_END);
        if (begin < 0 || end < 0 || end <= begin) {
            throw new AiDecisionAuditParseException(
                    "Markdown does not carry the"
                            + " [CARVETRACE-ANNEX-IV-ATTESTATION-BEGIN/END] block");
        }
        String b64 =
                s.substring(begin + AiDecisionAuditMarkdownRenderer.ATTESTATION_BEGIN.length(), end)
                        .trim();
        return decodeSupplement(b64);
    }

    private static RenderedAiDecisionAuditReport parseJson(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        String key = "\"" + AiDecisionAuditJsonRenderer.ATTESTATION_KEY + "\":";
        int idx = s.indexOf(key);
        if (idx < 0) {
            throw new AiDecisionAuditParseException(
                    "JSON does not carry the "
                            + AiDecisionAuditJsonRenderer.ATTESTATION_KEY
                            + " field");
        }
        int q = s.indexOf('"', idx + key.length());
        if (q < 0) {
            throw new AiDecisionAuditParseException(
                    "malformed AI decision audit-trail supplement JSON near attestation");
        }
        int close = s.indexOf('"', q + 1);
        if (close < 0) {
            throw new AiDecisionAuditParseException(
                    "unterminated AI decision audit-trail supplement attestation b64");
        }
        String b64 = s.substring(q + 1, close);
        return decodeSupplement(b64);
    }

    private static RenderedAiDecisionAuditReport decodeSupplement(String b64) {
        try {
            byte[] proto = Base64.getDecoder().decode(b64);
            return new RenderedAiDecisionAuditReport(AiDecisionAuditReport.parseFrom(proto));
        } catch (IllegalArgumentException e) {
            throw new AiDecisionAuditParseException(
                    "embedded audit-trail attestation is not valid base64: " + e.getMessage(), e);
        } catch (com.google.protobuf.InvalidProtocolBufferException e) {
            throw new AiDecisionAuditParseException(
                    "embedded audit-trail attestation bytes are not a valid"
                            + " AiDecisionAuditReport: "
                            + e.getMessage(),
                    e);
        }
    }
}
