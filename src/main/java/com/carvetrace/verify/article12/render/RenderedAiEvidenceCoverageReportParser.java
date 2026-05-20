/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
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
 * Auto-detects the format of a rendered AI Evidence Coverage Report (HTML / PDF / Markdown / JSON)
 * and extracts the embedded {@link RenderedAiEvidenceCoverageReport}. Mirrors {@code
 * RenderedAiDecisionAuditReportParser}.
 */
public final class RenderedAiEvidenceCoverageReportParser {

    public enum Format {
        HTML,
        PDF,
        MARKDOWN,
        JSON,
        UNKNOWN
    }

    private RenderedAiEvidenceCoverageReportParser() {}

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
        if (head.contains("[carvetrace-ai-evidence-coverage-attestation-begin")) {
            return Format.MARKDOWN;
        }
        if (head.startsWith("# ")) return Format.MARKDOWN;
        if (head.startsWith("{")) return Format.JSON;
        return Format.UNKNOWN;
    }

    public static RenderedAiEvidenceCoverageReport parse(byte[] bytes) {
        Format f = detectFormat(bytes);
        try {
            return switch (f) {
                case HTML -> parseHtml(bytes);
                case PDF -> parsePdf(bytes);
                case MARKDOWN -> parseMarkdown(bytes);
                case JSON -> parseJson(bytes);
                case UNKNOWN ->
                        throw new AiEvidenceCoverageParseException(
                                "could not detect AI Evidence Coverage report format ; expected"
                                        + " HTML / PDF / Markdown / JSON with embedded CarveTrace"
                                        + " AI Evidence Coverage attestation");
            };
        } catch (AiEvidenceCoverageParseException e) {
            throw e;
        } catch (Exception e) {
            throw new AiEvidenceCoverageParseException(
                    "failed to parse AI Evidence Coverage report (format="
                            + f
                            + "): "
                            + e.getMessage(),
                    e);
        }
    }

    private static RenderedAiEvidenceCoverageReport parseHtml(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        String marker = "type=\"" + AiEvidenceCoverageHtmlRenderer.MIME_TYPE + "\"";
        int idx = s.indexOf(marker);
        if (idx < 0) {
            throw new AiEvidenceCoverageParseException(
                    "HTML does not carry an embedded CarveTrace AI Evidence Coverage attestation"
                            + " script tag");
        }
        int openEnd = s.indexOf('>', idx);
        int close = s.indexOf("</script>", openEnd);
        if (openEnd < 0 || close < 0) {
            throw new AiEvidenceCoverageParseException(
                    "malformed AI Evidence Coverage attestation script tag");
        }
        String b64 = s.substring(openEnd + 1, close).trim();
        return decodeReport(b64);
    }

    private static RenderedAiEvidenceCoverageReport parsePdf(byte[] bytes) throws IOException {
        try (PDDocument doc = PDDocument.load(bytes)) {
            PDDocumentCatalog catalog = doc.getDocumentCatalog();
            PDDocumentNameDictionary names = catalog.getNames();
            if (names == null) {
                throw new AiEvidenceCoverageParseException(
                        "PDF has no name dictionary — no embedded files");
            }
            PDEmbeddedFilesNameTreeNode tree = names.getEmbeddedFiles();
            if (tree == null) {
                throw new AiEvidenceCoverageParseException("PDF has no embedded files");
            }
            PDComplexFileSpecification spec = null;
            if (tree.getNames() != null) {
                spec = tree.getNames().get(AiEvidenceCoverageHtmlRenderer.PDF_ATTACHMENT_NAME);
            }
            if (spec == null) {
                throw new AiEvidenceCoverageParseException(
                        "PDF embedded file '"
                                + AiEvidenceCoverageHtmlRenderer.PDF_ATTACHMENT_NAME
                                + "' not found");
            }
            PDEmbeddedFile ef = spec.getEmbeddedFile();
            byte[] reportBytes;
            try (var in = ef.createInputStream()) {
                reportBytes = in.readAllBytes();
            }
            try {
                return new RenderedAiEvidenceCoverageReport(
                        AiEvidenceCoverageReport.parseFrom(reportBytes));
            } catch (com.google.protobuf.InvalidProtocolBufferException e) {
                throw new AiEvidenceCoverageParseException(
                        "PDF embedded report bytes are not a valid"
                                + " AiEvidenceCoverageReport: "
                                + e.getMessage(),
                        e);
            }
        }
    }

    private static RenderedAiEvidenceCoverageReport parseMarkdown(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        int begin = s.indexOf(AiEvidenceCoverageMarkdownRenderer.ATTESTATION_BEGIN);
        int end = s.indexOf(AiEvidenceCoverageMarkdownRenderer.ATTESTATION_END);
        if (begin < 0 || end < 0 || end <= begin) {
            throw new AiEvidenceCoverageParseException(
                    "Markdown does not carry the"
                            + " [CARVETRACE-AI-EVIDENCE-COVERAGE-ATTESTATION-BEGIN/END] block");
        }
        String b64 =
                s.substring(
                                begin
                                        + AiEvidenceCoverageMarkdownRenderer.ATTESTATION_BEGIN
                                                .length(),
                                end)
                        .trim();
        return decodeReport(b64);
    }

    private static RenderedAiEvidenceCoverageReport parseJson(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        String key = "\"" + AiEvidenceCoverageJsonRenderer.ATTESTATION_KEY + "\":";
        int idx = s.indexOf(key);
        if (idx < 0) {
            throw new AiEvidenceCoverageParseException(
                    "JSON does not carry the "
                            + AiEvidenceCoverageJsonRenderer.ATTESTATION_KEY
                            + " field");
        }
        int q = s.indexOf('"', idx + key.length());
        if (q < 0) {
            throw new AiEvidenceCoverageParseException(
                    "malformed AI Evidence Coverage report JSON near attestation");
        }
        int close = s.indexOf('"', q + 1);
        if (close < 0) {
            throw new AiEvidenceCoverageParseException(
                    "unterminated AI Evidence Coverage report attestation b64");
        }
        String b64 = s.substring(q + 1, close);
        return decodeReport(b64);
    }

    private static RenderedAiEvidenceCoverageReport decodeReport(String b64) {
        try {
            byte[] proto = Base64.getDecoder().decode(b64);
            return new RenderedAiEvidenceCoverageReport(AiEvidenceCoverageReport.parseFrom(proto));
        } catch (IllegalArgumentException e) {
            throw new AiEvidenceCoverageParseException(
                    "embedded AI Evidence Coverage attestation is not valid base64: "
                            + e.getMessage(),
                    e);
        } catch (com.google.protobuf.InvalidProtocolBufferException e) {
            throw new AiEvidenceCoverageParseException(
                    "embedded AI Evidence Coverage attestation bytes are not a valid"
                            + " AiEvidenceCoverageReport: "
                            + e.getMessage(),
                    e);
        }
    }
}
