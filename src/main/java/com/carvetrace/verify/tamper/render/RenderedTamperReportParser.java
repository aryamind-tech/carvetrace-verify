/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper.render;

import com.carvetrace.protocol.tamper.proto.TamperReport;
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
 * Auto-detects the format of a rendered CarveTrace tamper-report (HTML / PDF / Markdown / JSON) and
 * extracts the embedded {@link RenderedTamperReport}. Mirrors {@code RenderedReportParser} on the
 * canonical-report side.
 */
public final class RenderedTamperReportParser {

    public enum Format {
        HTML,
        PDF,
        MARKDOWN,
        JSON,
        UNKNOWN
    }

    private RenderedTamperReportParser() {}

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
        // Markdown probe — look for the explicit attestation delimiter (lower-cased above).
        if (head.contains("[carvetrace-tamper-attestation-begin")) return Format.MARKDOWN;
        if (head.startsWith("# ")) return Format.MARKDOWN;
        if (head.startsWith("{")) return Format.JSON;
        return Format.UNKNOWN;
    }

    public static RenderedTamperReport parse(byte[] bytes) {
        Format f = detectFormat(bytes);
        try {
            return switch (f) {
                case HTML -> parseHtml(bytes);
                case PDF -> parsePdf(bytes);
                case MARKDOWN -> parseMarkdown(bytes);
                case JSON -> parseJson(bytes);
                case UNKNOWN ->
                        throw new TamperReportParseException(
                                "could not detect tamper-report format ; expected HTML / PDF /"
                                        + " Markdown / JSON with embedded CarveTrace tamper"
                                        + " attestation");
            };
        } catch (TamperReportParseException e) {
            throw e;
        } catch (Exception e) {
            throw new TamperReportParseException(
                    "failed to parse tamper-report (format=" + f + "): " + e.getMessage(), e);
        }
    }

    private static RenderedTamperReport parseHtml(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        String marker = "type=\"" + TamperReportHtmlRenderer.MIME_TYPE + "\"";
        int idx = s.indexOf(marker);
        if (idx < 0) {
            throw new TamperReportParseException(
                    "HTML does not carry an embedded CarveTrace tamper attestation script tag");
        }
        int openEnd = s.indexOf('>', idx);
        int close = s.indexOf("</script>", openEnd);
        if (openEnd < 0 || close < 0) {
            throw new TamperReportParseException("malformed tamper attestation script tag");
        }
        String b64 = s.substring(openEnd + 1, close).trim();
        return decodeReport(b64);
    }

    private static RenderedTamperReport parsePdf(byte[] bytes) throws IOException {
        try (PDDocument doc = PDDocument.load(bytes)) {
            PDDocumentCatalog catalog = doc.getDocumentCatalog();
            PDDocumentNameDictionary names = catalog.getNames();
            if (names == null) {
                throw new TamperReportParseException(
                        "PDF has no name dictionary — no embedded files");
            }
            PDEmbeddedFilesNameTreeNode tree = names.getEmbeddedFiles();
            if (tree == null) {
                throw new TamperReportParseException("PDF has no embedded files");
            }
            PDComplexFileSpecification spec = null;
            if (tree.getNames() != null) {
                spec = tree.getNames().get(TamperReportHtmlRenderer.PDF_ATTACHMENT_NAME);
            }
            if (spec == null) {
                throw new TamperReportParseException(
                        "PDF embedded file '"
                                + TamperReportHtmlRenderer.PDF_ATTACHMENT_NAME
                                + "' not found");
            }
            PDEmbeddedFile ef = spec.getEmbeddedFile();
            byte[] reportBytes;
            try (var in = ef.createInputStream()) {
                reportBytes = in.readAllBytes();
            }
            return new RenderedTamperReport(TamperReport.parseFrom(reportBytes));
        }
    }

    private static RenderedTamperReport parseMarkdown(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        int begin = s.indexOf(TamperReportMarkdownRenderer.ATTESTATION_BEGIN);
        int end = s.indexOf(TamperReportMarkdownRenderer.ATTESTATION_END);
        if (begin < 0 || end < 0 || end <= begin) {
            throw new TamperReportParseException(
                    "Markdown does not carry the [CARVETRACE-TAMPER-ATTESTATION-BEGIN/END] block");
        }
        String b64 =
                s.substring(begin + TamperReportMarkdownRenderer.ATTESTATION_BEGIN.length(), end)
                        .trim();
        return decodeReport(b64);
    }

    private static RenderedTamperReport parseJson(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        String key = "\"" + TamperReportJsonRenderer.ATTESTATION_KEY + "\":";
        int idx = s.indexOf(key);
        if (idx < 0) {
            throw new TamperReportParseException(
                    "JSON does not carry the "
                            + TamperReportJsonRenderer.ATTESTATION_KEY
                            + " field");
        }
        int q = s.indexOf('"', idx + key.length());
        if (q < 0) throw new TamperReportParseException("malformed tamper JSON near attestation");
        int close = s.indexOf('"', q + 1);
        if (close < 0) throw new TamperReportParseException("unterminated tamper attestation b64");
        String b64 = s.substring(q + 1, close);
        return decodeReport(b64);
    }

    private static RenderedTamperReport decodeReport(String b64) {
        try {
            byte[] proto = Base64.getDecoder().decode(b64);
            return new RenderedTamperReport(TamperReport.parseFrom(proto));
        } catch (IllegalArgumentException e) {
            throw new TamperReportParseException(
                    "embedded tamper attestation is not valid base64: " + e.getMessage(), e);
        } catch (com.google.protobuf.InvalidProtocolBufferException e) {
            throw new TamperReportParseException(
                    "embedded tamper attestation bytes are not a valid TamperReport: "
                            + e.getMessage(),
                    e);
        }
    }
}
