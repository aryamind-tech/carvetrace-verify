/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import com.carvetrace.protocol.annex_iv.proto.AnnexIvAuditTrailSupplement;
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
 * Auto-detects the format of a rendered CarveTrace Annex IV supplement (HTML / PDF / Markdown /
 * JSON) and extracts the embedded {@link RenderedAnnexIvSupplement}. Mirrors {@code
 * RenderedTamperReportParser} on the tamper side.
 */
public final class RenderedAnnexIvSupplementParser {

    public enum Format {
        HTML,
        PDF,
        MARKDOWN,
        JSON,
        UNKNOWN
    }

    private RenderedAnnexIvSupplementParser() {}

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

    public static RenderedAnnexIvSupplement parse(byte[] bytes) {
        Format f = detectFormat(bytes);
        try {
            return switch (f) {
                case HTML -> parseHtml(bytes);
                case PDF -> parsePdf(bytes);
                case MARKDOWN -> parseMarkdown(bytes);
                case JSON -> parseJson(bytes);
                case UNKNOWN ->
                        throw new AnnexIvSupplementParseException(
                                "could not detect Annex IV supplement format ; expected HTML / PDF"
                                        + " / Markdown / JSON with embedded CarveTrace Annex IV"
                                        + " attestation");
            };
        } catch (AnnexIvSupplementParseException e) {
            throw e;
        } catch (Exception e) {
            throw new AnnexIvSupplementParseException(
                    "failed to parse Annex IV supplement (format=" + f + "): " + e.getMessage(), e);
        }
    }

    private static RenderedAnnexIvSupplement parseHtml(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        String marker = "type=\"" + AnnexIvSupplementHtmlRenderer.MIME_TYPE + "\"";
        int idx = s.indexOf(marker);
        if (idx < 0) {
            throw new AnnexIvSupplementParseException(
                    "HTML does not carry an embedded CarveTrace Annex IV attestation script tag");
        }
        int openEnd = s.indexOf('>', idx);
        int close = s.indexOf("</script>", openEnd);
        if (openEnd < 0 || close < 0) {
            throw new AnnexIvSupplementParseException("malformed Annex IV attestation script tag");
        }
        String b64 = s.substring(openEnd + 1, close).trim();
        return decodeSupplement(b64);
    }

    private static RenderedAnnexIvSupplement parsePdf(byte[] bytes) throws IOException {
        try (PDDocument doc = PDDocument.load(bytes)) {
            PDDocumentCatalog catalog = doc.getDocumentCatalog();
            PDDocumentNameDictionary names = catalog.getNames();
            if (names == null) {
                throw new AnnexIvSupplementParseException(
                        "PDF has no name dictionary — no embedded files");
            }
            PDEmbeddedFilesNameTreeNode tree = names.getEmbeddedFiles();
            if (tree == null) {
                throw new AnnexIvSupplementParseException("PDF has no embedded files");
            }
            PDComplexFileSpecification spec = null;
            if (tree.getNames() != null) {
                spec = tree.getNames().get(AnnexIvSupplementHtmlRenderer.PDF_ATTACHMENT_NAME);
            }
            if (spec == null) {
                throw new AnnexIvSupplementParseException(
                        "PDF embedded file '"
                                + AnnexIvSupplementHtmlRenderer.PDF_ATTACHMENT_NAME
                                + "' not found");
            }
            PDEmbeddedFile ef = spec.getEmbeddedFile();
            byte[] supplementBytes;
            try (var in = ef.createInputStream()) {
                supplementBytes = in.readAllBytes();
            }
            try {
                return new RenderedAnnexIvSupplement(
                        AnnexIvAuditTrailSupplement.parseFrom(supplementBytes));
            } catch (com.google.protobuf.InvalidProtocolBufferException e) {
                throw new AnnexIvSupplementParseException(
                        "PDF embedded supplement bytes are not a valid"
                                + " AnnexIvAuditTrailSupplement: "
                                + e.getMessage(),
                        e);
            }
        }
    }

    private static RenderedAnnexIvSupplement parseMarkdown(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        int begin = s.indexOf(AnnexIvSupplementMarkdownRenderer.ATTESTATION_BEGIN);
        int end = s.indexOf(AnnexIvSupplementMarkdownRenderer.ATTESTATION_END);
        if (begin < 0 || end < 0 || end <= begin) {
            throw new AnnexIvSupplementParseException(
                    "Markdown does not carry the"
                            + " [CARVETRACE-ANNEX-IV-ATTESTATION-BEGIN/END] block");
        }
        String b64 =
                s.substring(
                                begin
                                        + AnnexIvSupplementMarkdownRenderer.ATTESTATION_BEGIN
                                                .length(),
                                end)
                        .trim();
        return decodeSupplement(b64);
    }

    private static RenderedAnnexIvSupplement parseJson(byte[] bytes) {
        String s = new String(bytes, StandardCharsets.UTF_8);
        String key = "\"" + AnnexIvSupplementJsonRenderer.ATTESTATION_KEY + "\":";
        int idx = s.indexOf(key);
        if (idx < 0) {
            throw new AnnexIvSupplementParseException(
                    "JSON does not carry the "
                            + AnnexIvSupplementJsonRenderer.ATTESTATION_KEY
                            + " field");
        }
        int q = s.indexOf('"', idx + key.length());
        if (q < 0) {
            throw new AnnexIvSupplementParseException(
                    "malformed Annex IV supplement JSON near attestation");
        }
        int close = s.indexOf('"', q + 1);
        if (close < 0) {
            throw new AnnexIvSupplementParseException(
                    "unterminated Annex IV supplement attestation b64");
        }
        String b64 = s.substring(q + 1, close);
        return decodeSupplement(b64);
    }

    private static RenderedAnnexIvSupplement decodeSupplement(String b64) {
        try {
            byte[] proto = Base64.getDecoder().decode(b64);
            return new RenderedAnnexIvSupplement(AnnexIvAuditTrailSupplement.parseFrom(proto));
        } catch (IllegalArgumentException e) {
            throw new AnnexIvSupplementParseException(
                    "embedded Annex IV attestation is not valid base64: " + e.getMessage(), e);
        } catch (com.google.protobuf.InvalidProtocolBufferException e) {
            throw new AnnexIvSupplementParseException(
                    "embedded Annex IV attestation bytes are not a valid"
                            + " AnnexIvAuditTrailSupplement: "
                            + e.getMessage(),
                    e);
        }
    }
}
