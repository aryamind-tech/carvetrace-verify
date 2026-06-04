/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.carvetrace.verify.article12.AiEvidenceCoverageReportSerializer;
import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Calendar;
import java.util.GregorianCalendar;
import java.util.HashMap;
import java.util.Map;
import java.util.TimeZone;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDDocumentCatalog;
import org.apache.pdfbox.pdmodel.PDDocumentInformation;
import org.apache.pdfbox.pdmodel.PDDocumentNameDictionary;
import org.apache.pdfbox.pdmodel.PDEmbeddedFilesNameTreeNode;
import org.apache.pdfbox.pdmodel.common.PDMetadata;
import org.apache.pdfbox.pdmodel.common.filespecification.PDComplexFileSpecification;
import org.apache.pdfbox.pdmodel.common.filespecification.PDEmbeddedFile;

/**
 * PDF renderer for the coverage shape. Mirrors {@code AiDecisionAuditPdfRenderer} : render the
 * XHTML body via {@link AiEvidenceCoverageHtmlRenderer#renderXhtml}, post-process with PDFBox to
 * pin metadata + attach the embedded {@code carvetrace-ai-evidence-coverage.proto} raw bytes.
 *
 * <p>Producer/Creator strings follow the v0.4 naming convention — do NOT copy the legacy {@code
 * "annex-iv-supplement"} string (REBRAND residue note from Phase 4a).
 *
 * <p>Reproducibility : same {@link RenderedAiEvidenceCoverageReport} → byte-identical bytes.
 */
public final class AiEvidenceCoveragePdfRenderer {

    private static final String FIXED_PRODUCER = "CarveTrace (carvetrace-ai-evidence-coverage)";
    private static final String FIXED_CREATOR = "carvetrace-ai-evidence-coverage";

    private AiEvidenceCoveragePdfRenderer() {}

    public static byte[] render(RenderedAiEvidenceCoverageReport rendered) {
        String xhtml = AiEvidenceCoverageHtmlRenderer.renderXhtml(rendered);
        try {
            ByteArrayOutputStream htmlPdfOut = new ByteArrayOutputStream();
            PdfRendererBuilder builder = new PdfRendererBuilder();
            builder.useFastMode();
            builder.withHtmlContent(xhtml, "https://verify.carvetrace.com/");
            builder.toStream(htmlPdfOut);
            builder.run();

            try (PDDocument doc = PDDocument.load(htmlPdfOut.toByteArray())) {
                pinDocumentInformation(doc, rendered);
                attachAttestation(doc, rendered);
                pinDocumentId(doc, rendered);
                ByteArrayOutputStream finalOut = new ByteArrayOutputStream();
                doc.save(finalOut);
                return finalOut.toByteArray();
            }
        } catch (IOException e) {
            throw new IllegalStateException(
                    "AI Evidence Coverage PDF rendering failed: " + e.getMessage(), e);
        }
    }

    private static void pinDocumentInformation(
            PDDocument doc, RenderedAiEvidenceCoverageReport rendered) {
        AiEvidenceCoverageReport r = rendered.report();
        PDDocumentInformation info = new PDDocumentInformation();
        long hlcMillis = r.getGeneratedAtHlc();
        Calendar calendar = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        calendar.setTimeInMillis(hlcMillis);
        info.setTitle("AI Evidence Coverage Report");
        info.setAuthor("");
        info.setProducer(FIXED_PRODUCER);
        info.setCreator(FIXED_CREATOR);
        info.setSubject(
                "CarveTrace AI evidence coverage report — overall status "
                        + (r.getOverallStatus().isEmpty() ? "UNKNOWN" : r.getOverallStatus()));
        info.setCreationDate(calendar);
        info.setModificationDate(calendar);
        info.setKeywords("carvetrace,ai-evidence-coverage,capability-coverage,attestation");
        doc.setDocumentInformation(info);

        if (doc.getDocumentCatalog().getMetadata() != null) {
            doc.getDocumentCatalog().setMetadata((PDMetadata) null);
        }
    }

    private static void pinDocumentId(PDDocument doc, RenderedAiEvidenceCoverageReport rendered) {
        byte[] canonicalHash = AiEvidenceCoverageReportSerializer.canonicalHash(rendered.report());
        org.apache.pdfbox.cos.COSArray id = new org.apache.pdfbox.cos.COSArray();
        org.apache.pdfbox.cos.COSString half = new org.apache.pdfbox.cos.COSString(canonicalHash);
        id.add(half);
        id.add(half);
        doc.getDocument().getTrailer().setItem(COSName.ID, id);
    }

    private static void attachAttestation(PDDocument doc, RenderedAiEvidenceCoverageReport rendered)
            throws IOException {
        byte[] reportBytes = rendered.report().toByteArray();
        PDEmbeddedFile embedded = new PDEmbeddedFile(doc, new ByteArrayInputStream(reportBytes));
        embedded.setSubtype(AiEvidenceCoverageHtmlRenderer.MIME_TYPE);
        embedded.setSize(reportBytes.length);
        Calendar calendar = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        calendar.setTimeInMillis(rendered.report().getGeneratedAtHlc());
        embedded.setCreationDate(calendar);
        embedded.setModDate(calendar);

        PDComplexFileSpecification spec = new PDComplexFileSpecification();
        spec.setFile(AiEvidenceCoverageHtmlRenderer.PDF_ATTACHMENT_NAME);
        spec.setEmbeddedFile(embedded);

        Map<String, PDComplexFileSpecification> embeds = new HashMap<>();
        embeds.put(AiEvidenceCoverageHtmlRenderer.PDF_ATTACHMENT_NAME, spec);

        PDEmbeddedFilesNameTreeNode tree = new PDEmbeddedFilesNameTreeNode();
        tree.setNames(embeds);

        PDDocumentCatalog catalog = doc.getDocumentCatalog();
        PDDocumentNameDictionary names = catalog.getNames();
        if (names == null) names = new PDDocumentNameDictionary(catalog);
        names.setEmbeddedFiles(tree);
        catalog.setNames(names);
    }
}
