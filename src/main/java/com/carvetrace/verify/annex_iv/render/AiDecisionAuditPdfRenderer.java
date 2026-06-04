/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
import com.carvetrace.verify.annex_iv.AiDecisionAuditSerializer;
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
 * PDF renderer for a {@link RenderedAiDecisionAuditReport}. Mirrors {@code PdfReportRenderer} and
 * {@code TamperReportPdfRenderer} :
 *
 * <ol>
 *   <li>Render the XHTML body via {@link AiDecisionAuditHtmlRenderer#renderXhtml}.
 *   <li>OpenHTMLToPDF + PDFBox produce initial PDF bytes.
 *   <li>Reopen, pin all metadata (CreationDate/ModDate/Producer/Creator/Document ID) to
 *       deterministic values derived from {@code generated_at_hlc} + SHA-256(canonical bytes),
 *       attach the embedded {@code carvetrace-annex-iv-attestation.proto} with the raw supplement
 *       bytes, save.
 * </ol>
 *
 * <p>Reproducibility : same {@link RenderedAiDecisionAuditReport} → byte-identical bytes.
 */
public final class AiDecisionAuditPdfRenderer {

    // RICH_REPORTS Phase 4a — bumped from the legacy
    // "CarveTrace v0.1.1 (carvetrace-annex-iv-supplement)" string. Per the v0.4 rebrand
    // ("supplement" / "annex-iv" naming → generic AI Decision Audit Report) the visible PDF
    // metadata strings are aligned with the new naming. v0.3 PDFs already shipped retain the
    // legacy strings ; this only affects PDFs generated under v0.4+.
    //
    // Coverage-side note (for Phase 4b) : when AiEvidenceCoveragePdfRenderer is added, mirror
    // this with "CarveTrace (carvetrace-ai-evidence-coverage)" — do NOT copy the legacy
    // "annex-iv-supplement" string.
    private static final String FIXED_PRODUCER = "CarveTrace (carvetrace-ai-decision-audit)";
    private static final String FIXED_CREATOR = "carvetrace-ai-decision-audit";

    private AiDecisionAuditPdfRenderer() {}

    public static byte[] render(RenderedAiDecisionAuditReport rendered) {
        String xhtml = AiDecisionAuditHtmlRenderer.renderXhtml(rendered);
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
                    "AI decision audit-trail supplement PDF rendering failed: " + e.getMessage(),
                    e);
        }
    }

    private static void pinDocumentInformation(
            PDDocument doc, RenderedAiDecisionAuditReport rendered) {
        AiDecisionAuditReport s = rendered.supplement();
        PDDocumentInformation info = new PDDocumentInformation();
        long hlcMillis = s.getGeneratedAtHlc();
        Calendar calendar = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        calendar.setTimeInMillis(hlcMillis);
        info.setTitle("AI decision audit-trail supplement");
        info.setAuthor("");
        info.setProducer(FIXED_PRODUCER);
        info.setCreator(FIXED_CREATOR);
        info.setSubject(
                "CarveTrace AI decision audit-trail supplement — integrity verdict "
                        + (s.getAuditTrail().getIntegrityVerdict().isEmpty()
                                ? "UNKNOWN"
                                : s.getAuditTrail().getIntegrityVerdict()));
        info.setCreationDate(calendar);
        info.setModificationDate(calendar);
        info.setKeywords("carvetrace,audit-trail,attestation");
        doc.setDocumentInformation(info);

        if (doc.getDocumentCatalog().getMetadata() != null) {
            doc.getDocumentCatalog().setMetadata((PDMetadata) null);
        }
    }

    private static void pinDocumentId(PDDocument doc, RenderedAiDecisionAuditReport rendered) {
        // Deterministic document ID = SHA-256(canonical bytes), mirroring PdfReportRenderer.
        byte[] canonicalHash = AiDecisionAuditSerializer.canonicalHash(rendered.supplement());
        org.apache.pdfbox.cos.COSArray id = new org.apache.pdfbox.cos.COSArray();
        org.apache.pdfbox.cos.COSString half = new org.apache.pdfbox.cos.COSString(canonicalHash);
        id.add(half);
        id.add(half);
        doc.getDocument().getTrailer().setItem(COSName.ID, id);
    }

    private static void attachAttestation(PDDocument doc, RenderedAiDecisionAuditReport rendered)
            throws IOException {
        byte[] supplementBytes = rendered.supplement().toByteArray();
        PDEmbeddedFile embedded =
                new PDEmbeddedFile(doc, new ByteArrayInputStream(supplementBytes));
        embedded.setSubtype(AiDecisionAuditHtmlRenderer.MIME_TYPE);
        embedded.setSize(supplementBytes.length);
        Calendar calendar = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        calendar.setTimeInMillis(rendered.supplement().getGeneratedAtHlc());
        embedded.setCreationDate(calendar);
        embedded.setModDate(calendar);

        PDComplexFileSpecification spec = new PDComplexFileSpecification();
        spec.setFile(AiDecisionAuditHtmlRenderer.PDF_ATTACHMENT_NAME);
        spec.setEmbeddedFile(embedded);

        Map<String, PDComplexFileSpecification> embeds = new HashMap<>();
        embeds.put(AiDecisionAuditHtmlRenderer.PDF_ATTACHMENT_NAME, spec);

        PDEmbeddedFilesNameTreeNode tree = new PDEmbeddedFilesNameTreeNode();
        tree.setNames(embeds);

        PDDocumentCatalog catalog = doc.getDocumentCatalog();
        PDDocumentNameDictionary names = catalog.getNames();
        if (names == null) names = new PDDocumentNameDictionary(catalog);
        names.setEmbeddedFiles(tree);
        catalog.setNames(names);
    }
}
