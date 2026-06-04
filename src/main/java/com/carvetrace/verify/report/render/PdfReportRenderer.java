/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.report.render;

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
 * PDF renderer for a {@link RenderedReport}. CARVETRACE.V01.SHIP Phase 2.3.
 *
 * <p>Pipeline :
 *
 * <ol>
 *   <li>Render the human-readable XHTML body via {@link HtmlReportRenderer#renderXhtml} (the same
 *       body the HTML output uses, sans the head's embedded {@code <script>} attestation tag — PDFs
 *       carry the attestation as an embedded file instead).
 *   <li>OpenHTMLToPDF + PDFBox produce the initial PDF bytes.
 *   <li>Re-open via {@link PDDocument#load(byte[])} to :
 *       <ul>
 *         <li>Pin {@code PDDocumentInformation.setCreationDate} / {@code setModificationDate} to
 *             the CanonicalReport's {@code generated_at_hlc} — fix Issue 9.5 from REPORT.RECON,
 *             makes PDF bytes deterministic given identical inputs.
 *         <li>Pin {@code setProducer} / {@code setCreator} / {@code setAuthor} / {@code setSubject}
 *             / {@code setTitle} / {@code setKeywords} so PDFBox doesn't leak environment-specific
 *             defaults into the document info dictionary.
 *         <li>Strip the {@code ID} array (set both halves to a stable digest of the canonical
 *             report) so saved bytes don't change between runs.
 *         <li>Attach {@code carvetrace-attestation.json} as a PDF embedded file carrying the same
 *             envelope JSON every other format embeds.
 *       </ul>
 *   <li>Save and return.
 * </ol>
 *
 * <p>Reproducibility : same {@link RenderedReport} → byte-identical bytes (see {@code
 * PdfReportRendererReproducibilityTest}).
 */
public final class PdfReportRenderer {

    private static final String FIXED_PRODUCER = "CarveTrace v0.1.1 (carvetrace-report)";
    private static final String FIXED_CREATOR = "carvetrace-report";

    private PdfReportRenderer() {}

    public static byte[] render(RenderedReport rendered) {
        // Render a minimal XHTML body without the <script> head tag — the PDF carries the
        // attestation as an embedded file, not as a script.
        String xhtml = HtmlReportRenderer.renderXhtml(rendered);

        try {
            // Step 1 : initial PDF bytes from OpenHTMLToPDF + PDFBox.
            ByteArrayOutputStream htmlPdfOut = new ByteArrayOutputStream();
            PdfRendererBuilder builder = new PdfRendererBuilder();
            builder.useFastMode();
            builder.withHtmlContent(xhtml, "https://verify.carvetrace.com/");
            builder.toStream(htmlPdfOut);
            builder.run();

            // Step 2 : reopen, pin metadata, attach embedded file, save.
            try (PDDocument doc = PDDocument.load(htmlPdfOut.toByteArray())) {
                pinDocumentInformation(doc, rendered);
                attachAttestationEnvelope(doc, rendered);
                pinDocumentId(doc, rendered);
                ByteArrayOutputStream finalOut = new ByteArrayOutputStream();
                doc.save(finalOut);
                return finalOut.toByteArray();
            }
        } catch (IOException e) {
            throw new IllegalStateException("PDF rendering failed: " + e.getMessage(), e);
        }
    }

    private static void pinDocumentInformation(PDDocument doc, RenderedReport rendered) {
        PDDocumentInformation info = new PDDocumentInformation();
        long hlcMillis = rendered.report().getGeneratedAtHlc();
        Calendar calendar = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        calendar.setTimeInMillis(hlcMillis);
        info.setTitle("CarveTrace Reconciliation Report");
        info.setAuthor(
                ""); // not the producer's identity — see Attestation.producer_key_fingerprint
        info.setProducer(FIXED_PRODUCER);
        info.setCreator(FIXED_CREATOR);
        info.setSubject(
                "CarveTrace cryptographic evidence report — verdict "
                        + rendered.report().getVerdict().name());
        info.setCreationDate(calendar);
        info.setModificationDate(calendar);
        info.setKeywords("carvetrace,reconciliation,attestation,capability-coverage");
        doc.setDocumentInformation(info);

        // Strip XMP metadata — PDFBox writes it conditionally, and when present it carries
        // formatting differences across runs. We don't need XMP for the embedded attestation
        // path ; verifiers find the attachment by name.
        if (doc.getDocumentCatalog().getMetadata() != null) {
            doc.getDocumentCatalog().setMetadata((PDMetadata) null);
        }
    }

    private static void pinDocumentId(PDDocument doc, RenderedReport rendered) {
        // Use canonical_hash bytes for the file identifier — deterministic given identical inputs.
        // PDFBox's default is a random ID re-rolled on every save, which kills byte
        // reproducibility.
        org.apache.pdfbox.cos.COSArray id = new org.apache.pdfbox.cos.COSArray();
        byte[] canonicalHash = rendered.attestation().getCanonicalHash().toByteArray();
        org.apache.pdfbox.cos.COSString half = new org.apache.pdfbox.cos.COSString(canonicalHash);
        id.add(half);
        id.add(half);
        doc.getDocument().getTrailer().setItem(COSName.ID, id);
    }

    private static void attachAttestationEnvelope(PDDocument doc, RenderedReport rendered)
            throws IOException {
        byte[] envelope = AttestationEnvelope.toJson(rendered);
        PDEmbeddedFile embedded = new PDEmbeddedFile(doc, new ByteArrayInputStream(envelope));
        embedded.setSubtype(AttestationEnvelope.MIME_TYPE);
        embedded.setSize(envelope.length);
        // Pin the file's CreationDate to the report's generated_at_hlc so it doesn't drift.
        Calendar calendar = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        calendar.setTimeInMillis(rendered.report().getGeneratedAtHlc());
        embedded.setCreationDate(calendar);
        embedded.setModDate(calendar);

        PDComplexFileSpecification spec = new PDComplexFileSpecification();
        spec.setFile(AttestationEnvelope.PDF_ATTACHMENT_NAME);
        spec.setEmbeddedFile(embedded);

        Map<String, PDComplexFileSpecification> embeds = new HashMap<>();
        embeds.put(AttestationEnvelope.PDF_ATTACHMENT_NAME, spec);

        PDEmbeddedFilesNameTreeNode tree = new PDEmbeddedFilesNameTreeNode();
        tree.setNames(embeds);

        PDDocumentCatalog catalog = doc.getDocumentCatalog();
        PDDocumentNameDictionary names = catalog.getNames();
        if (names == null) names = new PDDocumentNameDictionary(catalog);
        names.setEmbeddedFiles(tree);
        catalog.setNames(names);
    }
}
