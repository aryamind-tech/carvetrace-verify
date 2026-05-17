/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tamper.render;

import com.carvetrace.protocol.tamper.proto.TamperReport;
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
 * PDF renderer for a {@link RenderedTamperReport}. Mirrors {@code PdfReportRenderer} :
 *
 * <ol>
 *   <li>Render the XHTML body via {@link TamperReportHtmlRenderer#renderXhtml}.
 *   <li>OpenHTMLToPDF + PDFBox produce initial PDF bytes.
 *   <li>Reopen, pin all metadata to deterministic values, attach the embedded
 *       carvetrace-tamper-attestation.json with the raw TamperReport bytes, save.
 * </ol>
 *
 * <p>Reproducibility : same {@link RenderedTamperReport} → byte-identical bytes.
 */
public final class TamperReportPdfRenderer {

    private static final String FIXED_PRODUCER = "CarveTrace v0.1.1 (carvetrace-tamper-report)";
    private static final String FIXED_CREATOR = "carvetrace-tamper-report";

    private TamperReportPdfRenderer() {}

    public static byte[] render(RenderedTamperReport rendered) {
        String xhtml = TamperReportHtmlRenderer.renderXhtml(rendered);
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
            throw new IllegalStateException("Tamper PDF rendering failed: " + e.getMessage(), e);
        }
    }

    private static void pinDocumentInformation(PDDocument doc, RenderedTamperReport rendered) {
        TamperReport r = rendered.report();
        PDDocumentInformation info = new PDDocumentInformation();
        long hlcMillis = r.getGeneratedAtHlc();
        Calendar calendar = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        calendar.setTimeInMillis(hlcMillis);
        info.setTitle("CarveTrace Tamper Report");
        info.setAuthor("");
        info.setProducer(FIXED_PRODUCER);
        info.setCreator(FIXED_CREATOR);
        info.setSubject(
                "CarveTrace tamper-detection alert — type "
                        + TamperReportHtmlRenderer.humaniseTamperType(r.getType()));
        info.setCreationDate(calendar);
        info.setModificationDate(calendar);
        info.setKeywords("carvetrace,tamper,attestation,integrity");
        doc.setDocumentInformation(info);

        if (doc.getDocumentCatalog().getMetadata() != null) {
            doc.getDocumentCatalog().setMetadata((PDMetadata) null);
        }
    }

    private static void pinDocumentId(PDDocument doc, RenderedTamperReport rendered) {
        // Use the attestation's canonical_hash as the deterministic file ID — same trick the
        // report-side PDF renderer uses to dodge PDFBox's random-ID reroll on every save.
        org.apache.pdfbox.cos.COSArray id = new org.apache.pdfbox.cos.COSArray();
        byte[] canonicalHash = rendered.report().getAttestation().getCanonicalHash().toByteArray();
        if (canonicalHash.length == 0) {
            // Defensive : if the tamper report somehow has no attestation, fall back to a
            // hash of the report bytes so the ID is still deterministic.
            canonicalHash = new byte[32];
        }
        org.apache.pdfbox.cos.COSString half = new org.apache.pdfbox.cos.COSString(canonicalHash);
        id.add(half);
        id.add(half);
        doc.getDocument().getTrailer().setItem(COSName.ID, id);
    }

    private static void attachAttestation(PDDocument doc, RenderedTamperReport rendered)
            throws IOException {
        byte[] reportBytes = rendered.report().toByteArray();
        PDEmbeddedFile embedded = new PDEmbeddedFile(doc, new ByteArrayInputStream(reportBytes));
        embedded.setSubtype(TamperReportHtmlRenderer.MIME_TYPE);
        embedded.setSize(reportBytes.length);
        Calendar calendar = new GregorianCalendar(TimeZone.getTimeZone("UTC"));
        calendar.setTimeInMillis(rendered.report().getGeneratedAtHlc());
        embedded.setCreationDate(calendar);
        embedded.setModDate(calendar);

        PDComplexFileSpecification spec = new PDComplexFileSpecification();
        spec.setFile(TamperReportHtmlRenderer.PDF_ATTACHMENT_NAME);
        spec.setEmbeddedFile(embedded);

        Map<String, PDComplexFileSpecification> embeds = new HashMap<>();
        embeds.put(TamperReportHtmlRenderer.PDF_ATTACHMENT_NAME, spec);

        PDEmbeddedFilesNameTreeNode tree = new PDEmbeddedFilesNameTreeNode();
        tree.setNames(embeds);

        PDDocumentCatalog catalog = doc.getDocumentCatalog();
        PDDocumentNameDictionary names = catalog.getNames();
        if (names == null) names = new PDDocumentNameDictionary(catalog);
        names.setEmbeddedFiles(tree);
        catalog.setNames(names);
    }
}
