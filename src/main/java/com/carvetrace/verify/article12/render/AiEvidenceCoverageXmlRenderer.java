/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.article12.render;

import com.carvetrace.protocol.report.proto.AiEvidenceCoverageReport;
import com.google.protobuf.util.JsonFormat;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;

/**
 * XML renderer for the coverage shape ({@link AiEvidenceCoverageReport}). Same simple signed-XML
 * approach as {@code AiDecisionAuditXmlRenderer} — full XAdES-BES is deferred to v0.5 (see SHIP
 * known-limitations).
 *
 * <p>The {@code <attestation-envelope-b64>} block carries the raw signed proto bytes ; verifier
 * decodes and validates via {@code AiEvidenceCoverageReportVerifier}.
 *
 * <p>Reproducibility : same {@link RenderedAiEvidenceCoverageReport} → byte-identical output.
 */
public final class AiEvidenceCoverageXmlRenderer {

    public static final String NAMESPACE = "https://carvetrace.com/ns/ai-evidence-coverage/v1";
    public static final String ROOT_ELEMENT = "carvetrace-ai-evidence-coverage";

    private AiEvidenceCoverageXmlRenderer() {}

    public static byte[] render(RenderedAiEvidenceCoverageReport rendered) {
        AiEvidenceCoverageReport r = rendered.report();
        String json;
        try {
            json =
                    JsonFormat.printer()
                            .omittingInsignificantWhitespace()
                            .preservingProtoFieldNames()
                            .print(r);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "AI Evidence Coverage XML rendering failed during JSON projection: "
                            + e.getMessage(),
                    e);
        }
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(r.toByteArray());

        StringBuilder sb = new StringBuilder(8192);
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        sb.append("<").append(ROOT_ELEMENT).append(" xmlns=\"").append(NAMESPACE).append("\">\n");
        sb.append("  <report-json><![CDATA[").append(json).append("]]></report-json>\n");
        sb.append("  <attestation-envelope-b64>")
                .append(b64)
                .append("</attestation-envelope-b64>\n");
        sb.append("</").append(ROOT_ELEMENT).append(">\n");

        return prettyPrint(sb.toString()).getBytes(StandardCharsets.UTF_8);
    }

    private static String prettyPrint(String xml) {
        try {
            Transformer t = TransformerFactory.newInstance().newTransformer();
            t.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
            t.setOutputProperty(OutputKeys.INDENT, "yes");
            t.setOutputProperty("{http://xml.apache.org/xslt}indent-amount", "2");
            StringWriter w = new StringWriter();
            t.transform(new StreamSource(new StringReader(xml)), new StreamResult(w));
            return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" + w.toString();
        } catch (Exception e) {
            return xml;
        }
    }
}
