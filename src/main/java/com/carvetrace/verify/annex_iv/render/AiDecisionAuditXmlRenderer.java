/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.annex_iv.render;

import com.carvetrace.protocol.annex_iv.proto.AiDecisionAuditReport;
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
 * XML renderer for the audit shape ({@link AiDecisionAuditReport}). Phase 4b — operator decision Q2
 * : ships the SIMPLE signed-XML variant. Full XAdES-BES profile is deferred to v0.5 (would require
 * Apache Santuario or a BouncyCastle PKIX dep) and documented as a known limitation in
 * SHIP_RICH_REPORTS.md.
 *
 * <p>Document structure :
 *
 * <pre>{@code
 * <carvetrace-ai-decision-audit xmlns="https://carvetrace.com/ns/ai-decision-audit/v1">
 *   <report-json>{...full proto-to-json projection...}</report-json>
 *   <attestation-envelope-b64>...base64(proto bytes)...</attestation-envelope-b64>
 * </carvetrace-ai-decision-audit>
 * }</pre>
 *
 * <p>The {@code <attestation-envelope-b64>} block carries the raw signed proto bytes — the same
 * SHA-256 + ECDSA signature already embedded in the proto's Attestation field IS the document-level
 * signature. A verifier extracts the b64 bytes, parses the proto, and validates via {@code
 * AiDecisionAuditVerifier} — same path as HTML / PDF / Markdown / JSON.
 *
 * <p>This is a "signed-XML" in the sense that the XML envelope carries the producer's signed bytes
 * verbatim. It is NOT XAdES-BES — no {@code <ds:Signature>} element, no certificate embedding, no
 * SignedInfo canonicalisation. eIDAS contexts requiring XAdES profile claims will need the v0.5
 * upgrade.
 *
 * <p>Reproducibility : same {@link RenderedAiDecisionAuditReport} → byte-identical output.
 */
public final class AiDecisionAuditXmlRenderer {

    public static final String NAMESPACE = "https://carvetrace.com/ns/ai-decision-audit/v1";
    public static final String ROOT_ELEMENT = "carvetrace-ai-decision-audit";

    private AiDecisionAuditXmlRenderer() {}

    public static byte[] render(RenderedAiDecisionAuditReport rendered) {
        AiDecisionAuditReport s = rendered.supplement();
        String json;
        try {
            json =
                    JsonFormat.printer()
                            .omittingInsignificantWhitespace()
                            .preservingProtoFieldNames()
                            .print(s);
        } catch (IOException e) {
            throw new IllegalStateException(
                    "AI Decision Audit XML rendering failed during JSON projection: "
                            + e.getMessage(),
                    e);
        }
        String b64 = Base64.getEncoder().withoutPadding().encodeToString(s.toByteArray());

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
            // Pretty-print is cosmetic ; fall back to raw if the JDK transformer chokes (e.g.
            // unusual JSON characters in CDATA). The wire format is still valid XML.
            return xml;
        }
    }
}
