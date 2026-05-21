/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.anchor.TsaTrustStore;
import java.security.cert.CertPath;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertPathValidator;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.PKIXCertPathBuilderResult;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenInfo;

/**
 * Offline verifier for the {@link TsaAnchor} entries embedded in a {@link
 * com.carvetrace.protocol.report.proto.CanonicalReport}. Phase 4.4.
 *
 * <p>Per anchor, validates :
 *
 * <ol>
 *   <li>The TSA token DER parses cleanly as RFC 3161 {@link TimeStampToken}.
 *   <li>The CMS signature on the token verifies under the embedded TSA cert.
 *   <li>The hash in the token's {@code TSTInfo.MessageImprint} equals the supplied {@code
 *       expectedChainRoot} (the anchor's claim is "this TSA timestamp covers this chain head").
 * </ol>
 *
 * <p>Trust establishment : v0.1.1 accepts the anchor if the signature verifies under the cert
 * embedded in the token (self-validating). A trust-root-pinned variant is a Phase 4.x follow-up
 * (use the existing {@link com.carvetrace.verify.anchor.TsaTrustStore} for that path).
 */
public final class TsaAnchorVerifier {

    public enum Reason {
        VERIFIED,
        TOKEN_PARSE_FAILED,
        SIGNATURE_INVALID,
        HASH_MISMATCH,
        UNTRUSTED_TSA_CERT,
        EMPTY
    }

    public record AnchorResult(boolean ok, Reason reason, String detail, Instant tsaGenTime) {}

    private TsaAnchorVerifier() {}

    /**
     * Self-validating verification : the embedded cert verifies its own signature on the token.
     * v0.1.1 default ; convenient for dev / test ; trustworthy IFF the operator can accept
     * self-issued TSA certs (typically only true for in-process test TSAs).
     */
    public static AnchorResult verify(TsaAnchor anchor, byte[] expectedChainRoot) {
        return verify(anchor, expectedChainRoot, /* trustStore= */ null);
    }

    /**
     * v0.1.2 — strict trust-pinned verification when {@code trustStore} is non-null. The embedded
     * TSA cert MUST match (by encoded equality) one of the certs in {@code trustStore} OR have an
     * issuer DN whose subject is in the store. Reject otherwise with {@link
     * Reason#UNTRUSTED_TSA_CERT}. Pass {@code null} for back-compat self-validating mode.
     */
    public static AnchorResult verify(
            TsaAnchor anchor, byte[] expectedChainRoot, TsaTrustStore trustStore) {
        Objects.requireNonNull(anchor, "anchor");
        Objects.requireNonNull(expectedChainRoot, "expectedChainRoot");
        byte[] tokenDer = anchor.getTsaTokenDer().toByteArray();
        if (tokenDer.length == 0) {
            return new AnchorResult(false, Reason.EMPTY, "tsa_token_der is empty", null);
        }

        TimeStampToken token;
        try {
            token = new TimeStampToken(new CMSSignedData(tokenDer));
        } catch (Exception e) {
            return new AnchorResult(
                    false,
                    Reason.TOKEN_PARSE_FAILED,
                    "could not parse RFC 3161 token : " + e.getMessage(),
                    null);
        }

        // Hash check : compare the token's MessageImprint to the expected chain root.
        TimeStampTokenInfo info = token.getTimeStampInfo();
        byte[] declaredHash = info.getMessageImprintDigest();
        if (!Arrays.equals(declaredHash, expectedChainRoot)) {
            return new AnchorResult(
                    false,
                    Reason.HASH_MISMATCH,
                    "TSA token message imprint does not match expected chain root",
                    null);
        }

        // Signature check using the embedded cert (self-validating mode).
        try {
            Collection<X509CertificateHolder> certs =
                    token.getCertificates().getMatches(/* selector= */ null);
            if (certs.isEmpty()) {
                return new AnchorResult(
                        false,
                        Reason.SIGNATURE_INVALID,
                        "TSA token carries no embedded certificate",
                        null);
            }
            // Convert all embedded BC cert holders to JCA X509Certificate. The first one
            // (signerHolder) is the leaf used to crypto-verify the CMS signature ; the rest
            // are intermediates that the PKIX builder may need to chain back to a trust root.
            JcaX509CertificateConverter conv = new JcaX509CertificateConverter();
            X509CertificateHolder signerHolder = certs.iterator().next();
            X509Certificate signerCert = conv.getCertificate(signerHolder);
            List<X509Certificate> embeddedCerts = new ArrayList<>();
            for (X509CertificateHolder h : certs) {
                embeddedCerts.add(conv.getCertificate(h));
            }
            // SERVICE_MODE TSA-hardening B2 — PKIX CertPath validation (replaces the v0.1.2
            // DN-string-match weakness). The previous check matched the TSA leaf's issuer
            // DN against a trust-root subject DN ; a fabricated TSA with a forged issuer DN
            // string + its own keypair would pass that check AND the subsequent CMS verify
            // (the CMS verify uses the FABRICATED cert's public key, which trivially
            // verifies its own signature). Real PKIX validation requires the issuing
            // cert's PUBLIC KEY to have cryptographically signed the leaf — that's the
            // crypto chain the DN-match was bypassing. Audit-grade fix.
            if (trustStore != null && !trustStore.isEmpty()) {
                try {
                    Set<TrustAnchor> anchors = new HashSet<>();
                    for (X509Certificate t : trustStore.certificates()) {
                        anchors.add(new TrustAnchor(t, null));
                    }
                    X509CertSelector leafSelector = new X509CertSelector();
                    leafSelector.setCertificate(signerCert);
                    PKIXBuilderParameters pkixParams =
                            new PKIXBuilderParameters(anchors, leafSelector);
                    // Skip CRL/OCSP for now — offline verification is the v0.4 posture ; live
                    // revocation is a v0.5 follow-up (needs network access + CRL distribution
                    // point handling). Cert expiry vs token genTime is still enforced via the
                    // PKIX validator's notBefore/notAfter checks anchored at the token's
                    // genTime instant.
                    pkixParams.setRevocationEnabled(false);
                    pkixParams.setDate(Date.from(info.getGenTime().toInstant()));
                    pkixParams.addCertStore(
                            CertStore.getInstance(
                                    "Collection",
                                    new CollectionCertStoreParameters(embeddedCerts)));
                    CertPathBuilder builder = CertPathBuilder.getInstance("PKIX");
                    PKIXCertPathBuilderResult buildResult =
                            (PKIXCertPathBuilderResult) builder.build(pkixParams);
                    CertPath path = buildResult.getCertPath();
                    CertPathValidator.getInstance("PKIX").validate(path, pkixParams);
                } catch (Exception pkix) {
                    return new AnchorResult(
                            false,
                            Reason.UNTRUSTED_TSA_CERT,
                            "TSA cert (subject="
                                    + signerCert.getSubjectX500Principal()
                                    + ", issuer="
                                    + signerCert.getIssuerX500Principal()
                                    + ") does not chain to any root in the trust store : "
                                    + pkix.getMessage(),
                            null);
                }
            }
            SignerInformation signerInfo =
                    token.toCMSSignedData().getSignerInfos().getSigners().iterator().next();
            boolean ok =
                    signerInfo.verify(new JcaSimpleSignerInfoVerifierBuilder().build(signerCert));
            if (!ok) {
                return new AnchorResult(
                        false,
                        Reason.SIGNATURE_INVALID,
                        "CMS signature on TSA token did not verify",
                        null);
            }
        } catch (Exception e) {
            return new AnchorResult(
                    false,
                    Reason.SIGNATURE_INVALID,
                    "TSA signature verification raised : " + e.getMessage(),
                    null);
        }

        return new AnchorResult(true, Reason.VERIFIED, "", info.getGenTime().toInstant());
    }
}
