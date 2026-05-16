/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.carvetrace.verify.envelope;

import com.carvetrace.protocol.envelope.proto.CertificateChain;
import com.carvetrace.protocol.envelope.proto.CtpEnvelope;
import com.carvetrace.protocol.envelope.proto.Signature;
import com.carvetrace.protocol.envelope.proto.ThresholdPolicy;
import com.carvetrace.protocol.envelope.proto.TrustModel;
import com.carvetrace.verify.CtpFile;
import com.carvetrace.verify.CtpVerifier;
import com.carvetrace.verify.VerificationReport;
import com.carvetrace.verify.anchor.TsaTrustStore;
import com.carvetrace.verify.crypto.SignatureVerifier;
import com.carvetrace.verify.spec.CtpWitnessProof;
import com.google.protobuf.ByteString;
import com.google.protobuf.CodedOutputStream;
import com.google.protobuf.InvalidProtocolBufferException;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.PublicKey;
import java.security.cert.CertPath;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorResult;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXCertPathValidatorResult;
import java.security.cert.PKIXParameters;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenInfo;

/**
 * The Slice-B canonical Java verifier for {@code CtpEnvelope} (format_version=2) payloads. Pairs
 * with {@link EnvelopeFileReader} (frame parser) and {@link VerdictJsonRenderer} (cross-impl JSON
 * surface).
 *
 * <p>Dispatch:
 *
 * <ul>
 *   <li>If the input parses as a {@code CtpEnvelope} with {@code format_version == 2}, the full
 *       envelope verification path runs: 6 checks in the §4 order with the first FAIL short-
 *       circuiting subsequent checks to SKIP.
 *   <li>If {@code format_version} is 1 or the payload looks like a legacy {@code CtpWitnessProof}
 *       (caller passes the {@link com.carvetrace.verify.envelope.EnvelopeFileReader.Frame} with
 *       content type {@link EnvelopeFileReader#CONTENT_TYPE_V1}), the legacy {@link CtpVerifier}
 *       runs and the result is surfaced through the new {@link Verdict} shape with {@code
 *       envelope.chain} populated from the legacy witness proof bytes (i.e. the chain integrity
 *       check is delegated to the legacy verifier; the X.509 / multi-party / TSA checks are
 *       reported as {@code SKIP}).
 * </ul>
 *
 * <p>Hard rule: no network calls. The trust stores are passed in by the caller (test fixtures or
 * the bundled trust-roots resources loaded by CLI startup); the verifier never reaches out to a
 * TSA, OCSP responder, or CRL endpoint at verify time.
 */
public final class EnvelopeVerifier {

    /** Runtime configuration: trust stores + optional co-signer key registry. */
    public static final class Config {
        public final SignerTrustStore signerTrust;
        public final TsaTrustStore tsaTrust;
        public final CoSignerRegistry coSigners;

        public Config(
                SignerTrustStore signerTrust, TsaTrustStore tsaTrust, CoSignerRegistry coSigners) {
            this.signerTrust = Objects.requireNonNull(signerTrust, "signerTrust");
            this.tsaTrust = Objects.requireNonNull(tsaTrust, "tsaTrust");
            this.coSigners = coSigners == null ? CoSignerRegistry.empty() : coSigners;
        }
    }

    private EnvelopeVerifier() {}

    /**
     * Convenience entry point: parse the raw protobuf payload bytes as a {@code CtpEnvelope} and
     * run the full check pipeline.
     */
    public static Verdict verifyEnvelopePayload(byte[] payload, Config config) {
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(config, "config");
        CtpEnvelope env;
        try {
            env = CtpEnvelope.parseFrom(payload);
        } catch (InvalidProtocolBufferException e) {
            return failedAtChainIntegrity(
                    "envelope payload bytes are not a valid CtpEnvelope: " + e.getMessage(),
                    "CtpEnvelope");
        }
        return verifyEnvelope(env, config);
    }

    /**
     * Format-dispatched entry point. Caller supplies a parsed {@link EnvelopeFileReader.Frame}; we
     * dispatch on the content type. v2 envelopes go through {@link #verifyEnvelope}; v1 witness
     * proofs go through {@link #verifyLegacyFromFrame}.
     */
    public static Verdict verifyFrame(EnvelopeFileReader.Frame frame, Config config) {
        Objects.requireNonNull(frame, "frame");
        Objects.requireNonNull(config, "config");
        if (frame.isEnvelopeV2()) {
            return verifyEnvelopePayload(frame.payload(), config);
        }
        if (frame.isWitnessV1()) {
            return verifyLegacyFromFrame(frame.payload(), config);
        }
        return failedAtChainIntegrity(
                "unsupported frame content-type: " + frame.contentType(), "frame.content_type");
    }

    /** Run the full 6-check envelope pipeline. */
    public static Verdict verifyEnvelope(CtpEnvelope env, Config config) {
        Objects.requireNonNull(env, "envelope");
        Objects.requireNonNull(config, "config");
        Verdict v = newSkipVerdict();
        // ---- 1. chain_integrity --------------------------------------------------
        // Parse the inner CtpWitnessProof from envelope.chain and run the existing CtpVerifier on
        // it. The first failing CtpVerifier check populates our verdict.failure with attribution
        // re-rooted under CtpEnvelope.chain.* so the cross-impl harness sees a consistent prefix.
        byte[] chainBytes = env.getChain().toByteArray();
        CtpWitnessProof inner;
        try {
            inner = CtpWitnessProof.parseFrom(chainBytes);
        } catch (InvalidProtocolBufferException e) {
            return failedAt(
                    v,
                    "chain_integrity",
                    "envelope.chain does not decode as CtpWitnessProof: " + e.getMessage(),
                    "CtpEnvelope.chain");
        }
        VerificationReport innerReport = verifyInnerChain(inner);
        if (innerReport.result() != VerificationReport.Result.VERIFIED) {
            VerificationReport.Failure f = innerReport.failure();
            String check = f != null ? mapLegacyCheck(f.check()) : "chain_integrity";
            String reason = f != null ? f.reason() : "inner chain verification failed";
            String attribution =
                    f != null ? "CtpEnvelope.chain." + f.attribution() : "CtpEnvelope.chain";
            return failedAt(v, check, reason, attribution);
        }
        v.checks.put("chain_integrity", Verdict.CheckStatus.PASS);
        v.checks.put("merkle_inclusion", Verdict.CheckStatus.PASS);
        v.checks.put("schema_references", Verdict.CheckStatus.PASS);

        // ---- 4. signatures_valid -------------------------------------------------
        Verdict.MultiParty mp = new Verdict.MultiParty();
        mp.signersCount = env.getSignaturesCount();
        List<String> presentRoles = new ArrayList<>(env.getSignaturesCount());
        for (Signature s : env.getSignaturesList()) {
            presentRoles.add(s.getSignerRole());
        }
        mp.signersPresent = List.copyOf(presentRoles);

        ThresholdPolicy tp = env.getThresholdPolicy();
        boolean hasThresholdPolicy = env.hasThresholdPolicy();
        int minSigners = hasThresholdPolicy ? tp.getMinSigners() : 1;
        mp.thresholdRequired = minSigners;
        mp.thresholdMet = mp.signersCount >= minSigners;

        boolean rolesPresent = true;
        if (hasThresholdPolicy) {
            for (String requiredRole : tp.getRequiredRolesList()) {
                if (!presentRoles.contains(requiredRole)) {
                    rolesPresent = false;
                    break;
                }
            }
        }
        mp.requiredRolesPresent = rolesPresent;
        v.multiParty = mp;

        if (hasThresholdPolicy && minSigners < 1) {
            return failedAt(
                    v,
                    "signatures_valid",
                    "threshold_policy.min_signers must be >= 1",
                    "CtpEnvelope.threshold_policy.min_signers");
        }

        // Producer signer's pubkey comes from signer_chain.certs_der[0].
        CertificateChain certChain = env.getSignerChain();
        if (certChain.getCertsDerCount() == 0) {
            return failedAt(
                    v,
                    "signatures_valid",
                    "signer_chain.certs_der is empty — producer pubkey unavailable",
                    "CtpEnvelope.signer_chain.certs_der");
        }
        X509Certificate leaf;
        List<X509Certificate> chainCerts;
        try {
            chainCerts = decodeChain(certChain);
            leaf = chainCerts.get(0);
        } catch (CertificateException e) {
            return failedAt(
                    v,
                    "signatures_valid",
                    "could not decode signer_chain DER: " + e.getMessage(),
                    "CtpEnvelope.signer_chain.certs_der[0]");
        }

        if (env.getSignaturesCount() == 0) {
            return failedAt(
                    v,
                    "signatures_valid",
                    "envelope.signatures is empty",
                    "CtpEnvelope.signatures");
        }

        // Verify each signature against its signer's pubkey over sha256(chain).
        for (int i = 0; i < env.getSignaturesCount(); i++) {
            Signature sig = env.getSignatures(i);
            PublicKey key;
            if (i == 0) {
                // Producer: use the leaf cert.
                key = leaf.getPublicKey();
            } else {
                // Co-signer: look up by signer_id.
                key = config.coSigners.find(sig.getSignerId());
                if (key == null) {
                    return failedAt(
                            v,
                            "signatures_valid",
                            "co-signer key not registered for signer_id at signatures[" + i + "]",
                            "CtpEnvelope.signatures[" + i + "].signer_id");
                }
            }
            SignatureVerifier sv = new SignatureVerifier(key);
            if (!sv.verify(chainBytes, sig.getSignatureValue().toByteArray())) {
                return failedAt(
                        v,
                        "signatures_valid",
                        "ECDSA verification of signatures[" + i + "] failed",
                        "CtpEnvelope.signatures[" + i + "].signature_value");
            }
        }

        // Threshold satisfaction is treated as a FAIL of signatures_valid per Slice B B3 decision.
        // See CTP_EVIDENCE_DESIGN §4 update in Phase B3.
        if (!mp.thresholdMet) {
            return failedAt(
                    v,
                    "signatures_valid",
                    "threshold not met: "
                            + mp.signersCount
                            + " signer(s) present, "
                            + minSigners
                            + " required",
                    "CtpEnvelope.threshold_policy.min_signers");
        }
        if (!mp.requiredRolesPresent) {
            return failedAt(
                    v,
                    "signatures_valid",
                    "required roles missing from envelope.signatures",
                    "CtpEnvelope.threshold_policy.required_roles");
        }
        v.checks.put("signatures_valid", Verdict.CheckStatus.PASS);

        // ---- 5. x509_chain_valid -------------------------------------------------
        Verdict.Signer signerBlock = new Verdict.Signer();
        signerBlock.leafSubjectDn = Rfc4514Dn.format(leaf.getSubjectX500Principal());
        v.signer = signerBlock;

        if (config.signerTrust.isEmpty()) {
            // No anchors loaded — this means the operator runs without a trust store. Treat
            // x509_chain_valid as SKIP and keep going; verdict will still be VERIFIED if no
            // trust_model demands public-CA or eIDAS-qualified.
            v.checks.put("x509_chain_valid", Verdict.CheckStatus.SKIP);
            signerBlock.chainValid = false;
        } else {
            try {
                CertPathValidatorResult cpvr = validateChain(chainCerts, config.signerTrust);
                signerBlock.chainValid = true;
                if (cpvr instanceof PKIXCertPathValidatorResult pkixResult) {
                    signerBlock.chainTrustAnchor =
                            Rfc4514Dn.format(
                                    pkixResult
                                            .getTrustAnchor()
                                            .getTrustedCert()
                                            .getSubjectX500Principal());
                }
                v.checks.put("x509_chain_valid", Verdict.CheckStatus.PASS);
            } catch (CertPathValidatorException e) {
                return failedAt(
                        v,
                        "x509_chain_valid",
                        "X.509 chain validation failed: " + e.getMessage(),
                        "CtpEnvelope.signer_chain.certs_der");
            } catch (Exception e) {
                return failedAt(
                        v,
                        "x509_chain_valid",
                        "X.509 chain validation error: " + e.getMessage(),
                        "CtpEnvelope.signer_chain.certs_der");
            }
        }

        // ---- 6. tsa_valid --------------------------------------------------------
        ByteString tsaToken = env.getTsaToken();
        TrustModel tm = env.getTrustModel();
        boolean tsaPresent = !tsaToken.isEmpty();
        boolean tsaRequired =
                "rfc3161-only".equals(tm.getTsaAuthorityRequired())
                        || "qualified-eidas".equals(tm.getTsaAuthorityRequired());

        Verdict.Tsa tsaBlock = new Verdict.Tsa();
        tsaBlock.present = tsaPresent;
        v.tsa = tsaBlock;

        if (!tsaPresent && !tsaRequired) {
            v.checks.put("tsa_valid", Verdict.CheckStatus.SKIP);
        } else if (!tsaPresent) {
            // Required but absent — this is a WARNING (per design §4 last paragraph), not a FAIL.
            // The check itself is SKIP because no token to validate; the WARNING bumps verdict.
            v.checks.put("tsa_valid", Verdict.CheckStatus.SKIP);
        } else {
            // Token present — full validation.
            try {
                byte[] expectedImprint = recomputeTsaMessageImprint(env);
                TimeStampToken token =
                        new TimeStampToken(new CMSSignedData(tsaToken.toByteArray()));
                TimeStampTokenInfo info = token.getTimeStampInfo();
                byte[] declaredHash = info.getMessageImprintDigest();
                if (!Arrays.equals(declaredHash, expectedImprint)) {
                    return failedAt(
                            v,
                            "tsa_valid",
                            "TSA token messageImprint does not match envelope hash",
                            "CtpEnvelope.tsa_token");
                }
                // Validate the CMS signature against the embedded cert.
                Collection<X509CertificateHolder> certs =
                        token.getCertificates().getMatches(/* selector= */ null);
                if (certs.isEmpty()) {
                    return failedAt(
                            v,
                            "tsa_valid",
                            "TSA token carries no embedded certificate",
                            "CtpEnvelope.tsa_token");
                }
                X509CertificateHolder signerHolder = certs.iterator().next();
                X509Certificate tsaCert =
                        new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter()
                                .getCertificate(signerHolder);
                SignerInformation signerInfo =
                        token.toCMSSignedData().getSignerInfos().getSigners().iterator().next();
                boolean ok =
                        signerInfo.verify(new JcaSimpleSignerInfoVerifierBuilder().build(tsaCert));
                if (!ok) {
                    return failedAt(
                            v,
                            "tsa_valid",
                            "CMS signature on TSA token failed verification",
                            "CtpEnvelope.tsa_token");
                }
                // Trust-store check: TSA cert MUST be in or chain to the bundled TSA roots.
                if (!config.tsaTrust.isEmpty() && !isTsaTrusted(tsaCert, config.tsaTrust)) {
                    return failedAt(
                            v,
                            "tsa_valid",
                            "TSA cert (subject="
                                    + tsaCert.getSubjectX500Principal()
                                    + ") not in the supplied TSA trust store",
                            "CtpEnvelope.tsa_token");
                }
                tsaBlock.verified = true;
                tsaBlock.timestampUtc = IsoUtcInstants.format(info.getGenTime().toInstant());
                tsaBlock.authoritySubject = Rfc4514Dn.format(tsaCert.getSubjectX500Principal());
                v.checks.put("tsa_valid", Verdict.CheckStatus.PASS);
            } catch (Exception e) {
                return failedAt(
                        v,
                        "tsa_valid",
                        "TSA token validation raised: " + e.getMessage(),
                        "CtpEnvelope.tsa_token");
            }
        }

        // ---- final verdict -------------------------------------------------------
        boolean warning = false;
        if ("qualified-eidas".equals(tm.getTsaAuthorityRequired()) && !tsaBlock.qualifiedEidas) {
            warning = true;
        }
        if ("rfc3161-only".equals(tm.getTsaAuthorityRequired()) && !tsaPresent) {
            warning = true;
        }
        if ("eidas-qualified".equals(tm.getX509TrustLevel()) && !signerBlock.eidasQualified) {
            warning = true;
        }
        v.result = warning ? Verdict.Result.WARNINGS : Verdict.Result.VERIFIED;
        return v;
    }

    /**
     * Legacy-format fallback path. Decodes the payload as a legacy {@code CtpWitnessProof} via the
     * existing {@link com.carvetrace.verify.CtpFileReader} parse logic (we only have the raw bytes
     * here, not the .ctp file path, so we use {@code CtpWitnessProof.parseFrom} directly and skip
     * the framing checks — the frame was already parsed upstream by {@link EnvelopeFileReader}).
     * The legacy verifier's result is surfaced as a single {@code chain_integrity} check in the new
     * {@link Verdict} shape, with subsequent checks reported as {@code SKIP}.
     */
    static Verdict verifyLegacyFromFrame(byte[] payloadBytes, Config config) {
        Verdict v = newSkipVerdict();
        CtpWitnessProof proof;
        try {
            proof = CtpWitnessProof.parseFrom(payloadBytes);
        } catch (InvalidProtocolBufferException e) {
            return failedAt(
                    v,
                    "chain_integrity",
                    "legacy payload does not decode as CtpWitnessProof: " + e.getMessage(),
                    "CtpWitnessProof");
        }
        VerificationReport report = verifyInnerChain(proof);
        if (report.result() == VerificationReport.Result.VERIFIED) {
            v.checks.put("chain_integrity", Verdict.CheckStatus.PASS);
            v.checks.put("merkle_inclusion", Verdict.CheckStatus.PASS);
            v.checks.put("schema_references", Verdict.CheckStatus.PASS);
            v.checks.put("signatures_valid", Verdict.CheckStatus.PASS);
            v.result = Verdict.Result.VERIFIED;
            return v;
        }
        VerificationReport.Failure f = report.failure();
        return failedAt(
                v,
                f != null ? mapLegacyCheck(f.check()) : "chain_integrity",
                f != null ? f.reason() : "legacy verification failed",
                f != null ? f.attribution() : "CtpWitnessProof");
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static Verdict newSkipVerdict() {
        Verdict v = new Verdict();
        v.checks.put("chain_integrity", Verdict.CheckStatus.SKIP);
        v.checks.put("merkle_inclusion", Verdict.CheckStatus.SKIP);
        v.checks.put("schema_references", Verdict.CheckStatus.SKIP);
        v.checks.put("signatures_valid", Verdict.CheckStatus.SKIP);
        v.checks.put("x509_chain_valid", Verdict.CheckStatus.SKIP);
        v.checks.put("tsa_valid", Verdict.CheckStatus.SKIP);
        return v;
    }

    private static Verdict failedAt(Verdict v, String check, String reason, String attribution) {
        v.checks.put(check, Verdict.CheckStatus.FAIL);
        v.result = Verdict.Result.FAILED;
        v.failure = new Verdict.Failure(check, reason, attribution);
        return v;
    }

    private static Verdict failedAtChainIntegrity(String reason, String attribution) {
        Verdict v = newSkipVerdict();
        return failedAt(v, "chain_integrity", reason, attribution);
    }

    /**
     * Map a legacy {@link CtpVerifier} check name to the new envelope check name space. {@code
     * signature} → {@code signatures_valid}; {@code chain_integrity} unchanged; {@code
     * merkle_inclusion} unchanged; {@code schema_references} unchanged. Everything else collapses
     * to {@code chain_integrity}.
     */
    private static String mapLegacyCheck(String legacyCheck) {
        if ("signature".equals(legacyCheck)) return "signatures_valid";
        if ("chain_integrity".equals(legacyCheck)) return "chain_integrity";
        if ("merkle_inclusion".equals(legacyCheck)) return "merkle_inclusion";
        if ("schema_references".equals(legacyCheck)) return "schema_references";
        return "chain_integrity";
    }

    /**
     * Synthesise a {@link CtpFile} from the inner {@code CtpWitnessProof} bytes so we can reuse the
     * existing {@link CtpVerifier#verify(CtpFile)} entry point. The payload-hash field is
     * recomputed; the rest of the CBOR header is plumbed with whatever the existing reader expects
     * for v1 — these fields do NOT affect the cryptographic verification.
     */
    private static VerificationReport verifyInnerChain(CtpWitnessProof proof) {
        byte[] payload = proof.toByteArray();
        byte[] hash;
        try {
            hash = java.security.MessageDigest.getInstance("SHA-256").digest(payload);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        CtpFile synthetic =
                new CtpFile(
                        /* headerVersion= */ 1,
                        /* payloadLength= */ payload.length,
                        /* hashAlgorithm= */ "SHA256",
                        /* payloadHash= */ hash,
                        /* contentType= */ "application/carvetrace.witness.v1",
                        /* encoding= */ "identity",
                        /* payloadBytes= */ payload,
                        /* proof= */ proof);
        return CtpVerifier.verify(synthetic);
    }

    /** Decode a leaf-first DER chain into {@link X509Certificate}s. */
    private static List<X509Certificate> decodeChain(CertificateChain chain)
            throws CertificateException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> out = new ArrayList<>(chain.getCertsDerCount());
        for (ByteString der : chain.getCertsDerList()) {
            X509Certificate c =
                    (X509Certificate)
                            cf.generateCertificate(
                                    new java.io.ByteArrayInputStream(der.toByteArray()));
            out.add(c);
        }
        if (out.isEmpty()) {
            throw new CertificateException("empty signer_chain");
        }
        return out;
    }

    /**
     * Validate the leaf-first {@code chainCerts} against the bundled trust anchors. Revocation
     * checking is disabled (no CRL/OCSP at runtime; design doc §10 forbids network calls).
     */
    private static CertPathValidatorResult validateChain(
            List<X509Certificate> chainCerts, SignerTrustStore signerTrust) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        // The trust anchor root cert (if present in chainCerts) is excluded from the path; it
        // becomes the anchor. Strip the last cert if it's self-signed AND in the trust store.
        List<X509Certificate> path = new ArrayList<>(chainCerts);
        if (path.size() >= 2) {
            X509Certificate last = path.get(path.size() - 1);
            if (signerTrust.certificates().stream().anyMatch(c -> c.equals(last))) {
                path = path.subList(0, path.size() - 1);
            }
        }
        CertPath cp = cf.generateCertPath(path);
        PKIXParameters params = new PKIXParameters(signerTrust.toTrustAnchors());
        params.setRevocationEnabled(false);
        CertPathValidator validator = CertPathValidator.getInstance("PKIX");
        return validator.validate(cp, params);
    }

    /**
     * Determine if a TSA cert is "trusted" against the supplied store. Match rule mirrors the
     * existing {@link com.carvetrace.verify.tsa.TsaAnchorVerifier} v0.1.2 logic: direct equality OR
     * issuer-DN-matches-anchor-subject.
     */
    private static boolean isTsaTrusted(X509Certificate tsaCert, TsaTrustStore store) {
        for (X509Certificate trustedCert : store.certificates()) {
            if (trustedCert.equals(tsaCert)) return true;
            if (tsaCert.getIssuerX500Principal().equals(trustedCert.getSubjectX500Principal())) {
                return true;
            }
        }
        return false;
    }

    /**
     * Recompute the TSA messageImprint per §2.2 of the evidence design doc: SHA-256 of the envelope
     * serialised with {@code tsa_token} and {@code trust_model} cleared, using deterministic
     * protobuf serialisation.
     */
    public static byte[] recomputeTsaMessageImprint(CtpEnvelope env) throws IOException {
        CtpEnvelope cleared = env.toBuilder().clearTsaToken().clearTrustModel().build();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        CodedOutputStream cos = CodedOutputStream.newInstance(baos);
        cos.useDeterministicSerialization();
        cleared.writeTo(cos);
        cos.flush();
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(baos.toByteArray());
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
