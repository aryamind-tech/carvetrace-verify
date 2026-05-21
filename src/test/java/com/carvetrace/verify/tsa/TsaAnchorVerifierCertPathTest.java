/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.anchor.TsaTrustStore;
import com.google.protobuf.ByteString;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.CollectionStore;
import org.junit.jupiter.api.Test;

/**
 * SERVICE_MODE TSA-hardening B2 — the two load-bearing tests for the PKIX CertPath upgrade,
 * controlling both endpoints of the trust check (the "deux matériels" the operator specified) so we
 * don't depend on a real TSA token.
 *
 * <p><strong>Positive pin :</strong> a TSA leaf cryptographically chained to a synthetic root → the
 * verifier ACCEPTS the anchor when the trust store contains that root. Proves the PKIX builder
 * finds a valid path through embedded intermediates and returns OK.
 *
 * <p><strong>Negative pin (DN-match weakness closure) :</strong> a fabricated TSA leaf whose issuer
 * DN string matches a trusted root's subject DN BUT whose signature was produced with a different
 * keypair (the attacker's) → the verifier REJECTS the anchor as UNTRUSTED_TSA_CERT. Proves the old
 * DN-string-match check (which would have ACCEPTED this leaf and then the CMS-verify would have
 * succeeded under the attacker's own key) is closed.
 *
 * <p>Both tests build their own roots, intermediates, leaves, and tokens — no dependency on the
 * real bundled trust roots or a network-fetched token.
 */
class TsaAnchorVerifierCertPathTest {

    @Test
    void cert_path_positive_leaf_crypto_chained_to_root_is_accepted() throws Exception {
        // Build : synthetic root → intermediate (signed by root) → leaf (signed by
        // intermediate). Token embeds [leaf, intermediate]. Trust store contains [root].
        // Use canonical X500Name instances throughout — round-tripping through
        // X500Principal.getName() changes RDN byte encoding (Java RFC2253 vs BC native)
        // and PKIX matches on DER bytes, not on string equality.
        KeyPair rootKp = newKp("RSA", 2048);
        KeyPair intKp = newKp("RSA", 2048);
        KeyPair leafKp = newKp("RSA", 2048);
        X500Name rootDn = new X500Name("CN=synthetic-root,O=carvetrace-test");
        X500Name intDn = new X500Name("CN=synthetic-intermediate,O=carvetrace-test");
        X500Name leafDn = new X500Name("CN=synthetic-leaf-tsa,O=carvetrace-test");

        long now = System.currentTimeMillis();
        X509Certificate rootCert =
                buildCaX500(
                        rootDn,
                        rootKp,
                        rootKp,
                        rootDn, // self-signed
                        new Date(now - 86_400_000L),
                        new Date(now + 86_400_000L * 365L));
        X509Certificate intCert =
                buildCaX500(
                        intDn,
                        intKp,
                        rootKp, // signed by root
                        rootDn,
                        new Date(now - 3_600_000L),
                        new Date(now + 86_400_000L * 365L));
        X509Certificate leafCert =
                buildTsaLeafX500(
                        leafDn,
                        leafKp,
                        intKp, // signed by intermediate
                        intDn,
                        new Date(now - 60_000L),
                        new Date(now + 86_400_000L * 30L));

        byte[] payload = "hello".getBytes();
        byte[] tokenDer =
                buildTokenSignedBy(
                        leafKp,
                        leafCert,
                        java.util.List.of(leafCert, intCert), // embedded chain (no root)
                        sha256(payload),
                        new Date(now));

        TsaAnchor anchor =
                TsaAnchor.newBuilder().setTsaTokenDer(ByteString.copyFrom(tokenDer)).build();

        TsaTrustStore trust = TsaTrustStore.empty().addCertificate(rootCert);
        TsaAnchorVerifier.AnchorResult result =
                TsaAnchorVerifier.verify(anchor, sha256(payload), trust);

        assertEquals(
                TsaAnchorVerifier.Reason.VERIFIED,
                result.reason(),
                "PKIX path leaf→intermediate→root MUST be accepted ; got : " + result.detail());
        assertTrue(result.ok());
    }

    @Test
    void cert_path_negative_DN_matches_but_no_crypto_chain_is_rejected() throws Exception {
        // CLOSURE PIN for the DN-string-match weakness.
        //
        // Legitimate side : a real root cert with a known subject DN, signed by its OWN
        // keypair (rootKp). This is what an operator's trust store actually contains.
        //
        // Attacker side : forge a leaf whose ISSUER DN string equals the legitimate root's
        // SUBJECT DN — but the leaf is signed by the ATTACKER'S keypair (attackerCaKp),
        // not by rootKp. There is NO cryptographic chain from leaf → root ; only a
        // DN-string coincidence the old check would have rubber-stamped.
        //
        // OLD DN-match check : would ACCEPT (issuer-DN == trust-root-subject-DN).
        // OLD CMS verify    : would PASS (signature verifies under the FABRICATED leaf's
        //                                  own public key — attacker controls it).
        // PKIX validator    : MUST FAIL — the legitimate root's public key does NOT verify
        //                                  the fabricated leaf's signature. Audit-grade
        //                                  crypto chain, not name agreement.
        KeyPair rootKp = newKp("RSA", 2048);
        KeyPair attackerCaKp = newKp("RSA", 2048);
        KeyPair attackerLeafKp = newKp("RSA", 2048);

        long now = System.currentTimeMillis();
        X500Name legitimateRootDn = new X500Name("CN=legitimate-root,O=carvetrace-test");
        X500Name fabricatedLeafDn = new X500Name("CN=fabricated-leaf,O=attacker");
        X509Certificate legitimateRoot =
                buildCaX500(
                        legitimateRootDn,
                        rootKp,
                        rootKp,
                        legitimateRootDn,
                        new Date(now - 86_400_000L),
                        new Date(now + 86_400_000L * 365L));

        // The fabricated leaf : its issuer DN is the LEGITIMATE root's subject DN (string
        // match) but the leaf is signed by the attacker's CA keypair. NO crypto chain to
        // legitimateRoot exists.
        X509Certificate fabricatedLeaf =
                buildTsaLeafX500(
                        fabricatedLeafDn,
                        attackerLeafKp,
                        attackerCaKp, // SIGNED BY ATTACKER, not rootKp
                        legitimateRootDn, // claims issuer-DN of the legitimate root (the lie)
                        new Date(now - 60_000L),
                        new Date(now + 86_400_000L * 30L));

        byte[] payload = "attacker-payload".getBytes();
        byte[] tokenDer =
                buildTokenSignedBy(
                        attackerLeafKp,
                        fabricatedLeaf,
                        java.util.List.of(fabricatedLeaf),
                        sha256(payload),
                        new Date(now));

        TsaAnchor anchor =
                TsaAnchor.newBuilder().setTsaTokenDer(ByteString.copyFrom(tokenDer)).build();

        TsaTrustStore trust = TsaTrustStore.empty().addCertificate(legitimateRoot);
        TsaAnchorVerifier.AnchorResult result =
                TsaAnchorVerifier.verify(anchor, sha256(payload), trust);

        assertEquals(
                TsaAnchorVerifier.Reason.UNTRUSTED_TSA_CERT,
                result.reason(),
                "fabricated leaf with matching DN but no crypto chain MUST be rejected ; "
                        + "old DN-match check would have ACCEPTED ; got : "
                        + result.detail());
        assertEquals(false, result.ok());
        // Sanity : the attacker's leaf is NOT the legitimate root cert.
        assertNotEquals(legitimateRoot, fabricatedLeaf);
    }

    @Test
    void self_validating_mode_still_works_when_trust_store_is_null() throws Exception {
        // Back-compat : passing null trustStore retains the v0.1.1 self-validating posture.
        // Used by the explicit allow-unverified-anchors=true opt-in flag in the starter.
        KeyPair kp = newKp("RSA", 2048);
        long now = System.currentTimeMillis();
        X500Name dn = new X500Name("CN=self-signed-test-tsa,O=carvetrace-test");
        X509Certificate selfSigned =
                buildTsaLeafX500(
                        dn, kp, kp, dn, new Date(now - 60_000L), new Date(now + 86_400_000L * 30L));
        byte[] payload = "p".getBytes();
        byte[] tokenDer =
                buildTokenSignedBy(
                        kp,
                        selfSigned,
                        java.util.List.of(selfSigned),
                        sha256(payload),
                        new Date(now));
        TsaAnchor anchor =
                TsaAnchor.newBuilder().setTsaTokenDer(ByteString.copyFrom(tokenDer)).build();

        // null trustStore → self-validating mode → accepts any well-formed token whose
        // embedded cert verifies its own signature.
        TsaAnchorVerifier.AnchorResult result = TsaAnchorVerifier.verify(anchor, sha256(payload));
        assertEquals(TsaAnchorVerifier.Reason.VERIFIED, result.reason(), result.detail());
    }

    // ---------------------------------------------------------------------------------
    // helpers
    // ---------------------------------------------------------------------------------

    private static KeyPair newKp(String algo, int bits) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(algo);
        g.initialize(bits);
        return g.generateKeyPair();
    }

    private static byte[] sha256(byte[] in) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(in);
    }

    /**
     * Build a CA cert (BasicConstraints CA:TRUE) using canonical X500Name objects. PKIX matches
     * issuer/subject by DER bytes, so we MUST pass the same X500Name instance (not a string
     * round-trip via X500Principal.getName()) when wiring an issuer to its subject — otherwise RDN
     * byte encoding differs and PKIX can't build the path.
     */
    private static X509Certificate buildCaX500(
            X500Name subjectDn,
            KeyPair subjectKp,
            KeyPair signerKp,
            X500Name issuerDn,
            Date notBefore,
            Date notAfter)
            throws Exception {
        X509v3CertificateBuilder builder =
                new JcaX509v3CertificateBuilder(
                        issuerDn,
                        BigInteger.valueOf(System.nanoTime()),
                        notBefore,
                        notAfter,
                        subjectDn,
                        subjectKp.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        builder.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                new JcaX509ExtensionUtils().createSubjectKeyIdentifier(subjectKp.getPublic()));
        ContentSigner signer =
                new JcaContentSignerBuilder("SHA256withRSA").build(signerKp.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    /** Build a TSA leaf cert (EKU id-kp-timeStamping). Same X500Name discipline as buildCaX500. */
    private static X509Certificate buildTsaLeafX500(
            X500Name subjectDn,
            KeyPair subjectKp,
            KeyPair signerKp,
            X500Name issuerDn,
            Date notBefore,
            Date notAfter)
            throws Exception {
        X509v3CertificateBuilder builder =
                new JcaX509v3CertificateBuilder(
                        issuerDn,
                        BigInteger.valueOf(System.nanoTime()),
                        notBefore,
                        notAfter,
                        subjectDn,
                        subjectKp.getPublic());
        builder.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                new JcaX509ExtensionUtils().createSubjectKeyIdentifier(subjectKp.getPublic()));
        builder.addExtension(
                Extension.extendedKeyUsage,
                true,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        ContentSigner signer =
                new JcaContentSignerBuilder("SHA256withRSA").build(signerKp.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }

    /**
     * Build an RFC 3161 TimeStampToken signed by the supplied leaf KeyPair, embedding the supplied
     * cert chain (in token's CMS SignedData certificates field).
     */
    private static byte[] buildTokenSignedBy(
            KeyPair leafKp,
            X509Certificate leafCert,
            java.util.List<X509Certificate> embeddedChain,
            byte[] imprintSha256,
            Date genTime)
            throws Exception {
        DigestCalculatorProvider digCalcProv = new JcaDigestCalculatorProviderBuilder().build();
        X509CertificateHolder leafHolder = new X509CertificateHolder(leafCert.getEncoded());
        ContentSigner signer =
                new JcaContentSignerBuilder("SHA256withRSA").build(leafKp.getPrivate());
        TimeStampTokenGenerator gen =
                new TimeStampTokenGenerator(
                        new JcaSignerInfoGeneratorBuilder(digCalcProv).build(signer, leafHolder),
                        digCalcProv.get(new AlgorithmIdentifier(TSPAlgorithms.SHA256)),
                        new ASN1ObjectIdentifier("1.2.3.4.5"));
        java.util.List<X509CertificateHolder> holders = new java.util.ArrayList<>();
        for (X509Certificate c : embeddedChain) {
            holders.add(new X509CertificateHolder(c.getEncoded()));
        }
        gen.addCertificates(new CollectionStore<>(holders));

        TimeStampRequestGenerator reqGen = new TimeStampRequestGenerator();
        reqGen.setCertReq(true);
        TimeStampRequest req =
                reqGen.generate(TSPAlgorithms.SHA256, imprintSha256, BigInteger.valueOf(1234L));
        TimeStampResponseGenerator respGen =
                new TimeStampResponseGenerator(gen, TSPAlgorithms.ALLOWED);
        TimeStampResponse resp = respGen.generate(req, BigInteger.valueOf(5678L), genTime);
        TimeStampToken token = resp.getTimeStampToken();
        return token.getEncoded();
    }

    @SuppressWarnings("unused")
    private static void touchInstantImport() {
        Instant.now();
    }
}
