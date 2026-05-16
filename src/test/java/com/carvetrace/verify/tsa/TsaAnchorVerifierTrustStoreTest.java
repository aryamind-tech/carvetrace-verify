/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.carvetrace.protocol.report.proto.TsaAnchor;
import com.carvetrace.verify.anchor.TsaTrustStore;
import com.google.protobuf.ByteString;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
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
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.CollectionStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** v0.1.2 — pins the strict trust-store mode of TsaAnchorVerifier. */
class TsaAnchorVerifierTrustStoreTest {

    private HttpServer server;
    private TsaClient client;
    private X509Certificate tsaCert;

    @BeforeEach
    void setup() throws Exception {
        Instant fixed = Instant.parse("2026-05-15T12:00:00Z");
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        X500Name subject = new X500Name("CN=Trust-Pinned Test TSA");
        BigInteger serial = BigInteger.valueOf(System.nanoTime());
        JcaX509v3CertificateBuilder cb =
                new JcaX509v3CertificateBuilder(
                        subject,
                        serial,
                        Date.from(fixed.minus(Duration.ofDays(30))),
                        Date.from(fixed.plus(Duration.ofDays(365))),
                        subject,
                        kp.getPublic());
        JcaX509ExtensionUtils ext = new JcaX509ExtensionUtils();
        cb.addExtension(
                Extension.subjectKeyIdentifier,
                false,
                ext.createSubjectKeyIdentifier(kp.getPublic()));
        cb.addExtension(
                Extension.extendedKeyUsage,
                true,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate());
        X509CertificateHolder holder = cb.build(signer);
        tsaCert = new JcaX509CertificateConverter().getCertificate(holder);

        DigestCalculatorProvider digCalc = new JcaDigestCalculatorProviderBuilder().build();
        TimeStampTokenGenerator tokenGen =
                new TimeStampTokenGenerator(
                        new JcaSignerInfoGeneratorBuilder(digCalc).build(signer, holder),
                        digCalc.get(
                                new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                                        TSPAlgorithms.SHA256)),
                        new ASN1ObjectIdentifier("1.2.3.4.5"));
        tokenGen.addCertificates(new CollectionStore<>(java.util.List.of(holder)));

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/tsa",
                exchange -> {
                    try {
                        byte[] reqBytes = exchange.getRequestBody().readAllBytes();
                        TimeStampRequest req = new TimeStampRequest(reqBytes);
                        TimeStampResponseGenerator gen =
                                new TimeStampResponseGenerator(tokenGen, TSPAlgorithms.ALLOWED);
                        byte[] resp =
                                gen.generate(
                                                req,
                                                BigInteger.valueOf(System.nanoTime()),
                                                Date.from(fixed))
                                        .getEncoded();
                        exchange.getResponseHeaders()
                                .add("Content-Type", "application/timestamp-reply");
                        exchange.sendResponseHeaders(200, resp.length);
                        try (OutputStream os = exchange.getResponseBody()) {
                            os.write(resp);
                        }
                    } catch (Exception e) {
                        try {
                            exchange.sendResponseHeaders(500, -1);
                        } catch (IOException ignored) {
                        }
                        exchange.close();
                    }
                });
        server.start();
        client =
                TsaClient.builder()
                        .addProvider(
                                "test",
                                "http://127.0.0.1:" + server.getAddress().getPort() + "/tsa")
                        .timeout(Duration.ofSeconds(5))
                        .build();
    }

    @AfterEach
    void teardown() {
        if (server != null) server.stop(0);
    }

    private TsaAnchor anchorFor(byte[] chainRoot) throws Exception {
        TsaClient.TsaResult r = client.requestToken(chainRoot);
        return TsaAnchor.newBuilder()
                .setAnchorTimeHlc(System.currentTimeMillis())
                .setChainHeadAtAnchor(ByteString.copyFrom(chainRoot))
                .setTsaTokenDer(ByteString.copyFrom(r.tokenDer()))
                .setTsaProvider(r.provider())
                .build();
    }

    @Test
    void trust_store_with_matching_cert_verifies() throws Exception {
        byte[] root = MessageDigest.getInstance("SHA-256").digest("the-chain".getBytes());
        TsaAnchor anchor = anchorFor(root);
        TsaTrustStore store = TsaTrustStore.empty().addCertificate(tsaCert);
        TsaAnchorVerifier.AnchorResult r = TsaAnchorVerifier.verify(anchor, root, store);
        assertTrue(r.ok(), () -> "MUST verify ; got: " + r);
        assertEquals(TsaAnchorVerifier.Reason.VERIFIED, r.reason());
    }

    @Test
    void trust_store_without_matching_cert_rejects() throws Exception {
        byte[] root = MessageDigest.getInstance("SHA-256").digest("the-chain".getBytes());
        TsaAnchor anchor = anchorFor(root);
        // Trust store contains a different self-signed cert.
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair other = kpg.generateKeyPair();
        X509CertificateHolder otherHolder =
                new JcaX509v3CertificateBuilder(
                                new X500Name("CN=Other"),
                                BigInteger.ONE,
                                Date.from(Instant.now().minus(Duration.ofDays(1))),
                                Date.from(Instant.now().plus(Duration.ofDays(365))),
                                new X500Name("CN=Other"),
                                other.getPublic())
                        .build(
                                new JcaContentSignerBuilder("SHA256withRSA")
                                        .build(other.getPrivate()));
        X509Certificate otherCert = new JcaX509CertificateConverter().getCertificate(otherHolder);
        TsaTrustStore store = TsaTrustStore.empty().addCertificate(otherCert);
        TsaAnchorVerifier.AnchorResult r = TsaAnchorVerifier.verify(anchor, root, store);
        assertFalse(r.ok());
        assertEquals(TsaAnchorVerifier.Reason.UNTRUSTED_TSA_CERT, r.reason());
    }

    @Test
    void empty_trust_store_falls_back_to_self_validating() throws Exception {
        byte[] root = MessageDigest.getInstance("SHA-256").digest("x".getBytes());
        TsaAnchor anchor = anchorFor(root);
        // Empty trust store : the verifier skips the trust check (treated like null) and
        // only does signature self-validation. The 2-arg overload (no trust store) does
        // the same — we just want to pin behavioural parity.
        TsaTrustStore store = TsaTrustStore.empty();
        TsaAnchorVerifier.AnchorResult r = TsaAnchorVerifier.verify(anchor, root, store);
        assertTrue(r.ok(), () -> "empty trust store MUST behave like self-validating ; got: " + r);
    }

    @Test
    void null_trust_store_is_self_validating_back_compat() throws Exception {
        byte[] root = MessageDigest.getInstance("SHA-256").digest("x".getBytes());
        TsaAnchor anchor = anchorFor(root);
        // 2-arg overload (back-compat) and 3-arg with null both run self-validating mode.
        assertTrue(TsaAnchorVerifier.verify(anchor, root).ok());
        assertTrue(TsaAnchorVerifier.verify(anchor, root, null).ok());
    }
}
