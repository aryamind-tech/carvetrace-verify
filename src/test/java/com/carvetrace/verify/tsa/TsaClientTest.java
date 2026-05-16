/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.util.CollectionStore;
import org.junit.jupiter.api.Test;

class TsaClientTest {

    /**
     * Spin up an in-process RFC 3161 TSA HTTP server backed by a self-issued cert. Returns the URL
     * to point a {@link TsaClient} at.
     */
    private static class InProcessTsa implements AutoCloseable {
        final HttpServer server;
        final TimeStampTokenGenerator generator;
        final Instant fixedGenTime;

        InProcessTsa(int httpStatus, boolean returnEmptyBody) throws Exception {
            this.fixedGenTime = Instant.parse("2026-05-15T12:00:00Z");
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            KeyPair kp = kpg.generateKeyPair();
            X500Name subject = new X500Name("CN=InProc Test TSA, O=carvetrace");
            BigInteger serial = BigInteger.valueOf(System.nanoTime());
            JcaX509v3CertificateBuilder cb =
                    new JcaX509v3CertificateBuilder(
                            subject,
                            serial,
                            Date.from(fixedGenTime.minus(Duration.ofDays(30))),
                            Date.from(fixedGenTime.plus(Duration.ofDays(365))),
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
            ContentSigner signer =
                    new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate());
            X509CertificateHolder holder = cb.build(signer);
            X509Certificate cert = new JcaX509CertificateConverter().getCertificate(holder);

            DigestCalculatorProvider digCalc = new JcaDigestCalculatorProviderBuilder().build();
            this.generator =
                    new TimeStampTokenGenerator(
                            new JcaSignerInfoGeneratorBuilder(digCalc).build(signer, holder),
                            digCalc.get(
                                    new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                                            TSPAlgorithms.SHA256)),
                            new ASN1ObjectIdentifier("1.2.3.4.5"));
            this.generator.addCertificates(new CollectionStore<>(java.util.List.of(holder)));

            this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            this.server.createContext(
                    "/tsa",
                    exchange -> {
                        try {
                            if (httpStatus != 200) {
                                exchange.sendResponseHeaders(httpStatus, -1);
                                exchange.close();
                                return;
                            }
                            byte[] reqBytes = exchange.getRequestBody().readAllBytes();
                            if (returnEmptyBody) {
                                byte[] body = new byte[] {0};
                                exchange.getResponseHeaders()
                                        .add("Content-Type", "application/timestamp-reply");
                                exchange.sendResponseHeaders(200, body.length);
                                try (OutputStream os = exchange.getResponseBody()) {
                                    os.write(body);
                                }
                                return;
                            }
                            TimeStampRequest req = new TimeStampRequest(reqBytes);
                            TimeStampResponseGenerator gen =
                                    new TimeStampResponseGenerator(
                                            generator, TSPAlgorithms.ALLOWED);
                            byte[] respBytes =
                                    gen.generate(
                                                    req,
                                                    BigInteger.valueOf(System.nanoTime()),
                                                    Date.from(fixedGenTime))
                                            .getEncoded();
                            exchange.getResponseHeaders()
                                    .add("Content-Type", "application/timestamp-reply");
                            exchange.sendResponseHeaders(200, respBytes.length);
                            try (OutputStream os = exchange.getResponseBody()) {
                                os.write(respBytes);
                            }
                        } catch (Exception e) {
                            try {
                                exchange.sendResponseHeaders(500, -1);
                            } catch (IOException ignored) {
                            }
                            exchange.close();
                        }
                    });
            this.server.start();
        }

        String url() {
            return "http://127.0.0.1:" + server.getAddress().getPort() + "/tsa";
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }

    private static byte[] sha256(byte[] in) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(in);
    }

    @Test
    void request_token_against_in_process_tsa() throws Exception {
        try (InProcessTsa tsa = new InProcessTsa(200, false)) {
            TsaClient client =
                    TsaClient.builder()
                            .addProvider("inproc", tsa.url())
                            .timeout(Duration.ofSeconds(5))
                            .build();
            byte[] digest = sha256("hello world".getBytes());
            TsaClient.TsaResult result = client.requestToken(digest);
            assertEquals("inproc", result.provider());
            assertNotNull(result.tokenDer());
            assertTrue(result.tokenDer().length > 100);
            // Round-trip through TimeStampToken to check it's a valid CMS structure.
            TimeStampToken parsed =
                    new TimeStampToken(new org.bouncycastle.cms.CMSSignedData(result.tokenDer()));
            assertNotNull(parsed.getTimeStampInfo());
            assertEquals(
                    "2026-05-15T12:00:00Z",
                    parsed.getTimeStampInfo().getGenTime().toInstant().toString());
        }
    }

    @Test
    void multi_provider_failover() throws Exception {
        try (InProcessTsa good = new InProcessTsa(200, false);
                InProcessTsa bad = new InProcessTsa(500, false)) {
            TsaClient client =
                    TsaClient.builder()
                            .addProvider("bad", bad.url())
                            .addProvider("good", good.url())
                            .timeout(Duration.ofSeconds(5))
                            .build();
            byte[] digest = sha256("payload".getBytes());
            TsaClient.TsaResult result = client.requestToken(digest);
            assertEquals(
                    "good",
                    result.provider(),
                    "client MUST fail over to the second provider when the first returns 500");
        }
    }

    @Test
    void all_providers_failed_throws() throws Exception {
        try (InProcessTsa bad1 = new InProcessTsa(500, false);
                InProcessTsa bad2 = new InProcessTsa(503, false)) {
            TsaClient client =
                    TsaClient.builder()
                            .addProvider("bad1", bad1.url())
                            .addProvider("bad2", bad2.url())
                            .timeout(Duration.ofSeconds(5))
                            .build();
            byte[] digest = sha256("x".getBytes());
            TsaException ex = assertThrows(TsaException.class, () -> client.requestToken(digest));
            assertTrue(ex.getMessage().contains("2 TSA providers failed"));
        }
    }

    @Test
    void no_providers_configured_throws() {
        TsaClient client = TsaClient.builder().build();
        TsaException ex = assertThrows(TsaException.class, () -> client.requestToken(new byte[32]));
        assertTrue(ex.getMessage().contains("no TSA providers configured"));
    }

    @Test
    void wrong_digest_size_rejected() {
        TsaClient client = TsaClient.builder().addProvider("x", "http://localhost:0/").build();
        assertThrows(IllegalArgumentException.class, () -> client.requestToken(new byte[16]));
    }
}
