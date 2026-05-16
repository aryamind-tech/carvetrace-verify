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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Date;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.Test;

class SignerTrustStoreTest {

    @Test
    void emptyStartsEmpty() {
        SignerTrustStore s = SignerTrustStore.empty();
        assertTrue(s.isEmpty());
        assertEquals(0, s.toTrustAnchors().size());
    }

    @Test
    void addCertificateBumpsCount() throws Exception {
        SignerTrustStore s = SignerTrustStore.empty();
        s.addCertificate(generateSelfSigned("cn=Test Root,o=Test,c=US"));
        assertFalse(s.isEmpty());
        assertEquals(1, s.toTrustAnchors().size());
    }

    @Test
    void fromKeyStoreLoadsTrustedCertEntries() throws Exception {
        X509Certificate cert = generateSelfSigned("cn=Root,o=Test,c=US");
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setCertificateEntry("root", cert);
        SignerTrustStore store = SignerTrustStore.fromKeyStore(ks);
        assertEquals(1, store.certificates().size());
        assertEquals(cert, store.certificates().get(0));
    }

    @Test
    void toKeyStoreRoundTrips() throws Exception {
        X509Certificate cert = generateSelfSigned("cn=Round,o=Trip,c=US");
        SignerTrustStore s = SignerTrustStore.empty().addCertificate(cert);
        KeyStore ks = s.toKeyStore();
        assertEquals(1, ks.size());
    }

    @Test
    void anchorSubjectMatchesCertSubject() throws Exception {
        X509Certificate cert = generateSelfSigned("cn=Anchor,o=Test,c=US");
        SignerTrustStore s = SignerTrustStore.empty().addCertificate(cert);
        java.security.cert.TrustAnchor a = s.toTrustAnchors().iterator().next();
        assertEquals(cert, a.getTrustedCert());
    }

    /** Generate a tiny self-signed EC P-256 cert for trust-store tests. */
    static X509Certificate generateSelfSigned(String dn) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        X500Principal subject = new X500Principal(dn);
        Instant now = Instant.now();
        X509v3CertificateBuilder builder =
                new JcaX509v3CertificateBuilder(
                        subject,
                        BigInteger.valueOf(System.currentTimeMillis()),
                        Date.from(now.minusSeconds(60)),
                        Date.from(now.plusSeconds(3600 * 24 * 365)),
                        subject,
                        kp.getPublic());
        ContentSigner signer =
                new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate());
        return new JcaX509CertificateConverter().getCertificate(builder.build(signer));
    }
}
