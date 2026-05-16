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

import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.api.Test;

class Rfc4514DnTest {

    @Test
    void lowercasesAttributeTypes() {
        // Per CTP_EVIDENCE_DESIGN §3.4 rule 5 the RDN order is preserved as encoded. The
        // X500Principal string parser encodes RDNs in the order given (leaf-first input), but
        // BCStyle (the design-doc-mandated implementation) emits them root-first because that's
        // how X.501 distinguished names are structurally ordered in DER. Tests assert against
        // BCStyle's emission order — root-first.
        X500Principal p = new X500Principal("CN=Acme Co,O=Acme,C=US");
        assertEquals("c=US,o=Acme,cn=Acme Co", Rfc4514Dn.format(p));
    }

    @Test
    void preservesAttributeValueCase() {
        // The attribute VALUE retains its original case; only the TYPE is lowercased.
        X500Principal p = new X500Principal("CN=AAA Certificate Services");
        assertEquals("cn=AAA Certificate Services", Rfc4514Dn.format(p));
    }

    @Test
    void multipleAttributeTypesAcrossRdns() {
        // §3.4 rule 5: RDN order preserved as encoded. When parsing an RFC 2253-style string,
        // X500Principal DER-encodes the RDN sequence in the order most-significant-first (i.e.
        // it reverses the input order). BCStyle emits in DER-encoded order. Net effect: the
        // structural order of RDNs in the rendered string matches the cert's wire encoding.
        // For "C=MA,L=Casablanca,O=Aryamind,CN=Aryamind SARL" input → DER stores
        // [CN=Aryamind SARL, O=Aryamind, L=Casablanca, C=MA] (leaf-first) → BCStyle emits the
        // same → renderer lowercases.
        X500Principal p = new X500Principal("C=MA, L=Casablanca, O=Aryamind, CN=Aryamind SARL");
        assertEquals("cn=Aryamind SARL,o=Aryamind,l=Casablanca,c=MA", Rfc4514Dn.format(p));
    }

    @Test
    void escapesCommaInValue() {
        // RFC 4514 mandates ',' inside an AttributeValue is backslash-escaped.
        X500Principal p = new X500Principal("CN=Foo\\, Bar,O=Baz");
        // BCStyle emits the escaped comma; we just need to confirm our post-pass
        // doesn't strip the escape and that the attribute-type lowercase is applied
        // *only* on the type side of the '='. Root-first emission order.
        String formatted = Rfc4514Dn.format(p);
        assertEquals("o=Baz,cn=Foo\\, Bar", formatted);
    }

    @Test
    void utf8ValuePassesThroughUnchanged() {
        // §3.4 rule 8: non-ASCII characters are emitted directly UTF-8 encoded; no
        // \xx hex escaping; no NFKC normalisation. BCStyle emits root-first.
        X500Principal p = new X500Principal("CN=naïve café,O=ümläütAG,C=DE");
        String formatted = Rfc4514Dn.format(p);
        assertEquals("c=DE,o=ümläütAG,cn=naïve café", formatted);
    }

    @Test
    void lowercaseHelperOnArbitraryRfc4514String() {
        // Direct exercise of the post-pass for OID-style types (which must NOT be
        // lowercased; only alphabetic short names are).
        String in = "2.5.4.3=Example,OU=Engineering,CN=widget";
        String out = Rfc4514Dn.lowercaseAttributeTypes(in);
        assertEquals("2.5.4.3=Example,ou=Engineering,cn=widget", out);
    }
}
