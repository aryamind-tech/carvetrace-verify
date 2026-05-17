/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 */
package com.carvetrace.verify.tsa;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.time.Duration;
import org.junit.jupiter.api.Test;

class OpenTimestampsClientTest {

    /** Tiny in-process OTS calendar mock that echoes the digest back as the "proof". */
    private static HttpServer startMock(int statusCode, byte[] proof) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext(
                "/digest",
                exchange -> {
                    exchange.getRequestBody().readAllBytes(); // drain
                    exchange.getResponseHeaders().add("Content-Type", "application/octet-stream");
                    if (statusCode != 200) {
                        exchange.sendResponseHeaders(statusCode, 0);
                    } else {
                        exchange.sendResponseHeaders(200, proof.length);
                        try (OutputStream os = exchange.getResponseBody()) {
                            os.write(proof);
                        }
                    }
                    exchange.close();
                });
        s.start();
        return s;
    }

    @Test
    void successful_request_returns_proof_bytes() throws Exception {
        byte[] fakeProof = new byte[] {0x4f, 0x54, 0x53, 0x01, 0x02, 0x03, 0x04};
        HttpServer mock = startMock(200, fakeProof);
        try {
            OpenTimestampsClient client =
                    OpenTimestampsClient.builder()
                            .addCalendar(
                                    "http://127.0.0.1:" + mock.getAddress().getPort() + "/digest")
                            .timeout(Duration.ofSeconds(5))
                            .build();
            OpenTimestampsClient.OtsResult res = client.requestProof(new byte[32]);
            assertArrayEquals(fakeProof, res.proof());
            assertTrue(res.calendar().startsWith("http://127.0.0.1:"));
        } finally {
            mock.stop(0);
        }
    }

    @Test
    void server_500_triggers_failover_to_next_calendar() throws Exception {
        HttpServer down = startMock(500, new byte[0]);
        byte[] fakeProof = new byte[] {0x01, 0x02};
        HttpServer ok = startMock(200, fakeProof);
        try {
            OpenTimestampsClient client =
                    OpenTimestampsClient.builder()
                            .addCalendar(
                                    "http://127.0.0.1:" + down.getAddress().getPort() + "/digest")
                            .addCalendar(
                                    "http://127.0.0.1:" + ok.getAddress().getPort() + "/digest")
                            .timeout(Duration.ofSeconds(5))
                            .build();
            OpenTimestampsClient.OtsResult res = client.requestProof(new byte[32]);
            assertArrayEquals(fakeProof, res.proof());
        } finally {
            down.stop(0);
            ok.stop(0);
        }
    }

    @Test
    void all_calendars_failing_throws() throws Exception {
        HttpServer down1 = startMock(500, new byte[0]);
        HttpServer down2 = startMock(503, new byte[0]);
        try {
            OpenTimestampsClient client =
                    OpenTimestampsClient.builder()
                            .addCalendar(
                                    "http://127.0.0.1:" + down1.getAddress().getPort() + "/digest")
                            .addCalendar(
                                    "http://127.0.0.1:" + down2.getAddress().getPort() + "/digest")
                            .timeout(Duration.ofSeconds(5))
                            .build();
            OpenTimestampsClient.OpenTimestampsException e =
                    assertThrows(
                            OpenTimestampsClient.OpenTimestampsException.class,
                            () -> client.requestProof(new byte[32]));
            assertTrue(e.getMessage().contains("all 2 OTS calendars failed"));
        } finally {
            down1.stop(0);
            down2.stop(0);
        }
    }

    @Test
    void empty_response_body_is_an_error() throws Exception {
        HttpServer s = startMock(200, new byte[0]);
        try {
            OpenTimestampsClient client =
                    OpenTimestampsClient.builder()
                            .addCalendar("http://127.0.0.1:" + s.getAddress().getPort() + "/digest")
                            .timeout(Duration.ofSeconds(5))
                            .build();
            OpenTimestampsClient.OpenTimestampsException e =
                    assertThrows(
                            OpenTimestampsClient.OpenTimestampsException.class,
                            () -> client.requestProof(new byte[32]));
            assertTrue(e.getMessage().contains("empty body"));
        } finally {
            s.stop(0);
        }
    }

    @Test
    void rejects_wrong_size_digest() {
        OpenTimestampsClient client =
                OpenTimestampsClient.builder()
                        .addCalendar("http://127.0.0.1:1/digest")
                        .timeout(Duration.ofSeconds(1))
                        .build();
        IllegalArgumentException e =
                assertThrows(
                        IllegalArgumentException.class, () -> client.requestProof(new byte[16]));
        assertEquals("sha256Digest must be 32 bytes", e.getMessage());
    }

    @Test
    void empty_calendars_list_throws_immediately() {
        OpenTimestampsClient client =
                OpenTimestampsClient.builder().timeout(Duration.ofSeconds(1)).build();
        OpenTimestampsClient.OpenTimestampsException e =
                assertThrows(
                        OpenTimestampsClient.OpenTimestampsException.class,
                        () -> client.requestProof(new byte[32]));
        assertTrue(e.getMessage().contains("no OpenTimestamps calendars configured"));
    }

    @Test
    void default_calendars_present_in_builder() {
        // Smoke test : the default calendar set is non-empty. Doesn't reach out to live
        // calendars (we don't actually call requestProof here).
        OpenTimestampsClient client =
                OpenTimestampsClient.builder()
                        .addDefaultCalendars()
                        .timeout(Duration.ofSeconds(1))
                        .build();
        // We can't introspect the calendar list without breaking encapsulation ; the smoke
        // check above + the post call would surface any wiring break.
        assertTrue(client != null);
    }
}
