package com.waf.zerotrustgateway.core.response;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class DataLeakScannerTest {

    @Test
    void findsAndMasksValidCardNumbers() {
        String json = "{\"card\":\"4111 1111 1111 1111\",\"amex\":\"378282246310005\"}";
        DataLeakScanner.Result r = DataLeakScanner.scan(json, true);
        assertThat(r.findings()).extracting(DataLeakScanner.Finding::kind)
                .containsExactly(DataLeakScanner.Kind.CARD_NUMBER, DataLeakScanner.Kind.CARD_NUMBER);
        assertThat(r.masked()).isEqualTo("{\"card\":\"**** **** **** 1111\",\"amex\":\"***********0005\"}");
        assertThat(r.masked()).hasSameSizeAs(json);
    }

    @Test
    void ignoresNumbersThatAreNotCards() {
        // Fails Luhn, timestamps, ids, phone numbers, decimal values.
        String text = "{\"order\":4111111111111112,\"ts\":1734825600000,\"id\":\"9876543210123456\","
                + "\"phone\":\"+44 20 7946 0958\",\"amount\":4111111111111.111}";
        assertThat(DataLeakScanner.scan(text, true).found()).isFalse();
    }

    @Test
    void findsStackTracesAndSqlErrors() {
        String java = "Internal error\njava.lang.NullPointerException: x\n\tat com.shop.OrderService.place(OrderService.java:42)\n";
        assertThat(DataLeakScanner.scan(java, false).findings()).extracting(DataLeakScanner.Finding::kind)
                .containsExactly(DataLeakScanner.Kind.STACK_TRACE);
        assertThat(DataLeakScanner.scan("Traceback (most recent call last):\n  File \"app.py\"", false).found()).isTrue();
        assertThat(DataLeakScanner.scan("You have an error in your SQL syntax; check the manual", false).findings())
                .extracting(DataLeakScanner.Finding::kind).containsExactly(DataLeakScanner.Kind.SQL_ERROR);
        assertThat(DataLeakScanner.scan("ERROR: ORA-00933: SQL command not properly ended", false).found()).isTrue();
    }

    @Test
    void ordinaryContentIsClean() {
        assertThat(DataLeakScanner.scan("<html><body>Order 12345 shipped at 2026-12-21. Total 49.99</body></html>", true)
                .found()).isFalse();
    }
}
