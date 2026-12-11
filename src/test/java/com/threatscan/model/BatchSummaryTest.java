package com.threatscan.model;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BatchSummaryTest {

    @Test
    void fromResultsTalliesAllOutcomesAndRiskLevelsAccurately() {
        ThreatItem i1 = new ThreatItem(1, InputType.URL, "https://example.com");
        ThreatItem i2 = new ThreatItem(2, InputType.URL, "http://example.com");
        ThreatItem i3 = new ThreatItem(3, InputType.URL, "http://192.168.1.1/login");
        ThreatItem i4 = new ThreatItem(4, InputType.URL, "https://broken.test");
        ThreatItem i5 = new ThreatItem(5, InputType.MESSAGE, "pending");
        ThreatItem i6 = new ThreatItem(6, InputType.MESSAGE, "slow");

        List<ScanResult> inputResults = new ArrayList<>(List.of(
                ScanResult.done(i1, 0, RiskLevel.LOW, List.of()),
                ScanResult.done(i2, 3, RiskLevel.MEDIUM, List.of("HTTP")),
                ScanResult.done(i3, 8, RiskLevel.HIGH, List.of("IP", "login")),
                ScanResult.failed(i4, "IO error"),
                ScanResult.cancelled(i5),
                ScanResult.timedOut(i6, 10_000)
        ));

        Instant start = Instant.parse("2026-12-10T21:00:00Z");
        Instant end = Instant.parse("2026-12-10T21:00:00.250Z");

        BatchSummary summary = BatchSummary.fromResults(42L, start, end, 4, true, inputResults);

        // Defensive copy check
        inputResults.clear();

        assertEquals(42L, summary.batchId());
        assertEquals(250L, summary.durationMs());
        assertEquals(4, summary.workerPoolSize());
        assertEquals(6, summary.totalItems());
        assertEquals(3, summary.completedCount());
        assertEquals(1, summary.failedCount());
        assertEquals(1, summary.cancelledCount());
        assertEquals(1, summary.timedOutCount());
        assertEquals(1, summary.lowCount());
        assertEquals(1, summary.mediumCount());
        assertEquals(1, summary.highCount());
        assertEquals(3, summary.notVerifiedCount());
        assertTrue(summary.batchCancelled());
        assertEquals(6, summary.results().size());
        assertThrows(UnsupportedOperationException.class, () -> summary.results().clear());
    }

    @Test
    void fromResultsAndConstructorRejectListContainingNullElement() {
        Instant start = Instant.parse("2026-12-10T21:00:00Z");
        Instant end = Instant.parse("2026-12-10T21:00:00.100Z");
        ThreatItem item = new ThreatItem(1, InputType.URL, "https://example.com");
        List<ScanResult> withNull = Arrays.asList(ScanResult.done(item, 0, RiskLevel.LOW, List.of()), null);

        assertThrows(NullPointerException.class,
                () -> BatchSummary.fromResults(1L, start, end, 2, false, withNull));
        assertThrows(NullPointerException.class,
                () -> new BatchSummary(1L, start, end, 100L, 2, 2, 1, 0, 0, 0, 1, 0, 0, 0, false, withNull));
    }
}
