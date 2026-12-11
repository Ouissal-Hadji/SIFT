package com.threatscan.model;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanResultTest {

    private final ThreatItem sampleItem = new ThreatItem(1, InputType.URL, "https://example.com");

    @Test
    void doneProducesCompletedOutcomeAndDoneStatus() {
        ScanResult result = ScanResult.done(sampleItem, 2, RiskLevel.LOW, List.of("Clean URL"));
        assertEquals(ScanOutcome.COMPLETED, result.getOutcome());
        assertEquals(Status.DONE, result.getStatus());
        assertEquals(RiskLevel.LOW, result.getRisk());
        assertEquals(2, result.getScore());
        assertEquals(List.of("Clean URL"), result.getReasons());
    }

    @Test
    void doneFiltersNullReasonsSafely() {
        List<String> raw = Arrays.asList("Reason A", null, "Reason B");
        ScanResult result = ScanResult.done(sampleItem, 3, RiskLevel.MEDIUM, raw);
        assertEquals(List.of("Reason A", "Reason B"), result.getReasons());
        assertEquals(ScanOutcome.COMPLETED, result.getOutcome());
    }

    @Test
    void doneWithNullOrNotVerifiedRiskFallsBackToFailedNotVerified() {
        ScanResult rNull = ScanResult.done(sampleItem, 0, null, List.of());
        assertEquals(RiskLevel.NOT_VERIFIED, rNull.getRisk());
        assertEquals(Status.ERROR, rNull.getStatus());
        assertEquals(ScanOutcome.FAILED, rNull.getOutcome());

        ScanResult rNotVerified = ScanResult.done(sampleItem, 0, RiskLevel.NOT_VERIFIED, List.of());
        assertEquals(RiskLevel.NOT_VERIFIED, rNotVerified.getRisk());
        assertEquals(Status.ERROR, rNotVerified.getStatus());
        assertEquals(ScanOutcome.FAILED, rNotVerified.getOutcome());
    }

    @Test
    void notVerifiedHandlesNullAndBlankReasonWithoutNpe() {
        ScanResult nullReason = ScanResult.notVerified(sampleItem, null);
        assertEquals(RiskLevel.NOT_VERIFIED, nullReason.getRisk());
        assertEquals(Status.ERROR, nullReason.getStatus());
        assertEquals(ScanOutcome.FAILED, nullReason.getOutcome());
        assertFalse(nullReason.getMessage().isBlank());
        assertEquals(1, nullReason.getReasons().size());

        ScanResult blankReason = ScanResult.notVerified(sampleItem, "   ");
        assertEquals(RiskLevel.NOT_VERIFIED, blankReason.getRisk());
        assertEquals(ScanOutcome.FAILED, blankReason.getOutcome());
        assertFalse(blankReason.getMessage().isBlank());
    }

    @Test
    void failedCancelledAndTimedOutAreDistinctAndNeverLow() {
        ScanResult failed = ScanResult.failed(sampleItem, "Network failure");
        ScanResult cancelled = ScanResult.cancelled(sampleItem);
        ScanResult timedOut = ScanResult.timedOut(sampleItem, 10_000);

        assertEquals(ScanOutcome.FAILED, failed.getOutcome());
        assertEquals(ScanOutcome.CANCELLED, cancelled.getOutcome());
        assertEquals(ScanOutcome.TIMED_OUT, timedOut.getOutcome());

        for (ScanResult r : List.of(failed, cancelled, timedOut)) {
            assertEquals(Status.ERROR, r.getStatus());
            assertEquals(RiskLevel.NOT_VERIFIED, r.getRisk());
            assertEquals(0, r.getScore());
        }

        assertEquals("Cancelled", cancelled.getMessage());
        assertTrue(timedOut.getMessage().contains("10000"));
    }

    @Test
    void parseResultAcceptsNullListsSafely() {
        ParseResult parsed = new ParseResult(null, null, null);
        assertTrue(parsed.getItems().isEmpty());
        assertTrue(parsed.getErrors().isEmpty());
        assertTrue(parsed.getInvalidResults().isEmpty());
        assertThrows(UnsupportedOperationException.class, () -> parsed.getItems().add(sampleItem));
    }
}
