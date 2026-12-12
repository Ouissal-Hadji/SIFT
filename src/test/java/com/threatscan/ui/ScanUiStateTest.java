package com.threatscan.ui;

import com.threatscan.model.BatchSummary;
import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanUiStateTest {

    @Test
    void progressAndItemUpdatesNeverOverwriteCancellingStatus() {
        ScanUiState state = new ScanUiState();
        state.beginParsing("Reading CSV file sample.csv...");
        assertEquals(ScanUiState.Phase.PARSING, state.getPhase());
        assertFalse(state.isCancelling());

        state.onBatchStarted(100);
        assertEquals(ScanUiState.Phase.RUNNING, state.getPhase());
        assertTrue(state.isBatchRunning());

        state.requestCancel();
        assertEquals(ScanUiState.Phase.CANCELLING, state.getPhase());
        assertTrue(state.isCancelling());
        assertEquals(ScanUiState.CANCELLING_STATUS_TEXT, state.getDisplayedStatusText());

        // Subsequent item-started and progress ticks must never overwrite the Cancelling status
        state.onItemStarted(5);
        assertTrue(state.isCancelling());
        assertEquals(ScanUiState.CANCELLING_STATUS_TEXT, state.getDisplayedStatusText());

        state.onProgress(25, 100);
        assertEquals(25, state.getLatestDone());
        assertEquals(100, state.getLatestTotal());
        assertTrue(state.isCancelling());
        assertEquals(ScanUiState.CANCELLING_STATUS_TEXT, state.getDisplayedStatusText());

        state.onProgress(50, 100);
        assertTrue(state.isCancelling());
        assertEquals(ScanUiState.CANCELLING_STATUS_TEXT, state.getDisplayedStatusText());

        BatchSummary cancelled = buildSummary(10, 3, 7, 0, true);
        state.onBatchFinished(cancelled);
        assertEquals(ScanUiState.Phase.IDLE, state.getPhase());
        assertFalse(state.isBusy());
        assertFalse(state.isBatchRunning());
        assertFalse(state.isCancelling());
    }

    @Test
    void cancellingDuringParsingIsPreservedWhenOnBatchStartedArrives() {
        ScanUiState state = new ScanUiState();
        state.beginParsing("Reading CSV file large.csv...");
        assertTrue(state.isBusy());
        assertFalse(state.isBatchRunning());

        state.requestCancel();
        assertTrue(state.isCancelling());
        assertEquals(ScanUiState.CANCELLING_STATUS_TEXT, state.getDisplayedStatusText());

        // If onBatchStarted arrives right as parsing finishes, cancellation must NOT be reset
        state.onBatchStarted(500);
        assertEquals(ScanUiState.Phase.CANCELLING, state.getPhase());
        assertTrue(state.isCancelling());
        assertTrue(state.isBatchRunning());
        assertEquals(ScanUiState.CANCELLING_STATUS_TEXT, state.getDisplayedStatusText());

        state.onProgress(10, 500);
        assertTrue(state.isCancelling());
        assertEquals(ScanUiState.CANCELLING_STATUS_TEXT, state.getDisplayedStatusText());
    }

    @Test
    void cancelledBatchNeverDisplaysAsOneHundredPercentCompletedAndKeepsCountsAccurate() {
        // Partially cancelled + failed batch (3 completed, 6 cancelled, 1 failed out of 10)
        BatchSummary partialCancelled = buildSummary(10, 3, 6, 1, true);
        assertEquals(0.3, ScanUiState.progressBarValue(partialCancelled), 1e-6);
        String partialLabel = ScanUiState.formatProgressCountLabel(partialCancelled);
        assertEquals("3 of 10 completed (30%), 6 cancelled, 1 failed", partialLabel);
        assertFalse(partialLabel.contains("100%"));

        // Fully cancelled batch (0 completed, 5 cancelled out of 5)
        BatchSummary allCancelled = buildSummary(5, 0, 5, 0, true);
        assertEquals(0.0, ScanUiState.progressBarValue(allCancelled), 1e-6);
        assertEquals("0 of 5 completed (0%), 5 cancelled", ScanUiState.formatProgressCountLabel(allCancelled));

        // Cancelled before any items started (0 items)
        Instant now = Instant.now();
        BatchSummary preStartCancelled = BatchSummary.fromResults(0L, now, now, 4, true, List.of());
        assertEquals(0.0, ScanUiState.progressBarValue(preStartCancelled), 1e-6);
        assertEquals("Cancelled before processing started", ScanUiState.formatProgressCountLabel(preStartCancelled));

        // Non-cancelled mixed batch (3 completed, 2 failed out of 5)
        BatchSummary mixedFailed = buildSummary(5, 3, 0, 2, false);
        assertEquals(0.6, ScanUiState.progressBarValue(mixedFailed), 1e-6);
        assertEquals("3 of 5 completed (60%), 2 failed", ScanUiState.formatProgressCountLabel(mixedFailed));

        // Normal 100% successful batch (5 completed, 0 cancelled, 0 failed)
        BatchSummary allCompleted = buildSummary(5, 5, 0, 0, false);
        assertEquals(1.0, ScanUiState.progressBarValue(allCompleted), 1e-6);
        assertEquals("5 of 5 completed (0 remaining, 100%)", ScanUiState.formatProgressCountLabel(allCompleted));
    }

    private static BatchSummary buildSummary(
            int total, int completed, int cancelled, int failed, boolean batchCancelled) {
        List<ScanResult> results = new ArrayList<>(total);
        int id = 1;
        for (int i = 0; i < completed; i++) {
            ThreatItem item = new ThreatItem(id++, InputType.URL, "https://ok-" + id + ".example");
            results.add(ScanResult.done(item, 0, RiskLevel.LOW, List.of()));
        }
        for (int i = 0; i < cancelled; i++) {
            ThreatItem item = new ThreatItem(id++, InputType.URL, "https://cancel-" + id + ".example");
            results.add(ScanResult.cancelled(item));
        }
        for (int i = 0; i < failed; i++) {
            ThreatItem item = new ThreatItem(id++, InputType.URL, "ht!tp://bad-" + id);
            results.add(ScanResult.failed(item, "Malformed URL"));
        }
        Instant now = Instant.now();
        return BatchSummary.fromResults(1L, now, now, 4, batchCancelled, results);
    }
}
