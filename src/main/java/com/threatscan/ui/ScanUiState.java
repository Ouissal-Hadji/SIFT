package com.threatscan.ui;

import com.threatscan.model.BatchSummary;

/**
 * Pure-Java state machine managing UI scan phase transitions (IDLE, PARSING, RUNNING, CANCELLING),
 * preserving cancelling status across periodic progress callbacks, and computing accurate final
 * completion progress without over-reporting cancelled batches as 100% completed.
 */
final class ScanUiState {

    enum Phase {
        IDLE,
        PARSING,
        RUNNING,
        CANCELLING
    }

    static final String READY_STATUS_TEXT = "Ready to analyze.";
    static final String CANCELLING_STATUS_TEXT = "Cancellation requested. Stopping pending items...";

    private Phase phase = Phase.IDLE;
    private boolean batchRunning = false;
    private int latestDone = 0;
    private int latestTotal = 0;
    private String nonCancellingStatusText = READY_STATUS_TEXT;

    Phase getPhase() {
        return phase;
    }

    boolean isBusy() {
        return phase != Phase.IDLE;
    }

    boolean isBatchRunning() {
        return batchRunning;
    }

    boolean isCancelling() {
        return phase == Phase.CANCELLING;
    }

    int getLatestDone() {
        return latestDone;
    }

    int getLatestTotal() {
        return latestTotal;
    }

    String getDisplayedStatusText() {
        if (phase == Phase.CANCELLING) {
            return CANCELLING_STATUS_TEXT;
        }
        return nonCancellingStatusText;
    }

    void beginParsing(String statusText) {
        this.phase = Phase.PARSING;
        this.batchRunning = false;
        this.latestDone = 0;
        this.latestTotal = 0;
        this.nonCancellingStatusText = (statusText == null || statusText.isBlank())
                ? "Starting analysis..."
                : statusText;
    }

    void requestCancel() {
        if (phase != Phase.IDLE) {
            this.phase = Phase.CANCELLING;
        }
    }

    /**
     * Transitions into batch execution when items arrive.
     * Deliberately preserves {@link Phase#CANCELLING} if the user requested cancellation
     * during parsing so Cancel buttons and status labels are never reset prematurely.
     */
    void onBatchStarted(int totalItems) {
        int safeTotal = Math.max(0, totalItems);
        this.batchRunning = true;
        this.latestDone = 0;
        this.latestTotal = safeTotal;
        this.nonCancellingStatusText = "Analyzing " + safeTotal
                + (safeTotal == 1 ? " item..." : " items...");
        if (this.phase != Phase.CANCELLING) {
            this.phase = Phase.RUNNING;
        }
    }

    void onItemStarted(int itemId) {
        if (this.phase != Phase.CANCELLING) {
            this.nonCancellingStatusText = "Analyzing item #" + itemId + "...";
        }
    }

    void onProgress(int done, int total) {
        this.latestDone = Math.max(0, done);
        this.latestTotal = Math.max(0, total);
        if (this.phase != Phase.CANCELLING) {
            this.nonCancellingStatusText = "Processed " + this.latestDone + " of " + this.latestTotal + " items.";
        }
    }

    void onBatchFinished(BatchSummary summary) {
        this.phase = Phase.IDLE;
        this.batchRunning = false;
        if (summary != null) {
            this.latestDone = summary.completedCount();
            this.latestTotal = summary.totalItems();
        }
    }

    void onError() {
        this.phase = Phase.IDLE;
        this.batchRunning = false;
        this.latestDone = 0;
        this.latestTotal = 0;
    }

    /**
     * Returns the progress bar fraction [0.0, 1.0] for a finished batch summary.
     * Cancelled, failed, or timed-out items are never counted as completed.
     */
    static double progressBarValue(BatchSummary summary) {
        if (summary == null || summary.totalItems() <= 0) {
            return 0.0;
        }
        if (!summary.batchCancelled() && summary.failedCount() == 0 && summary.timedOutCount() == 0) {
            return 1.0;
        }
        return Math.max(0.0, Math.min(1.0, (double) summary.completedCount() / summary.totalItems()));
    }

    /**
     * Formats an accurate completion count summary for {@link ProgressPanel}.
     * Never reports a cancelled batch as 100% completed unless all items actually completed.
     */
    static String formatProgressCountLabel(BatchSummary summary) {
        if (summary == null) {
            return "Idle";
        }
        int total = summary.totalItems();
        if (total <= 0) {
            return summary.batchCancelled() ? "Cancelled before processing started" : "Idle";
        }
        int completed = summary.completedCount();
        int cancelled = summary.cancelledCount();
        int failed = summary.failedCount();
        int timedOut = summary.timedOutCount();
        int pct = (int) Math.round((100.0 * completed) / total);

        if (!summary.batchCancelled() && cancelled == 0 && failed == 0 && timedOut == 0) {
            return completed + " of " + total + " completed (0 remaining, 100%)";
        }

        StringBuilder sb = new StringBuilder();
        sb.append(completed).append(" of ").append(total).append(" completed (").append(pct).append("%)");
        if (cancelled > 0) {
            sb.append(", ").append(cancelled).append(" cancelled");
        }
        if (failed > 0) {
            sb.append(", ").append(failed).append(" failed");
        }
        if (timedOut > 0) {
            sb.append(", ").append(timedOut).append(" timed out");
        }
        return sb.toString();
    }
}
