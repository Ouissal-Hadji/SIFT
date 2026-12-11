package com.threatscan.model;

import java.util.List;
import java.util.Objects;

/** Result of analyzing one ThreatItem. Immutable. */
public final class ScanResult {
    private final ThreatItem item;
    private final int score;
    private final RiskLevel risk;
    private final Status status;
    private final ScanOutcome outcome;
    private final List<String> reasons;
    private final String message;

    private ScanResult(ThreatItem item, int score, RiskLevel risk, Status status,
                       ScanOutcome outcome, List<String> reasons, String message) {
        this.item = Objects.requireNonNull(item, "item");
        this.score = score;
        this.risk = risk;
        this.status = status;
        this.outcome = Objects.requireNonNull(outcome, "outcome");
        this.reasons = sanitizeReasons(reasons);
        this.message = message == null ? "" : message;
    }

    /** Successful analysis. */
    public static ScanResult done(ThreatItem item, int score, RiskLevel risk, List<String> reasons) {
        if (risk == null || risk == RiskLevel.NOT_VERIFIED) {
            return failed(item, "Analyzer returned no valid risk level");
        }
        return new ScanResult(item, score, risk, Status.DONE, ScanOutcome.COMPLETED, reasons, "");
    }

    /** The check could not be completed (general verification failure). Never "safe". */
    public static ScanResult notVerified(ThreatItem item, String reason) {
        String safeReason = (reason == null || reason.isBlank()) ? "Verification failed" : reason;
        return new ScanResult(item, 0, RiskLevel.NOT_VERIFIED, Status.ERROR,
                ScanOutcome.FAILED, List.of(safeReason), safeReason);
    }

    /** The check failed due to an invalid input, analyzer error, or unexpected runtime exception. */
    public static ScanResult failed(ThreatItem item, String reason) {
        String safeReason = (reason == null || reason.isBlank()) ? "Analysis failed" : reason;
        return new ScanResult(item, 0, RiskLevel.NOT_VERIFIED, Status.ERROR,
                ScanOutcome.FAILED, List.of(safeReason), safeReason);
    }

    /** The check was cancelled before completion. Never "safe". */
    public static ScanResult cancelled(ThreatItem item) {
        return new ScanResult(item, 0, RiskLevel.NOT_VERIFIED, Status.ERROR,
                ScanOutcome.CANCELLED, List.of("Cancelled"), "Cancelled");
    }

    /** The check exceeded its execution timeout. Never "safe". */
    public static ScanResult timedOut(ThreatItem item, long timeoutMs) {
        String reason = timeoutMs > 0 ? "Timed out after " + timeoutMs + " ms" : "Timed out";
        return new ScanResult(item, 0, RiskLevel.NOT_VERIFIED, Status.ERROR,
                ScanOutcome.TIMED_OUT, List.of(reason), reason);
    }

    private static List<String> sanitizeReasons(List<String> reasons) {
        if (reasons == null || reasons.isEmpty()) {
            return List.of();
        }
        return reasons.stream()
                .filter(Objects::nonNull)
                .toList();
    }

    public ThreatItem getItem() { return item; }
    public int getScore() { return score; }
    public RiskLevel getRisk() { return risk; }
    public Status getStatus() { return status; }
    public ScanOutcome getOutcome() { return outcome; }
    public List<String> getReasons() { return reasons; }
    public String getMessage() { return message; }

    @Override
    public String toString() {
        return item + " -> " + risk + (reasons.isEmpty() ? "" : " " + reasons);
    }
}