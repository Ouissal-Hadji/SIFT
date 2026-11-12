package com.threatscan.model;

import java.util.List;
import java.util.Objects;

/** Result of analyzing one ThreatItem. Immutable. */
public final class ScanResult {
    private final ThreatItem item;
    private final int score;
    private final RiskLevel risk;
    private final Status status;
    private final List<String> reasons;
    private final String message;

    private ScanResult(ThreatItem item, int score, RiskLevel risk, Status status,
                       List<String> reasons, String message) {
        this.item = Objects.requireNonNull(item, "item");
        this.score = score;
        this.risk = risk;
        this.status = status;
        this.reasons = reasons == null ? List.of() : List.copyOf(reasons);
        this.message = message == null ? "" : message;
    }

    /** Successful analysis. */
    public static ScanResult done(ThreatItem item, int score, RiskLevel risk, List<String> reasons) {
        if (risk == null || risk == RiskLevel.NOT_VERIFIED) {
            return notVerified(item, "Analyzer returned no valid risk level");
        }
        return new ScanResult(item, score, risk, Status.DONE, reasons, "");
    }

    /** The check could not be completed (timeout, error, cancelled). Never "safe". */
    public static ScanResult notVerified(ThreatItem item, String reason) {
        return new ScanResult(item, 0, RiskLevel.NOT_VERIFIED, Status.ERROR, List.of(reason), reason);
    }

    public ThreatItem getItem() { return item; }
    public int getScore() { return score; }
    public RiskLevel getRisk() { return risk; }
    public Status getStatus() { return status; }
    public List<String> getReasons() { return reasons; }
    public String getMessage() { return message; }

    @Override
    public String toString() {
        return item + " -> " + risk + (reasons.isEmpty() ? "" : " " + reasons);
    }
}