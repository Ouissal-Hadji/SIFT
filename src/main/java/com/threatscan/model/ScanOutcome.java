package com.threatscan.model;

/**
 * Terminal outcome category for a processed ThreatItem.
 * Keeps normal completion distinct from failures, cancellations, and timeouts.
 */
public enum ScanOutcome {
    COMPLETED,
    FAILED,
    CANCELLED,
    TIMED_OUT
}
