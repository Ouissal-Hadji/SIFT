package com.threatscan.model;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Immutable snapshot summarizing a single batch execution and its item results.
 */
public record BatchSummary(
        long batchId,
        Instant startedAt,
        Instant finishedAt,
        long durationMs,
        int workerPoolSize,
        int totalItems,
        int completedCount,
        int failedCount,
        int cancelledCount,
        int timedOutCount,
        int lowCount,
        int mediumCount,
        int highCount,
        int notVerifiedCount,
        boolean batchCancelled,
        List<ScanResult> results
) {
    public BatchSummary {
        Objects.requireNonNull(startedAt, "startedAt");
        Objects.requireNonNull(finishedAt, "finishedAt");
        if (durationMs < 0) {
            throw new IllegalArgumentException("durationMs cannot be negative");
        }
        if (workerPoolSize < 1) {
            throw new IllegalArgumentException("workerPoolSize must be at least 1");
        }
        if (totalItems < 0) {
            throw new IllegalArgumentException("totalItems cannot be negative");
        }
        results = results == null ? List.of() : List.copyOf(results);
    }

    /**
     * Builds an immutable summary directly from the terminal results of a batch.
     */
    public static BatchSummary fromResults(
            long batchId,
            Instant startedAt,
            Instant finishedAt,
            int workerPoolSize,
            boolean batchCancelled,
            List<ScanResult> results
    ) {
        Objects.requireNonNull(startedAt, "startedAt");
        Objects.requireNonNull(finishedAt, "finishedAt");
        List<ScanResult> safeResults = results == null ? List.of() : List.copyOf(results);

        int completed = 0;
        int failed = 0;
        int cancelled = 0;
        int timedOut = 0;
        int low = 0;
        int medium = 0;
        int high = 0;
        int notVerified = 0;

        for (ScanResult r : safeResults) {
            ScanOutcome outcome = r.getOutcome();
            switch (outcome) {
                case COMPLETED -> completed++;
                case FAILED -> failed++;
                case CANCELLED -> cancelled++;
                case TIMED_OUT -> timedOut++;
            }

            RiskLevel risk = r.getRisk();
            if (risk == null || risk == RiskLevel.NOT_VERIFIED) {
                notVerified++;
            } else {
                switch (risk) {
                    case LOW -> low++;
                    case MEDIUM -> medium++;
                    case HIGH -> high++;
                    case NOT_VERIFIED -> notVerified++;
                }
            }
        }

        long durationMs = Math.max(0L, Duration.between(startedAt, finishedAt).toMillis());
        return new BatchSummary(
                batchId,
                startedAt,
                finishedAt,
                durationMs,
                workerPoolSize,
                safeResults.size(),
                completed,
                failed,
                cancelled,
                timedOut,
                low,
                medium,
                high,
                notVerified,
                batchCancelled,
                safeResults
        );
    }
}
