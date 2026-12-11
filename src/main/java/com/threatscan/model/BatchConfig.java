package com.threatscan.model;

/**
 * Immutable concurrency configuration for batch analysis execution.
 */
public record BatchConfig(
        int workerCount,
        int queueCapacity,
        long perItemTimeoutMs,
        long cancelGraceMs
) {
    public static final int DEFAULT_QUEUE_CAPACITY = 256;
    public static final long DEFAULT_PER_ITEM_TIMEOUT_MS = 10_000L;
    public static final long DEFAULT_CANCEL_GRACE_MS = 500L;

    public BatchConfig {
        if (workerCount < 1) {
            throw new IllegalArgumentException("workerCount must be at least 1");
        }
        if (queueCapacity < 1) {
            throw new IllegalArgumentException("queueCapacity must be at least 1");
        }
        if (perItemTimeoutMs < 1) {
            throw new IllegalArgumentException("perItemTimeoutMs must be at least 1");
        }
        if (cancelGraceMs < 0) {
            throw new IllegalArgumentException("cancelGraceMs cannot be negative");
        }
    }

    public static int defaultWorkerCount() {
        return Math.max(2, Math.min(8, Runtime.getRuntime().availableProcessors()));
    }

    public static BatchConfig defaults() {
        return new BatchConfig(
                defaultWorkerCount(),
                DEFAULT_QUEUE_CAPACITY,
                DEFAULT_PER_ITEM_TIMEOUT_MS,
                DEFAULT_CANCEL_GRACE_MS
        );
    }

    public BatchConfig withWorkerCount(int workerCount) {
        return new BatchConfig(workerCount, queueCapacity, perItemTimeoutMs, cancelGraceMs);
    }

    public BatchConfig withQueueCapacity(int queueCapacity) {
        return new BatchConfig(workerCount, queueCapacity, perItemTimeoutMs, cancelGraceMs);
    }

    public BatchConfig withPerItemTimeoutMs(long perItemTimeoutMs) {
        return new BatchConfig(workerCount, queueCapacity, perItemTimeoutMs, cancelGraceMs);
    }

    public BatchConfig withCancelGraceMs(long cancelGraceMs) {
        return new BatchConfig(workerCount, queueCapacity, perItemTimeoutMs, cancelGraceMs);
    }
}
