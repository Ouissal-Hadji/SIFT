package com.threatscan.service;

import com.threatscan.model.BatchSummary;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe, bounded, in-memory history of completed or cancelled scan batches.
 * Returns immutable snapshots so concurrent readers never observe partial updates.
 */
public class ScanHistoryService {

    public static final int DEFAULT_MAX_BATCHES = 50;

    private final int maxBatches;
    private final ReadWriteLock lock = new ReentrantReadWriteLock();
    private final Deque<BatchSummary> batches = new ArrayDeque<>();

    private long totalBatchesRecorded;
    private long totalItemsProcessed;
    private long totalCompleted;
    private long totalFailed;
    private long totalCancelled;
    private long totalTimedOut;
    private long totalLow;
    private long totalMedium;
    private long totalHigh;
    private long totalNotVerified;

    public record HistoryStats(
            long totalBatchesRecorded,
            int retainedBatches,
            long totalItemsProcessed,
            long totalCompleted,
            long totalFailed,
            long totalCancelled,
            long totalTimedOut,
            long totalLow,
            long totalMedium,
            long totalHigh,
            long totalNotVerified
    ) {}

    public ScanHistoryService() {
        this(DEFAULT_MAX_BATCHES);
    }

    public ScanHistoryService(int maxBatches) {
        if (maxBatches < 1) {
            throw new IllegalArgumentException("maxBatches must be at least 1");
        }
        this.maxBatches = maxBatches;
    }

    public void record(BatchSummary summary) {
        Objects.requireNonNull(summary, "summary");
        lock.writeLock().lock();
        try {
            while (batches.size() >= maxBatches) {
                batches.removeFirst();
            }
            batches.addLast(summary);
            totalBatchesRecorded++;
            totalItemsProcessed += summary.totalItems();
            totalCompleted += summary.completedCount();
            totalFailed += summary.failedCount();
            totalCancelled += summary.cancelledCount();
            totalTimedOut += summary.timedOutCount();
            totalLow += summary.lowCount();
            totalMedium += summary.mediumCount();
            totalHigh += summary.highCount();
            totalNotVerified += summary.notVerifiedCount();
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** Returns an immutable snapshot of retained batches in chronological (oldest-first) order. */
    public List<BatchSummary> getHistory() {
        lock.readLock().lock();
        try {
            return List.copyOf(batches);
        } finally {
            lock.readLock().unlock();
        }
    }

    public Optional<BatchSummary> getLatest() {
        lock.readLock().lock();
        try {
            return Optional.ofNullable(batches.peekLast());
        } finally {
            lock.readLock().unlock();
        }
    }

    public HistoryStats getStats() {
        lock.readLock().lock();
        try {
            return new HistoryStats(
                    totalBatchesRecorded,
                    batches.size(),
                    totalItemsProcessed,
                    totalCompleted,
                    totalFailed,
                    totalCancelled,
                    totalTimedOut,
                    totalLow,
                    totalMedium,
                    totalHigh,
                    totalNotVerified
            );
        } finally {
            lock.readLock().unlock();
        }
    }

    public int size() {
        lock.readLock().lock();
        try {
            return batches.size();
        } finally {
            lock.readLock().unlock();
        }
    }

    public int getMaxBatches() {
        return maxBatches;
    }

    /** Clears retained batch snapshots and resets aggregate counters to zero. */
    public void clear() {
        lock.writeLock().lock();
        try {
            batches.clear();
            totalBatchesRecorded = 0;
            totalItemsProcessed = 0;
            totalCompleted = 0;
            totalFailed = 0;
            totalCancelled = 0;
            totalTimedOut = 0;
            totalLow = 0;
            totalMedium = 0;
            totalHigh = 0;
            totalNotVerified = 0;
        } finally {
            lock.writeLock().unlock();
        }
    }
}
