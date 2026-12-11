package com.threatscan.service;

import com.threatscan.model.BatchSummary;
import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanHistoryServiceTest {

    @Test
    void boundedStorageEvictsOldestAndTracksLifetimeCounters() {
        ScanHistoryService history = new ScanHistoryService(3);
        assertEquals(3, history.getMaxBatches());
        assertTrue(history.getLatest().isEmpty());

        for (long id = 1; id <= 5; id++) {
            history.record(sampleSummary(id));
        }

        assertEquals(3, history.size());
        List<BatchSummary> retained = history.getHistory();
        assertEquals(List.of(3L, 4L, 5L), retained.stream().map(BatchSummary::batchId).toList());
        assertEquals(5L, history.getLatest().orElseThrow().batchId());
        assertThrows(UnsupportedOperationException.class, () -> retained.clear());

        ScanHistoryService.HistoryStats stats = history.getStats();
        assertEquals(5L, stats.totalBatchesRecorded());
        assertEquals(3, stats.retainedBatches());
        assertEquals(15L, stats.totalItemsProcessed());
        assertEquals(5L, stats.totalCompleted());
        assertEquals(5L, stats.totalFailed());
        assertEquals(5L, stats.totalCancelled());
        assertEquals(0L, stats.totalTimedOut());
        assertEquals(5L, stats.totalLow());
        assertEquals(10L, stats.totalNotVerified());

        history.clear();
        assertEquals(0, history.size());
        assertTrue(history.getLatest().isEmpty());
        assertEquals(0L, history.getStats().totalBatchesRecorded());
        assertEquals(0L, history.getStats().totalItemsProcessed());
    }

    @Test
    void concurrentWritersAndReadersProduceConsistentSnapshots() throws Exception {
        ScanHistoryService history = new ScanHistoryService(25);
        int writers = 8;
        int readers = 8;
        int writesPerThread = 50;

        ExecutorService pool = Executors.newFixedThreadPool(writers + readers);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch writersDone = new CountDownLatch(writers);

        try {
            List<Future<Void>> futures = new ArrayList<>();

            for (int w = 0; w < writers; w++) {
                final int writerId = w;
                futures.add(pool.submit(() -> {
                    assertTrue(start.await(5, TimeUnit.SECONDS));
                    try {
                        for (int i = 0; i < writesPerThread; i++) {
                            long batchId = (long) writerId * writesPerThread + i + 1;
                            history.record(sampleSummary(batchId));
                        }
                    } finally {
                        writersDone.countDown();
                    }
                    return null;
                }));
            }

            for (int r = 0; r < readers; r++) {
                futures.add(pool.submit(() -> {
                    assertTrue(start.await(5, TimeUnit.SECONDS));
                    while (writersDone.getCount() > 0) {
                        List<BatchSummary> snap = history.getHistory();
                        assertTrue(snap.size() <= 25);
                        ScanHistoryService.HistoryStats stats = history.getStats();
                        assertTrue(stats.retainedBatches() <= 25);
                        assertEquals(
                                stats.totalItemsProcessed(),
                                stats.totalCompleted() + stats.totalFailed()
                                        + stats.totalCancelled() + stats.totalTimedOut()
                        );
                        assertEquals(
                                stats.totalItemsProcessed(),
                                stats.totalLow() + stats.totalMedium()
                                        + stats.totalHigh() + stats.totalNotVerified()
                        );
                    }
                    return null;
                }));
            }

            start.countDown();
            for (Future<Void> f : futures) {
                f.get(15, TimeUnit.SECONDS);
            }

            ScanHistoryService.HistoryStats finalStats = history.getStats();
            assertEquals((long) writers * writesPerThread, finalStats.totalBatchesRecorded());
            assertEquals(25, finalStats.retainedBatches());
            assertEquals(25, history.size());
            assertEquals(400L * 3L, finalStats.totalItemsProcessed());
        } finally {
            pool.shutdownNow();
            pool.awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    @Test
    void rejectsInvalidCapacityAndNullSummary() {
        assertThrows(IllegalArgumentException.class, () -> new ScanHistoryService(0));
        assertThrows(IllegalArgumentException.class, () -> new ScanHistoryService(-5));
        ScanHistoryService history = new ScanHistoryService(5);
        assertThrows(NullPointerException.class, () -> history.record(null));
    }

    private static BatchSummary sampleSummary(long batchId) {
        Instant now = Instant.now();
        ThreatItem i1 = new ThreatItem(1, InputType.URL, "https://example.com");
        ThreatItem i2 = new ThreatItem(2, InputType.URL, "https://broken.example");
        ThreatItem i3 = new ThreatItem(3, InputType.MESSAGE, "cancelled");
        return BatchSummary.fromResults(
                batchId,
                now,
                now.plusMillis(10),
                4,
                true,
                List.of(
                        ScanResult.done(i1, 0, RiskLevel.LOW, List.of("ok")),
                        ScanResult.failed(i2, "error"),
                        ScanResult.cancelled(i3)
                )
        );
    }
}
