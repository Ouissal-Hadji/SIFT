package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.BatchConfig;
import com.threatscan.model.BatchSummary;
import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.Status;
import com.threatscan.model.ThreatItem;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnalysisServiceConcurrencyTest {

    @Test
    void processesLargeBatchAcrossBoundedQueueWithoutDropsOrRejections() throws Exception {
        BatchConfig config = new BatchConfig(4, 16, 5_000L, 500L);
        RuleBasedAnalyzer analyzer = new RuleBasedAnalyzer();
        AnalysisService service = new AnalysisService(analyzer, config);

        int count = 1_000;
        List<ThreatItem> items = new ArrayList<>(count);
        for (int i = 1; i <= count; i++) {
            if (i % 3 == 0) {
                items.add(new ThreatItem(i, InputType.URL, "http://192.168.1." + (i % 250) + "/login"));
            } else if (i % 3 == 1) {
                items.add(new ThreatItem(i, InputType.URL, "https://www.example.edu/page/" + i));
            } else {
                items.add(new ThreatItem(i, InputType.MESSAGE, "Urgent: account suspended, send password #" + i));
            }
        }

        RecordingListener listener = new RecordingListener();
        try {
            BatchSummary summary = service.analyzeAndSummarize(items, listener);

            assertEquals(count, summary.totalItems());
            assertEquals(count, summary.completedCount());
            assertEquals(0, summary.failedCount());
            assertEquals(0, summary.cancelledCount());
            assertEquals(0, summary.timedOutCount());
            assertFalse(summary.batchCancelled());

            // Exact original input order preserved in BatchSummary
            for (int i = 0; i < count; i++) {
                ScanResult result = summary.results().get(i);
                assertEquals(i + 1, result.getItem().getId());
                ScanResult expected = analyzer.analyze(items.get(i));
                assertEquals(expected.getScore(), result.getScore());
                assertEquals(expected.getRisk(), result.getRisk());
            }

            // Strictly once per item, monotonic progress 1..count, batchFinished strictly last
            assertEquals(count, listener.completedResults.size());
            assertEquals(count, listener.progressUpdates.size());
            for (int i = 0; i < count; i++) {
                assertEquals(i + 1, listener.progressUpdates.get(i));
            }
            assertEquals(1, listener.batchFinishedCount.get());
            assertTrue(listener.finishedAfterAllCompletions.get());
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
            assertEquals(0, service.physicalQueueSize());
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 2, 4, 8})
    void supportsVaryingWorkerPoolSizesDeterministically(int workers) throws Exception {
        BatchConfig config = new BatchConfig(workers, 32, 5_000L, 500L);
        RuleBasedAnalyzer baseAnalyzer = new RuleBasedAnalyzer();
        ThreatAnalyzer mixedAnalyzer = item -> {
            if (item.getId() % 10 == 0) {
                throw new AnalysisException("Simulated failure on #" + item.getId());
            }
            return baseAnalyzer.analyze(item);
        };

        AnalysisService service = new AnalysisService(mixedAnalyzer, config);
        List<ThreatItem> items = new ArrayList<>();
        for (int i = 1; i <= 100; i++) {
            items.add(new ThreatItem(i, InputType.URL,
                    i % 2 == 0 ? "https://example.com/" + i : "http://192.168.1.5/verify"));
        }

        RecordingListener listener = new RecordingListener();
        try {
            BatchSummary summary = service.analyzeAndSummarize(items, listener);
            assertEquals(100, summary.totalItems());
            assertEquals(90, summary.completedCount());
            assertEquals(10, summary.failedCount());
            assertEquals(10, summary.notVerifiedCount());
            assertEquals(workers, summary.workerPoolSize());
            for (ScanResult r : summary.results()) {
                if (r.getItem().getId() % 10 == 0) {
                    assertEquals(ScanOutcome.FAILED, r.getOutcome());
                    assertEquals(RiskLevel.NOT_VERIFIED, r.getRisk());
                    assertEquals(Status.ERROR, r.getStatus());
                } else {
                    assertEquals(ScanOutcome.COMPLETED, r.getOutcome());
                }
            }
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
            assertEquals(0, service.physicalQueueSize());
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void cancelEvictsQueuedTasksPhysicallyAndAllowsSubsequentBatchesCleanly() throws Exception {
        BatchConfig config = new BatchConfig(2, 8, 5_000L, 500L);
        CountDownLatch twoWorkersRunning = new CountDownLatch(2);
        CountDownLatch blockWorkers = new CountDownLatch(1);
        AtomicBoolean secondBatchMode = new AtomicBoolean(false);

        ThreatAnalyzer blockingAnalyzer = item -> {
            if (secondBatchMode.get()) {
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("ok"));
            }
            twoWorkersRunning.countDown();
            try {
                blockWorkers.await(10, TimeUnit.SECONDS);
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("completed"));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AnalysisException("Cancelled", e);
            }
        };

        AnalysisService service = new AnalysisService(blockingAnalyzer, config);
        List<ThreatItem> batch1 = new ArrayList<>();
        for (int i = 1; i <= 40; i++) {
            batch1.add(new ThreatItem(i, InputType.URL, "https://example.com/" + i));
        }

        ExecutorService runner = Executors.newSingleThreadExecutor();
        RecordingListener listener1 = new RecordingListener();
        try {
            Future<BatchSummary> future = runner.submit(() -> service.analyzeAndSummarize(batch1, listener1));
            assertTrue(twoWorkersRunning.await(5, TimeUnit.SECONDS));

            // Allow bounded queue to fill up to capacity before cancelling
            long waitDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (service.physicalQueueSize() < 4 && System.nanoTime() < waitDeadline) {
                Thread.sleep(10);
            }

            service.cancel();
            BatchSummary summary1 = future.get(5, TimeUnit.SECONDS);

            assertTrue(summary1.batchCancelled());
            assertEquals(40, summary1.totalItems());
            assertEquals(40, summary1.cancelledCount());
            assertEquals(0, summary1.lowCount());
            assertEquals(40, summary1.notVerifiedCount());
            assertEquals(40, listener1.completedResults.size());
            assertEquals(1, listener1.batchFinishedCount.get());

            // Physical queue must be empty and all permits restored once interrupted workers exit
            assertEquals(0, service.physicalQueueSize());
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());

            // Batch 2 on the SAME service must not inherit cancellation state
            secondBatchMode.set(true);
            RecordingListener listener2 = new RecordingListener();
            List<ThreatItem> batch2 = List.of(
                    new ThreatItem(1, InputType.URL, "https://a.example"),
                    new ThreatItem(2, InputType.URL, "https://b.example"),
                    new ThreatItem(3, InputType.URL, "https://c.example")
            );
            BatchSummary summary2 = service.analyzeAndSummarize(batch2, listener2);
            assertFalse(summary2.batchCancelled());
            assertEquals(3, summary2.completedCount());
            assertEquals(3, summary2.lowCount());
            assertEquals(config.queueCapacity(), service.availablePermits());
            assertEquals(0, service.physicalQueueSize());
        } finally {
            blockWorkers.countDown();
            runner.shutdownNow();
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void uninterruptibleTaskFinalizesAfterCancelGraceAndHoldsPermitUntilPhysicalExit() throws Exception {
        BatchConfig config = new BatchConfig(1, 4, 10_000L, 150L);
        CountDownLatch workerStarted = new CountDownLatch(1);
        CountDownLatch allowPhysicalExit = new CountDownLatch(1);

        ThreatAnalyzer uninterruptibleAnalyzer = item -> {
            workerStarted.countDown();
            while (allowPhysicalExit.getCount() > 0) {
                try {
                    allowPhysicalExit.await(50, TimeUnit.MILLISECONDS);
                } catch (InterruptedException ignored) {
                    // Deliberately ignore interruption to simulate uninterruptible blocking I/O
                }
            }
            return ScanResult.done(item, 0, RiskLevel.LOW, List.of("late result"));
        };

        AnalysisService service = new AnalysisService(uninterruptibleAnalyzer, config);
        RecordingListener listener = new RecordingListener();
        ExecutorService runner = Executors.newSingleThreadExecutor();

        try {
            List<ThreatItem> items = List.of(
                    new ThreatItem(1, InputType.URL, "https://stuck.example"),
                    new ThreatItem(2, InputType.URL, "https://queued.example")
            );
            Future<BatchSummary> future = runner.submit(() -> service.analyzeAndSummarize(items, listener));
            assertTrue(workerStarted.await(5, TimeUnit.SECONDS));

            service.cancel();
            BatchSummary summary = future.get(3, TimeUnit.SECONDS);

            assertTrue(summary.batchCancelled());
            assertEquals(2, summary.cancelledCount());
            assertEquals(0, summary.lowCount());
            assertEquals(2, listener.completedResults.size());
            assertEquals(1, listener.batchFinishedCount.get());

            // Item 1's worker is STILL physically stuck -> permit must NOT be prematurely released
            assertEquals(config.queueCapacity() - 1, service.availablePermits());

            // Now let the stuck worker physically return and verify permit recovery + zero duplicates
            allowPhysicalExit.countDown();
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
            assertEquals(2, listener.completedResults.size(), "Late worker exit must not emit duplicate result");
        } finally {
            allowPhysicalExit.countDown();
            runner.shutdownNow();
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void perItemTimeoutInterruptsWorkerFinalizesOnceAndDiscardsLateResult() throws Exception {
        BatchConfig config = new BatchConfig(2, 8, 150L, 500L);
        AtomicBoolean interruptibleWorkerWasInterrupted = new AtomicBoolean(false);
        CountDownLatch releaseUninterruptible = new CountDownLatch(1);

        ThreatAnalyzer mixedTimeoutAnalyzer = item -> {
            if (item.getId() == 1) {
                try {
                    Thread.sleep(5_000L);
                    return ScanResult.done(item, 0, RiskLevel.LOW, List.of("should have timed out"));
                } catch (InterruptedException e) {
                    interruptibleWorkerWasInterrupted.set(true);
                    Thread.currentThread().interrupt();
                    throw new AnalysisException("Interrupted", e);
                }
            }
            if (item.getId() == 2) {
                while (releaseUninterruptible.getCount() > 0) {
                    try {
                        releaseUninterruptible.await(50, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException ignored) {
                        // Ignore interruption to test late completion suppression
                    }
                }
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("late safe result"));
            }
            return ScanResult.done(item, 0, RiskLevel.LOW, List.of("fast"));
        };

        AnalysisService service = new AnalysisService(mixedTimeoutAnalyzer, config);
        RecordingListener listener = new RecordingListener();
        List<ThreatItem> items = List.of(
                new ThreatItem(1, InputType.URL, "https://interruptible-slow.example"),
                new ThreatItem(2, InputType.URL, "https://uninterruptible-slow.example"),
                new ThreatItem(3, InputType.URL, "https://fast1.example"),
                new ThreatItem(4, InputType.URL, "https://fast2.example")
        );

        try {
            BatchSummary summary = service.analyzeAndSummarize(items, listener);

            assertFalse(summary.batchCancelled());
            assertEquals(4, summary.totalItems());
            assertEquals(2, summary.timedOutCount());
            assertEquals(2, summary.completedCount());
            assertEquals(2, summary.lowCount());
            assertEquals(2, summary.notVerifiedCount());

            assertEquals(ScanOutcome.TIMED_OUT, summary.results().get(0).getOutcome());
            assertEquals(RiskLevel.NOT_VERIFIED, summary.results().get(0).getRisk());
            assertEquals(ScanOutcome.TIMED_OUT, summary.results().get(1).getOutcome());
            assertEquals(RiskLevel.NOT_VERIFIED, summary.results().get(1).getRisk());
            assertEquals(ScanOutcome.COMPLETED, summary.results().get(2).getOutcome());
            assertEquals(ScanOutcome.COMPLETED, summary.results().get(3).getOutcome());

            assertTrue(interruptibleWorkerWasInterrupted.get(), "Timeout must interrupt worker via Future.cancel(true)");

            // Release late uninterruptible task and verify no duplicate callbacks and full permit recovery
            releaseUninterruptible.countDown();
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
            assertEquals(4, listener.completedResults.size());
        } finally {
            releaseUninterruptible.countDown();
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void listenerReentrancyCallingCancelInsideOnItemCompletedDoesNotDeadlock() throws Exception {
        BatchConfig config = new BatchConfig(4, 8, 5_000L, 300L);
        ThreatAnalyzer slowAnalyzer = item -> {
            try {
                Thread.sleep(item.getId() == 1 ? 5 : 200);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AnalysisException("Cancelled", e);
            }
            return ScanResult.done(item, 0, RiskLevel.LOW, List.of("ok"));
        };

        AnalysisService service = new AnalysisService(slowAnalyzer, config);
        List<ThreatItem> items = new ArrayList<>();
        for (int i = 1; i <= 20; i++) {
            items.add(new ThreatItem(i, InputType.URL, "https://example.com/" + i));
        }

        AtomicInteger completions = new AtomicInteger(0);
        List<Integer> progress = Collections.synchronizedList(new ArrayList<>());
        AtomicInteger finished = new AtomicInteger(0);

        ProgressListener reentrantListener = new ProgressListener() {
            @Override
            public void onBatchStarted(List<ThreatItem> batch) {}

            @Override
            public void onItemStarted(ThreatItem item) {}

            @Override
            public void onItemCompleted(ScanResult result) {
                if (completions.incrementAndGet() == 1) {
                    // Re-enter AnalysisService.cancel() directly from inside callback
                    service.cancel();
                }
            }

            @Override
            public void onProgress(int done, int total) {
                progress.add(done);
            }

            @Override
            public void onBatchFinished() {
                finished.incrementAndGet();
            }

            @Override
            public void onWarning(String message) {}

            @Override
            public void onError(String message) {}
        };

        try {
            BatchSummary summary = service.analyzeAndSummarize(items, reentrantListener);
            assertTrue(summary.batchCancelled());
            assertEquals(20, summary.totalItems());
            assertEquals(20, completions.get());
            assertEquals(1, finished.get());
            assertEquals(20, progress.size());
            for (int i = 0; i < 20; i++) {
                assertEquals(i + 1, progress.get(i));
            }
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void handlesAnalyzerFailuresSafelyAndPropagatesSeriousJvmError() throws Exception {
        BatchConfig config = new BatchConfig(2, 8, 5_000L, 500L);
        ThreatAnalyzer faultyAnalyzer = item -> switch (item.getId()) {
            case 1 -> throw new AnalysisException(null);
            case 2 -> throw new IllegalStateException((String) null);
            case 3 -> null;
            default -> ScanResult.done(item, 1, RiskLevel.LOW, List.of("ok"));
        };

        AnalysisService service = new AnalysisService(faultyAnalyzer, config);
        RecordingListener listener = new RecordingListener();
        try {
            BatchSummary summary = service.analyzeAndSummarize(List.of(
                    new ThreatItem(1, InputType.URL, "https://a.example"),
                    new ThreatItem(2, InputType.URL, "https://b.example"),
                    new ThreatItem(3, InputType.URL, "https://c.example"),
                    new ThreatItem(4, InputType.URL, "https://d.example")
            ), listener);

            assertEquals(3, summary.failedCount());
            assertEquals(1, summary.completedCount());
            for (int i = 0; i < 3; i++) {
                ScanResult r = summary.results().get(i);
                assertEquals(ScanOutcome.FAILED, r.getOutcome());
                assertEquals(RiskLevel.NOT_VERIFIED, r.getRisk());
                assertEquals(Status.ERROR, r.getStatus());
                assertNotEquals(RiskLevel.LOW, r.getRisk());
            }
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }

        // Serious JVM Error must propagate rather than be swallowed as ordinary failure
        AnalysisService errorService = new AnalysisService(item -> {
            throw new AssertionError("Simulated JVM error");
        }, config);
        try {
            assertThrows(AssertionError.class, () -> errorService.analyzeAndSummarize(
                    List.of(new ThreatItem(1, InputType.URL, "https://error.example")),
                    new RecordingListener()
            ));
            waitForPermits(errorService, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), errorService.availablePermits());
        } finally {
            errorService.shutdown();
            assertTrue(errorService.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void executorRejectionAfterShutdownFinalizesEveryItemAsFailedWithoutDropping() throws Exception {
        BatchConfig config = new BatchConfig(2, 4, 5_000L, 500L);
        AnalysisService service = new AnalysisService(new RuleBasedAnalyzer(), config);
        service.shutdown();
        assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));

        RecordingListener listener = new RecordingListener();
        List<ThreatItem> items = List.of(
                new ThreatItem(1, InputType.URL, "https://a.example"),
                new ThreatItem(2, InputType.URL, "https://b.example")
        );

        BatchSummary summary = service.analyzeAndSummarize(items, listener);
        assertEquals(2, summary.totalItems());
        assertEquals(2, summary.failedCount());
        assertEquals(0, summary.lowCount());
        assertEquals(2, listener.completedResults.size());
        assertEquals(1, listener.batchFinishedCount.get());
        assertEquals(config.queueCapacity(), service.availablePermits());
    }

    @Test
    void shutdownDuringActiveBatchDrainsQueueAndTerminatesCleanly() throws Exception {
        BatchConfig config = new BatchConfig(2, 6, 10_000L, 500L);
        CountDownLatch started = new CountDownLatch(2);
        ThreatAnalyzer slow = item -> {
            started.countDown();
            try {
                Thread.sleep(5_000L);
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("done"));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AnalysisException("Cancelled", e);
            }
        };

        AnalysisService service = new AnalysisService(slow, config);
        ExecutorService runner = Executors.newSingleThreadExecutor();
        RecordingListener listener = new RecordingListener();
        List<ThreatItem> items = new ArrayList<>();
        for (int i = 1; i <= 20; i++) {
            items.add(new ThreatItem(i, InputType.URL, "https://example.com/" + i));
        }

        try {
            Future<BatchSummary> future = runner.submit(() -> service.analyzeAndSummarize(items, listener));
            assertTrue(started.await(5, TimeUnit.SECONDS));

            service.shutdown();
            BatchSummary summary = future.get(5, TimeUnit.SECONDS);

            assertTrue(summary.batchCancelled());
            assertEquals(20, summary.cancelledCount());
            assertEquals(0, summary.lowCount());
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
            assertEquals(0, service.physicalQueueSize());
            assertEquals(config.queueCapacity(), service.availablePermits());
        } finally {
            runner.shutdownNow();
        }
    }

    @Test
    void listenerAssertionErrorInOnItemStartedPropagatesPromptlyWithoutTimeoutOrDeadlock() throws Exception {
        // Large perItemTimeoutMs ensures failure is immediate, NOT masked as TIMED_OUT after 10s
        BatchConfig config = new BatchConfig(2, 8, 10_000L, 500L);
        AnalysisService service = new AnalysisService(new RuleBasedAnalyzer(), config);
        AtomicInteger batchFinishedCalls = new AtomicInteger(0);

        ProgressListener throwingListener = new ProgressListener() {
            @Override public void onBatchStarted(List<ThreatItem> items) {}
            @Override public void onItemStarted(ThreatItem item) {
                throw new AssertionError("onItemStarted boom");
            }
            @Override public void onItemCompleted(ScanResult result) {}
            @Override public void onProgress(int done, int total) {}
            @Override public void onBatchFinished() { batchFinishedCalls.incrementAndGet(); }
            @Override public void onWarning(String message) {}
            @Override public void onError(String message) {}
        };

        List<ThreatItem> items = List.of(
                new ThreatItem(1, InputType.URL, "https://a.example"),
                new ThreatItem(2, InputType.URL, "https://b.example"),
                new ThreatItem(3, InputType.URL, "https://c.example")
        );

        try {
            long startNs = System.nanoTime();
            AssertionError err = assertThrows(AssertionError.class,
                    () -> service.analyzeAndSummarize(items, throwingListener));
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);

            assertEquals("onItemStarted boom", err.getMessage());
            assertTrue(elapsedMs < 3_000L, "Error must not stall until 10s per-item timeout; took " + elapsedMs + "ms");
            assertEquals(1, batchFinishedCalls.get());
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
            assertEquals(0, service.physicalQueueSize());
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void listenerAssertionErrorInOnItemCompletedOnProgressAndOnBatchFinishedPropagatesWithoutDeadlock() throws Exception {
        BatchConfig config = new BatchConfig(4, 16, 5_000L, 500L);
        List<ThreatItem> items = new ArrayList<>();
        for (int i = 1; i <= 20; i++) {
            items.add(new ThreatItem(i, InputType.URL, "https://example.com/" + i));
        }

        // 1. onItemCompleted throws AssertionError
        AnalysisService svc1 = new AnalysisService(new RuleBasedAnalyzer(), config);
        AtomicInteger finished1 = new AtomicInteger(0);
        try {
            AssertionError err = assertThrows(AssertionError.class, () -> svc1.analyzeAndSummarize(items, new ProgressListener() {
                @Override public void onBatchStarted(List<ThreatItem> batch) {}
                @Override public void onItemStarted(ThreatItem item) {}
                @Override public void onItemCompleted(ScanResult result) {
                    throw new AssertionError("onItemCompleted boom");
                }
                @Override public void onProgress(int done, int total) {}
                @Override public void onBatchFinished() { finished1.incrementAndGet(); }
                @Override public void onWarning(String message) {}
                @Override public void onError(String message) {}
            }));
            assertEquals("onItemCompleted boom", err.getMessage());
            assertEquals(1, finished1.get());
            waitForPermits(svc1, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), svc1.availablePermits());
        } finally {
            svc1.shutdown();
            assertTrue(svc1.awaitTermination(5, TimeUnit.SECONDS));
        }

        // 2. onProgress throws AssertionError
        AnalysisService svc2 = new AnalysisService(new RuleBasedAnalyzer(), config);
        AtomicInteger finished2 = new AtomicInteger(0);
        try {
            AssertionError err = assertThrows(AssertionError.class, () -> svc2.analyzeAndSummarize(items, new ProgressListener() {
                @Override public void onBatchStarted(List<ThreatItem> batch) {}
                @Override public void onItemStarted(ThreatItem item) {}
                @Override public void onItemCompleted(ScanResult result) {}
                @Override public void onProgress(int done, int total) {
                    throw new AssertionError("onProgress boom");
                }
                @Override public void onBatchFinished() { finished2.incrementAndGet(); }
                @Override public void onWarning(String message) {}
                @Override public void onError(String message) {}
            }));
            assertEquals("onProgress boom", err.getMessage());
            assertEquals(1, finished2.get());
            waitForPermits(svc2, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), svc2.availablePermits());
        } finally {
            svc2.shutdown();
            assertTrue(svc2.awaitTermination(5, TimeUnit.SECONDS));
        }

        // 3. onBatchFinished throws AssertionError
        AnalysisService svc3 = new AnalysisService(new RuleBasedAnalyzer(), config);
        try {
            AssertionError err = assertThrows(AssertionError.class, () -> svc3.analyzeAndSummarize(items, new ProgressListener() {
                @Override public void onBatchStarted(List<ThreatItem> batch) {}
                @Override public void onItemStarted(ThreatItem item) {}
                @Override public void onItemCompleted(ScanResult result) {}
                @Override public void onProgress(int done, int total) {}
                @Override public void onBatchFinished() {
                    throw new AssertionError("onBatchFinished boom");
                }
                @Override public void onWarning(String message) {}
                @Override public void onError(String message) {}
            }));
            assertEquals("onBatchFinished boom", err.getMessage());
            waitForPermits(svc3, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), svc3.availablePermits());
        } finally {
            svc3.shutdown();
            assertTrue(svc3.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void listenerRuntimeExceptionDoesNotBreakBatchExecution() throws Exception {
        BatchConfig config = new BatchConfig(2, 8, 5_000L, 500L);
        AnalysisService service = new AnalysisService(new RuleBasedAnalyzer(), config);
        ProgressListener buggyListener = new ProgressListener() {
            @Override public void onBatchStarted(List<ThreatItem> items) {}
            @Override public void onItemStarted(ThreatItem item) { throw new IllegalStateException("start bug"); }
            @Override public void onItemCompleted(ScanResult result) { throw new IllegalStateException("done bug"); }
            @Override public void onProgress(int done, int total) { throw new IllegalStateException("progress bug"); }
            @Override public void onBatchFinished() { throw new IllegalStateException("finish bug"); }
            @Override public void onWarning(String message) {}
            @Override public void onError(String message) {}
        };

        try {
            BatchSummary summary = service.analyzeAndSummarize(List.of(
                    new ThreatItem(1, InputType.URL, "https://example.com"),
                    new ThreatItem(2, InputType.URL, "http://192.168.1.50/login")
            ), buggyListener);
            assertEquals(2, summary.totalItems());
            assertEquals(2, summary.completedCount());
            assertFalse(summary.batchCancelled());
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void coordinatorInterruptionDuringActiveBatchRestoresInterruptAndNeverProducesNullResults() throws Exception {
        BatchConfig config = new BatchConfig(4, 16, 5_000L, 500L);
        CountDownLatch started = new CountDownLatch(2);
        ThreatAnalyzer slowThenFast = item -> {
            started.countDown();
            try {
                Thread.sleep(item.getId() % 2 == 0 ? 5L : 1_000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AnalysisException("Cancelled", e);
            }
            return ScanResult.done(item, 0, RiskLevel.LOW, List.of("ok"));
        };

        AnalysisService service = new AnalysisService(slowThenFast, config);
        List<ThreatItem> items = new ArrayList<>();
        for (int i = 1; i <= 12; i++) {
            items.add(new ThreatItem(i, InputType.URL, "https://example.com/" + i));
        }

        RecordingListener listener = new RecordingListener();
        AtomicReference<BatchSummary> summaryRef = new AtomicReference<>();
        AtomicBoolean interruptPreserved = new AtomicBoolean(false);
        AtomicReference<Throwable> unexpectedError = new AtomicReference<>();

        Thread coordinator = new Thread(() -> {
            try {
                BatchSummary summary = service.analyzeAndSummarize(items, listener);
                summaryRef.set(summary);
                interruptPreserved.set(Thread.currentThread().isInterrupted());
            } catch (Throwable t) {
                unexpectedError.set(t);
            } finally {
                Thread.interrupted();
            }
        }, "test-coordinator");

        try {
            coordinator.start();
            assertTrue(started.await(5, TimeUnit.SECONDS));

            // Interrupt coordinator while workers are actively completing & waiting on remainingLatch
            coordinator.interrupt();
            coordinator.join(5_000L);

            assertFalse(coordinator.isAlive(), "Coordinator thread must not hang");
            assertEquals(null, unexpectedError.get(), "No NullPointerException or crash allowed on interruption");
            assertTrue(interruptPreserved.get(), "Coordinator interrupt status must be restored");

            BatchSummary summary = summaryRef.get();
            assertNotNull(summary);
            assertTrue(summary.batchCancelled());
            assertEquals(12, summary.totalItems());
            assertEquals(12, summary.results().size());
            for (ScanResult r : summary.results()) {
                assertNotNull(r);
            }
            assertEquals(12, listener.completedResults.size());
            assertEquals(1, listener.batchFinishedCount.get());
            assertTrue(listener.finishedAfterAllCompletions.get());
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void cancelGraceZeroFinalizesImmediatelyAndHoldsPermitUntilUninterruptibleWorkerExits() throws Exception {
        BatchConfig config = new BatchConfig(1, 4, 10_000L, 0L);
        CountDownLatch workerStarted = new CountDownLatch(1);
        CountDownLatch allowExit = new CountDownLatch(1);

        ThreatAnalyzer uninterruptible = item -> {
            workerStarted.countDown();
            while (allowExit.getCount() > 0) {
                try {
                    allowExit.await(25, TimeUnit.MILLISECONDS);
                } catch (InterruptedException ignored) {}
            }
            return ScanResult.done(item, 0, RiskLevel.LOW, List.of("late"));
        };

        AnalysisService service = new AnalysisService(uninterruptible, config);
        ExecutorService runner = Executors.newSingleThreadExecutor();
        RecordingListener listener = new RecordingListener();

        try {
            Future<BatchSummary> future = runner.submit(() -> service.analyzeAndSummarize(List.of(
                    new ThreatItem(1, InputType.URL, "https://stuck.example"),
                    new ThreatItem(2, InputType.URL, "https://queued.example")
            ), listener));
            assertTrue(workerStarted.await(5, TimeUnit.SECONDS));

            service.cancel();
            BatchSummary summary = future.get(3, TimeUnit.SECONDS);

            assertTrue(summary.batchCancelled());
            assertEquals(2, summary.cancelledCount());
            assertEquals(config.queueCapacity() - 1, service.availablePermits());

            allowExit.countDown();
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
            assertEquals(2, listener.completedResults.size());
        } finally {
            allowExit.countDown();
            runner.shutdownNow();
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void emptyBatchAndNullElementInputBehaveExplicitly() throws Exception {
        BatchConfig config = new BatchConfig(2, 8, 5_000L, 500L);
        AnalysisService service = new AnalysisService(new RuleBasedAnalyzer(), config);
        RecordingListener listener = new RecordingListener();

        try {
            BatchSummary empty = service.analyzeAndSummarize(List.of(), listener);
            assertEquals(0, empty.totalItems());
            assertFalse(empty.batchCancelled());
            assertEquals(1, listener.batchFinishedCount.get());
            assertEquals(config.queueCapacity(), service.availablePermits());

            List<ThreatItem> withNull = Arrays.asList(new ThreatItem(1, InputType.URL, "https://a.example"), null);
            assertThrows(NullPointerException.class, () -> service.analyzeAndSummarize(withNull, listener));
            assertEquals(config.queueCapacity(), service.availablePermits());
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void concurrentBatchesSharingOneAnalysisServiceIsolateResultsAndConservePermits() throws Exception {
        BatchConfig config = new BatchConfig(4, 16, 5_000L, 500L);
        AnalysisService sharedService = new AnalysisService(new RuleBasedAnalyzer(), config);
        int batchCount = 4;
        int itemsPerBatch = 100;

        ExecutorService callers = Executors.newFixedThreadPool(batchCount);
        CountDownLatch startGate = new CountDownLatch(1);
        try {
            List<Future<BatchSummary>> futures = new ArrayList<>();
            for (int b = 0; b < batchCount; b++) {
                final int batchOffset = b * 1_000;
                List<ThreatItem> batchItems = new ArrayList<>(itemsPerBatch);
                for (int i = 1; i <= itemsPerBatch; i++) {
                    batchItems.add(new ThreatItem(batchOffset + i, InputType.URL,
                            i % 2 == 0 ? "https://example.com/" + i : "http://192.168.1.5/login"));
                }
                futures.add(callers.submit(() -> {
                    assertTrue(startGate.await(5, TimeUnit.SECONDS));
                    return sharedService.analyzeAndSummarize(batchItems, new RecordingListener());
                }));
            }

            startGate.countDown();
            for (int b = 0; b < batchCount; b++) {
                BatchSummary summary = futures.get(b).get(15, TimeUnit.SECONDS);
                assertEquals(itemsPerBatch, summary.totalItems());
                assertEquals(itemsPerBatch, summary.completedCount());
                assertFalse(summary.batchCancelled());
                int expectedBase = b * 1_000;
                for (int i = 0; i < itemsPerBatch; i++) {
                    assertEquals(expectedBase + i + 1, summary.results().get(i).getItem().getId());
                }
            }
            waitForPermits(sharedService, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), sharedService.availablePermits());
            assertEquals(0, sharedService.physicalQueueSize());
        } finally {
            callers.shutdownNow();
            sharedService.shutdown();
            assertTrue(sharedService.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void workerInterruptFlagIsClearedBeforeWorkerReuseInSubsequentBatch() throws Exception {
        BatchConfig config = new BatchConfig(2, 8, 5_000L, 500L);
        AtomicBoolean batch2Phase = new AtomicBoolean(false);
        CountDownLatch batch1Started = new CountDownLatch(2);
        AtomicInteger staleInterruptsSeenInBatch2 = new AtomicInteger(0);

        ThreatAnalyzer analyzer = item -> {
            if (!batch2Phase.get()) {
                batch1Started.countDown();
                try {
                    Thread.sleep(5_000L);
                    return ScanResult.done(item, 0, RiskLevel.LOW, List.of("ok"));
                } catch (InterruptedException e) {
                    // Preserve interrupt status on exit (same as HybridThreatAnalyzer / GeminiAiService)
                    Thread.currentThread().interrupt();
                    throw new AnalysisException("Cancelled", e);
                }
            }
            if (Thread.currentThread().isInterrupted()) {
                staleInterruptsSeenInBatch2.incrementAndGet();
            }
            return ScanResult.done(item, 0, RiskLevel.LOW, List.of("clean worker"));
        };

        AnalysisService service = new AnalysisService(analyzer, config);
        ExecutorService runner = Executors.newSingleThreadExecutor();
        try {
            Future<BatchSummary> f1 = runner.submit(() -> service.analyzeAndSummarize(List.of(
                    new ThreatItem(1, InputType.URL, "https://a.example"),
                    new ThreatItem(2, InputType.URL, "https://b.example")
            ), new RecordingListener()));
            assertTrue(batch1Started.await(5, TimeUnit.SECONDS));

            service.cancel();
            BatchSummary s1 = f1.get(5, TimeUnit.SECONDS);
            assertEquals(2, s1.cancelledCount());
            waitForPermits(service, config.queueCapacity(), 2_000L);

            batch2Phase.set(true);
            List<ThreatItem> batch2 = new ArrayList<>();
            for (int i = 1; i <= 20; i++) {
                batch2.add(new ThreatItem(i, InputType.URL, "https://clean.example/" + i));
            }
            BatchSummary s2 = service.analyzeAndSummarize(batch2, new RecordingListener());
            assertEquals(20, s2.completedCount());
            assertEquals(0, staleInterruptsSeenInBatch2.get(), "Pooled worker threads must not retain stale interrupt flags");
        } finally {
            runner.shutdownNow();
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void queueCapacitySmallerThanWorkerCountBoundsEffectiveConcurrencyWithoutDrops() throws Exception {
        BatchConfig config = new BatchConfig(6, 2, 5_000L, 500L);
        AtomicInteger active = new AtomicInteger(0);
        AtomicInteger maxActive = new AtomicInteger(0);

        ThreatAnalyzer trackingAnalyzer = item -> {
            int current = active.incrementAndGet();
            maxActive.accumulateAndGet(current, Math::max);
            try {
                Thread.sleep(10L);
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("ok"));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AnalysisException("Cancelled", e);
            } finally {
                active.decrementAndGet();
            }
        };

        AnalysisService service = new AnalysisService(trackingAnalyzer, config);
        List<ThreatItem> items = new ArrayList<>();
        for (int i = 1; i <= 30; i++) {
            items.add(new ThreatItem(i, InputType.URL, "https://example.com/" + i));
        }

        try {
            assertEquals(2, service.getEffectiveMaxConcurrency());
            BatchSummary summary = service.analyzeAndSummarize(items, new RecordingListener());
            assertEquals(30, summary.completedCount());
            assertTrue(maxActive.get() <= 2,
                    "Effective concurrent workers must not exceed queueCapacity=2, observed=" + maxActive.get());
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void externalCancelSignalAloneCancelsInFlightBatchWithoutCallingServiceCancel() throws Exception {
        BatchConfig config = new BatchConfig(2, 8, 10_000L, 500L);
        CountDownLatch bothStarted = new CountDownLatch(2);
        ThreatAnalyzer slowAnalyzer = item -> {
            bothStarted.countDown();
            try {
                Thread.sleep(5_000L);
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("done"));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AnalysisException("Cancelled", e);
            }
        };

        AnalysisService service = new AnalysisService(slowAnalyzer, config);
        ExecutorService runner = Executors.newSingleThreadExecutor();
        AtomicBoolean externalSignal = new AtomicBoolean(false);
        try {
            Future<BatchSummary> future = runner.submit(() -> service.analyzeAndSummarize(List.of(
                    new ThreatItem(1, InputType.URL, "https://a.example"),
                    new ThreatItem(2, InputType.URL, "https://b.example")
            ), new RecordingListener(), externalSignal));

            assertTrue(bothStarted.await(5, TimeUnit.SECONDS));
            // Flip ONLY externalSignal without calling service.cancel()
            externalSignal.set(true);

            BatchSummary summary = future.get(3, TimeUnit.SECONDS);
            assertTrue(summary.batchCancelled());
            assertEquals(2, summary.cancelledCount());
            assertEquals(0, summary.lowCount());
            waitForPermits(service, config.queueCapacity(), 2_000L);
            assertEquals(config.queueCapacity(), service.availablePermits());
        } finally {
            runner.shutdownNow();
            service.shutdown();
            assertTrue(service.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    private static void waitForPermits(AnalysisService service, int expected, long timeoutMs)
            throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (service.availablePermits() != expected && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
    }

    private static final class RecordingListener implements ProgressListener {
        final List<ScanResult> completedResults = Collections.synchronizedList(new ArrayList<>());
        final List<Integer> progressUpdates = Collections.synchronizedList(new ArrayList<>());
        final Map<Integer, AtomicInteger> perItemCompletions = new ConcurrentHashMap<>();
        final AtomicInteger batchFinishedCount = new AtomicInteger(0);
        final AtomicBoolean finishedAfterAllCompletions = new AtomicBoolean(false);
        final AtomicReference<BatchSummary> lastSummary = new AtomicReference<>();
        volatile int lastTotal = 0;

        @Override
        public void onBatchStarted(List<ThreatItem> items) {}

        @Override
        public void onItemStarted(ThreatItem item) {}

        @Override
        public void onItemCompleted(ScanResult result) {
            completedResults.add(result);
            int seen = perItemCompletions
                    .computeIfAbsent(result.getItem().getId(), id -> new AtomicInteger(0))
                    .incrementAndGet();
            assertEquals(1, seen, "Duplicate completion for item #" + result.getItem().getId());
        }

        @Override
        public void onProgress(int done, int total) {
            progressUpdates.add(done);
            lastTotal = total;
        }

        @Override
        public void onBatchFinished() {
            batchFinishedCount.incrementAndGet();
            finishedAfterAllCompletions.set(completedResults.size() == lastTotal);
        }

        @Override
        public void onBatchFinished(BatchSummary summary) {
            assertNotNull(summary);
            lastSummary.set(summary);
            onBatchFinished();
        }

        @Override
        public void onWarning(String message) {}

        @Override
        public void onError(String message) {}
    }
}
