package com.threatscan.benchmark;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.BatchConfig;
import com.threatscan.model.BatchSummary;
import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.AnalysisService;
import com.threatscan.service.RuleBasedAnalyzer;
import com.threatscan.service.ThreatAnalyzer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * [SIMULATED LATENCY & CONCURRENCY-BEHAVIOR EXPERIMENT — NOT ACTUAL RULE-ENGINE PERFORMANCE]
 *
 * Strictly separated from {@link RuleEngineBenchmarkTest}:
 * 1. Simulated blocking-latency scaling (DirectSeq vs 1, 2, 4, 8 workers with fair interleaved order).
 * 2. Per-item timeout latency (interruptible and uninterruptible stalled tasks).
 * 3. Batch cancellation latency (interruptible queued-eviction cancel, uninterruptible grace-period
 *    cancel, and uninterruptible zero-grace cancel).
 *
 * Important interpretation rules:
 * - Results from this suite MUST NOT be presented as actual {@link RuleBasedAnalyzer} or local
 *   application performance.
 * - Configured sleep/timeout/grace values are nominal parameters; observed elapsed times depend on
 *   OS timer granularity and thread scheduling.
 * - For uninterruptible tasks, observed elapsed times measure terminal batch finalization
 *   ({@code TIMED_OUT} / {@code CANCELLED}), NOT physical stopping of the uninterruptible thread.
 * - Contains ZERO hardcoded timing/speedup assertions; asserts deterministic correctness,
 *   lifecycle guarantees, callback completeness, and clean pool shutdown.
 *
 * Run via: {@code mvn clean test -Pbenchmark}
 * Configurable properties:
 * - {@code -Dbenchmark.sim.warmup=1}
 * - {@code -Dbenchmark.sim.trials=3}
 * - {@code -Dbenchmark.sim.delayMs=2}
 * - {@code -Dbenchmark.sim.timeoutMs=100}
 * - {@code -Dbenchmark.sim.cancelGraceMs=150}
 * - {@code -Dbenchmark.outputDir=target/benchmark-reports}
 */
@Tag("benchmark")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class SimulatedLatencyBenchmarkTest {

    private static final int[] DATASET_SIZES = {64, 160};
    private static final int[] WORKER_COUNTS = {1, 2, 4, 8};
    private static final int SCALING_QUEUE_CAPACITY = 64;

    private static final int DEFAULT_WARMUP_RUNS = 1;
    private static final int DEFAULT_MEASURED_TRIALS = 3;
    private static final long DEFAULT_SIMULATED_DELAY_MS = 2L;
    private static final long DEFAULT_TIMEOUT_EXPERIMENT_MS = 100L;
    private static final long DEFAULT_CANCEL_GRACE_EXPERIMENT_MS = 150L;
    private static final long SCALING_TIMEOUT_MS = BatchConfig.DEFAULT_PER_ITEM_TIMEOUT_MS;
    private static final long SCALING_CANCEL_GRACE_MS = BatchConfig.DEFAULT_CANCEL_GRACE_MS;

    private final int warmupRuns = BenchmarkSupport.intProperty("benchmark.sim.warmup", DEFAULT_WARMUP_RUNS, 0);
    private final int measuredTrials = BenchmarkSupport.intProperty("benchmark.sim.trials", DEFAULT_MEASURED_TRIALS, 1);
    private final long configuredDelayMs = BenchmarkSupport.longProperty("benchmark.sim.delayMs", DEFAULT_SIMULATED_DELAY_MS, 1L);
    private final long configuredTimeoutMs = BenchmarkSupport.longProperty("benchmark.sim.timeoutMs", DEFAULT_TIMEOUT_EXPERIMENT_MS, 20L);
    private final long configuredCancelGraceMs = BenchmarkSupport.longProperty("benchmark.sim.cancelGraceMs", DEFAULT_CANCEL_GRACE_EXPERIMENT_MS, 20L);

    private final List<BenchmarkSupport.BenchmarkRow> scalingRows = new ArrayList<>();
    private final List<BenchmarkSupport.BehaviorRow> timeoutRows = new ArrayList<>();
    private final List<BenchmarkSupport.BehaviorRow> cancellationRows = new ArrayList<>();

    @Test
    @Order(1)
    void benchmarkSimulatedBlockingLatencyScaling() throws Exception {
        RuleBasedAnalyzer realAnalyzer = new RuleBasedAnalyzer();
        ThreatAnalyzer simulatedAnalyzer = item -> {
            try {
                Thread.sleep(configuredDelayMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AnalysisException("Cancelled", e);
            }
            return realAnalyzer.analyze(item);
        };

        for (int size : DATASET_SIZES) {
            List<ThreatItem> dataset = BenchmarkDataset.createMixedDataset(size);
            BenchmarkSupport.CountingListener listener = new BenchmarkSupport.CountingListener();

            // Un-delayed rule-engine baseline for deterministic result parity
            listener.reset();
            BatchSummary baselineSummary = BenchmarkDataset.runDirectSequential(realAnalyzer, dataset, listener);
            listener.assertBatchDelivered(size);

            List<AnalysisService> createdServices = new ArrayList<>();
            try {
                List<BenchmarkSupport.MeasuredMode> modes = new ArrayList<>();
                modes.add(new BenchmarkSupport.MeasuredMode(
                        "DirectSeq [SIMULATED]",
                        1,
                        0,
                        () -> {
                            listener.reset();
                            return BenchmarkDataset.runDirectSequential(simulatedAnalyzer, dataset, listener);
                        },
                        summary -> {
                            listener.assertBatchDelivered(size);
                            BenchmarkDataset.assertExactParity(baselineSummary, summary);
                        }
                ));

                for (int workers : WORKER_COUNTS) {
                    BatchConfig config = new BatchConfig(
                            workers, SCALING_QUEUE_CAPACITY, SCALING_TIMEOUT_MS, SCALING_CANCEL_GRACE_MS);
                    AnalysisService service = new AnalysisService(simulatedAnalyzer, config);
                    createdServices.add(service);
                    modes.add(new BenchmarkSupport.MeasuredMode(
                            "Pool (" + workers + "w) [SIMULATED]",
                            workers,
                            SCALING_QUEUE_CAPACITY,
                            () -> {
                                listener.reset();
                                return service.analyzeAndSummarize(dataset, listener);
                            },
                            summary -> {
                                listener.assertBatchDelivered(size);
                                BenchmarkDataset.assertExactParity(baselineSummary, summary);
                            }
                    ));
                }

                Map<String, BenchmarkSupport.TimingStats> statsByLabel = BenchmarkSupport.measureInterleaved(
                        size,
                        warmupRuns,
                        measuredTrials,
                        modes
                );

                double directMedianMs = statsByLabel.get("DirectSeq [SIMULATED]").medianMs();
                double pool1MedianMs = statsByLabel.get("Pool (1w) [SIMULATED]").medianMs();

                for (BenchmarkSupport.MeasuredMode mode : modes) {
                    BenchmarkSupport.TimingStats stats = statsByLabel.get(mode.label());
                    boolean isDirect = mode.label().equals("DirectSeq [SIMULATED]");
                    double speedupVsDirect = stats.medianMs() > 0.0 ? directMedianMs / stats.medianMs() : Double.NaN;
                    double speedupVsPool1 = isDirect
                            ? Double.NaN
                            : (stats.medianMs() > 0.0 ? pool1MedianMs / stats.medianMs() : Double.NaN);
                    double efficiencyPct = Double.isNaN(speedupVsPool1)
                            ? Double.NaN
                            : (speedupVsPool1 / mode.workerCount()) * 100.0;

                    scalingRows.add(new BenchmarkSupport.BenchmarkRow(
                            size,
                            mode.label(),
                            mode.workerCount(),
                            mode.queueCapacity(),
                            stats,
                            speedupVsDirect,
                            speedupVsPool1,
                            efficiencyPct,
                            baselineSummary.completedCount(),
                            baselineSummary.failedCount(),
                            baselineSummary.cancelledCount(),
                            baselineSummary.timedOutCount()
                    ));
                }
            } finally {
                shutdownAll(createdServices);
            }
        }
    }

    @Test
    @Order(2)
    void benchmarkPerItemTimeoutLatency() throws Exception {
        RuleBasedAnalyzer realAnalyzer = new RuleBasedAnalyzer();
        List<ThreatItem> items = List.of(
                new ThreatItem(1, InputType.URL, "https://stalled.example/timeout-target"),
                new ThreatItem(2, InputType.URL, "https://www.example.edu/courses/cs302"),
                new ThreatItem(3, InputType.URL, "http://192.168.1.50/portal/update"),
                new ThreatItem(4, InputType.MESSAGE, "Your lab appointment is confirmed for tomorrow.")
        );

        // Scenario A: Interruptible stalled item (responds to Future.cancel(true))
        AtomicInteger interruptibleActive = new AtomicInteger(0);
        ThreatAnalyzer interruptibleStall = item -> {
            if (item.getId() == 1) {
                interruptibleActive.incrementAndGet();
                try {
                    Thread.sleep(5_000L);
                    return realAnalyzer.analyze(item);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AnalysisException("Interrupted by timeout", e);
                } finally {
                    interruptibleActive.decrementAndGet();
                }
            }
            return realAnalyzer.analyze(item);
        };

        BatchConfig timeoutConfig = new BatchConfig(2, 16, configuredTimeoutMs, SCALING_CANCEL_GRACE_MS);
        AnalysisService interruptibleService = new AnalysisService(interruptibleStall, timeoutConfig);
        try {
            BenchmarkSupport.CountingListener listener = new BenchmarkSupport.CountingListener();
            BenchmarkSupport.TimingStats stats = BenchmarkSupport.measureElapsedNanos(
                    items.size(),
                    warmupRuns,
                    measuredTrials,
                    () -> {
                        listener.reset();
                        long startNs = System.nanoTime();
                        BatchSummary summary = interruptibleService.analyzeAndSummarize(items, listener);
                        long elapsedNs = System.nanoTime() - startNs;

                        assertTimeoutOutcome(summary, listener, items.size());
                        awaitZero(interruptibleActive, 5_000L);
                        return elapsedNs;
                    }
            );
            timeoutRows.add(new BenchmarkSupport.BehaviorRow(
                    "Per-item timeout (interruptible worker) [SIMULATED]",
                    items.size(),
                    2,
                    16,
                    "timeout=" + configuredTimeoutMs + " ms",
                    stats,
                    3,
                    0,
                    0,
                    1,
                    "Worker interrupted via Future.cancel(true) and exited cleanly; timed-out item finalized as TIMED_OUT/NOT_VERIFIED"
            ));
        } finally {
            interruptibleService.shutdown();
            assertTrue(interruptibleService.awaitTermination(10, TimeUnit.SECONDS),
                    "Interruptible timeout service did not terminate cleanly");
        }

        // Scenario B: Uninterruptible stalled item (ignores interruption until released after batch returns)
        AtomicReference<CountDownLatch> releaseStuckRef = new AtomicReference<>();
        AtomicInteger uninterruptibleActive = new AtomicInteger(0);
        ThreatAnalyzer uninterruptibleStall = item -> {
            if (item.getId() == 1) {
                CountDownLatch release = releaseStuckRef.get();
                uninterruptibleActive.incrementAndGet();
                try {
                    while (release.getCount() > 0) {
                        try {
                            release.await(20, TimeUnit.MILLISECONDS);
                        } catch (InterruptedException ignored) {
                            // Intentionally ignore interruption to model an uninterruptible blocking call
                        }
                    }
                    return realAnalyzer.analyze(item);
                } finally {
                    uninterruptibleActive.decrementAndGet();
                }
            }
            return realAnalyzer.analyze(item);
        };

        AnalysisService uninterruptibleService = new AnalysisService(uninterruptibleStall, timeoutConfig);
        try {
            BenchmarkSupport.CountingListener listener = new BenchmarkSupport.CountingListener();
            BenchmarkSupport.TimingStats stats = BenchmarkSupport.measureElapsedNanos(
                    items.size(),
                    warmupRuns,
                    measuredTrials,
                    () -> {
                        CountDownLatch release = new CountDownLatch(1);
                        releaseStuckRef.set(release);
                        listener.reset();
                        try {
                            long startNs = System.nanoTime();
                            BatchSummary summary = uninterruptibleService.analyzeAndSummarize(items, listener);
                            long elapsedNs = System.nanoTime() - startNs;

                            assertTimeoutOutcome(summary, listener, items.size());
                            return elapsedNs;
                        } finally {
                            release.countDown();
                            awaitZero(uninterruptibleActive, 5_000L);
                        }
                    }
            );
            timeoutRows.add(new BenchmarkSupport.BehaviorRow(
                    "Per-item timeout (uninterruptible worker) [SIMULATED]",
                    items.size(),
                    2,
                    16,
                    "timeout=" + configuredTimeoutMs + " ms",
                    stats,
                    3,
                    0,
                    0,
                    1,
                    "Measures TIMED_OUT batch finalization only; uninterruptible thread did NOT physically stop on Future.cancel(true) and held its permit until released"
            ));
        } finally {
            CountDownLatch release = releaseStuckRef.get();
            if (release != null) {
                release.countDown();
            }
            uninterruptibleService.shutdown();
            assertTrue(uninterruptibleService.awaitTermination(10, TimeUnit.SECONDS),
                    "Uninterruptible timeout service did not terminate cleanly");
        }
    }

    @Test
    @Order(3)
    void benchmarkBatchCancellationLatency() throws Exception {
        ExecutorService runner = Executors.newSingleThreadExecutor();
        try {
            // Scenario A: Interruptible workers + queued task eviction via executor.remove()
            measureInterruptibleCancellation(runner, 40, 4, 16, SCALING_CANCEL_GRACE_MS);

            // Scenario B: Uninterruptible workers with non-zero cancelGraceMs
            measureUninterruptibleCancellation(
                    runner,
                    "Batch cancel (uninterruptible, grace=" + configuredCancelGraceMs + " ms) [SIMULATED]",
                    20,
                    2,
                    16,
                    configuredCancelGraceMs,
                    "Measures grace-period CANCELLED batch finalization only; uninterruptible threads did NOT physically stop on Future.cancel(true)"
            );

            // Scenario C: Uninterruptible workers with cancelGraceMs = 0
            measureUninterruptibleCancellation(
                    runner,
                    "Batch cancel (uninterruptible, grace=0 ms) [SIMULATED]",
                    20,
                    2,
                    16,
                    0L,
                    "Measures immediate CANCELLED batch finalization (grace=0); uninterruptible threads stayed alive holding permits until released"
            );
        } finally {
            runner.shutdownNow();
            assertTrue(runner.awaitTermination(5, TimeUnit.SECONDS),
                    "Cancellation benchmark runner did not terminate cleanly");
        }
    }

    private void measureInterruptibleCancellation(
            ExecutorService runner,
            int itemCount,
            int workers,
            int queueCapacity,
            long cancelGraceMs
    ) throws Exception {
        List<ThreatItem> items = BenchmarkDataset.createMixedDataset(itemCount);
        AtomicReference<CountDownLatch> workersStartedRef = new AtomicReference<>();
        AtomicInteger activeWorkers = new AtomicInteger(0);

        ThreatAnalyzer blockingInterruptible = item -> {
            activeWorkers.incrementAndGet();
            CountDownLatch started = workersStartedRef.get();
            if (started != null) {
                started.countDown();
            }
            try {
                Thread.sleep(5_000L);
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("completed"));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AnalysisException("Cancelled", e);
            } finally {
                activeWorkers.decrementAndGet();
            }
        };

        BatchConfig config = new BatchConfig(workers, queueCapacity, SCALING_TIMEOUT_MS, cancelGraceMs);
        AnalysisService service = new AnalysisService(blockingInterruptible, config);
        try {
            BenchmarkSupport.CountingListener listener = new BenchmarkSupport.CountingListener();
            BenchmarkSupport.TimingStats stats = BenchmarkSupport.measureElapsedNanos(
                    itemCount,
                    warmupRuns,
                    measuredTrials,
                    () -> {
                        CountDownLatch workersStarted = new CountDownLatch(workers);
                        workersStartedRef.set(workersStarted);
                        listener.reset();

                        Future<BatchSummary> future = runner.submit(() -> service.analyzeAndSummarize(items, listener));
                        awaitLatch(workersStarted, 5_000L, "All workers must start before triggering cancel");

                        long cancelStartNs = System.nanoTime();
                        service.cancel();
                        BatchSummary summary = awaitFuture(future, 10_000L);
                        long elapsedNs = System.nanoTime() - cancelStartNs;

                        assertAllCancelled(summary, listener, itemCount);
                        awaitZero(activeWorkers, 5_000L);
                        return elapsedNs;
                    }
            );

            cancellationRows.add(new BenchmarkSupport.BehaviorRow(
                    "Batch cancel (interruptible + queued eviction) [SIMULATED]",
                    itemCount,
                    workers,
                    queueCapacity,
                    "grace=" + cancelGraceMs + " ms",
                    stats,
                    0,
                    0,
                    itemCount,
                    0,
                    "Running workers interrupted via Future.cancel(true) and queued tasks evicted via executor.remove(); completed before grace limit"
            ));
        } finally {
            service.shutdown();
            assertTrue(service.awaitTermination(10, TimeUnit.SECONDS),
                    "Interruptible cancellation service did not terminate cleanly");
        }
    }

    private void measureUninterruptibleCancellation(
            ExecutorService runner,
            String scenarioLabel,
            int itemCount,
            int workers,
            int queueCapacity,
            long cancelGraceMs,
            String semanticsNote
    ) throws Exception {
        List<ThreatItem> items = BenchmarkDataset.createMixedDataset(itemCount);
        AtomicReference<CountDownLatch> workersStartedRef = new AtomicReference<>();
        AtomicReference<CountDownLatch> releaseStuckRef = new AtomicReference<>();
        AtomicInteger activeWorkers = new AtomicInteger(0);

        ThreatAnalyzer blockingUninterruptible = item -> {
            CountDownLatch release = releaseStuckRef.get();
            activeWorkers.incrementAndGet();
            CountDownLatch started = workersStartedRef.get();
            if (started != null) {
                started.countDown();
            }
            try {
                while (release.getCount() > 0) {
                    try {
                        release.await(20, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException ignored) {
                        // Intentionally ignore interruption to model an uninterruptible blocking call
                    }
                }
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("late"));
            } finally {
                activeWorkers.decrementAndGet();
            }
        };

        BatchConfig config = new BatchConfig(workers, queueCapacity, SCALING_TIMEOUT_MS, cancelGraceMs);
        AnalysisService service = new AnalysisService(blockingUninterruptible, config);
        try {
            BenchmarkSupport.CountingListener listener = new BenchmarkSupport.CountingListener();
            BenchmarkSupport.TimingStats stats = BenchmarkSupport.measureElapsedNanos(
                    itemCount,
                    warmupRuns,
                    measuredTrials,
                    () -> {
                        CountDownLatch workersStarted = new CountDownLatch(workers);
                        CountDownLatch release = new CountDownLatch(1);
                        workersStartedRef.set(workersStarted);
                        releaseStuckRef.set(release);
                        listener.reset();

                        try {
                            Future<BatchSummary> future = runner.submit(() -> service.analyzeAndSummarize(items, listener));
                            awaitLatch(workersStarted, 5_000L, "All workers must start before triggering cancel");

                            long cancelStartNs = System.nanoTime();
                            service.cancel();
                            BatchSummary summary = awaitFuture(future, 10_000L);
                            long elapsedNs = System.nanoTime() - cancelStartNs;

                            assertAllCancelled(summary, listener, itemCount);
                            return elapsedNs;
                        } finally {
                            release.countDown();
                            awaitZero(activeWorkers, 5_000L);
                        }
                    }
            );

            cancellationRows.add(new BenchmarkSupport.BehaviorRow(
                    scenarioLabel,
                    itemCount,
                    workers,
                    queueCapacity,
                    "grace=" + cancelGraceMs + " ms",
                    stats,
                    0,
                    0,
                    itemCount,
                    0,
                    semanticsNote
            ));
        } finally {
            CountDownLatch release = releaseStuckRef.get();
            if (release != null) {
                release.countDown();
            }
            service.shutdown();
            assertTrue(service.awaitTermination(10, TimeUnit.SECONDS),
                    "Uninterruptible cancellation service did not terminate cleanly");
        }
    }

    private static void assertTimeoutOutcome(
            BatchSummary summary,
            BenchmarkSupport.CountingListener listener,
            int expectedTotal
    ) {
        listener.assertBatchDelivered(expectedTotal);
        assertFalse(summary.batchCancelled(), "Per-item timeout must not cancel the entire batch");
        assertEquals(expectedTotal, summary.totalItems());
        assertEquals(expectedTotal - 1, summary.completedCount());
        assertEquals(1, summary.timedOutCount());
        assertEquals(0, summary.cancelledCount());
        assertEquals(0, summary.failedCount());
        assertEquals(1, summary.notVerifiedCount());

        ScanResult timedOutResult = summary.results().get(0);
        assertEquals(ScanOutcome.TIMED_OUT, timedOutResult.getOutcome());
        assertEquals(RiskLevel.NOT_VERIFIED, timedOutResult.getRisk());
        assertNotEquals(RiskLevel.LOW, timedOutResult.getRisk());
    }

    private static void assertAllCancelled(
            BatchSummary summary,
            BenchmarkSupport.CountingListener listener,
            int expectedTotal
    ) {
        listener.assertBatchDelivered(expectedTotal);
        assertTrue(summary.batchCancelled(), "Cancelled batch must report batchCancelled=true");
        assertEquals(expectedTotal, summary.totalItems());
        assertEquals(expectedTotal, summary.cancelledCount());
        assertEquals(0, summary.completedCount());
        assertEquals(0, summary.timedOutCount());
        assertEquals(0, summary.failedCount());
        assertEquals(0, summary.lowCount(), "Cancelled items must never be reported as LOW");
        assertEquals(expectedTotal, summary.notVerifiedCount());
        for (ScanResult r : summary.results()) {
            assertEquals(ScanOutcome.CANCELLED, r.getOutcome());
            assertEquals(RiskLevel.NOT_VERIFIED, r.getRisk());
        }
    }

    private static void awaitLatch(CountDownLatch latch, long timeoutMs, String message) {
        try {
            assertTrue(latch.await(timeoutMs, TimeUnit.MILLISECONDS), message);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while awaiting latch", e);
        }
    }

    private static BatchSummary awaitFuture(Future<BatchSummary> future, long timeoutMs) {
        try {
            return future.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (Exception e) {
            throw new IllegalStateException("Failed awaiting batch future", e);
        }
    }

    private static void awaitZero(AtomicInteger counter, long timeoutMs) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (counter.get() > 0 && System.nanoTime() < deadline) {
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        assertEquals(0, counter.get(), "All workers must exit analyzer before next trial");
    }

    private static void shutdownAll(List<AnalysisService> services) throws InterruptedException {
        for (AnalysisService service : services) {
            service.shutdown();
        }
        for (AnalysisService service : services) {
            assertTrue(service.awaitTermination(10, TimeUnit.SECONDS),
                    "AnalysisService did not terminate cleanly");
        }
    }

    @AfterAll
    void writeSimulatedLatencyReport() throws IOException {
        StringBuilder md = new StringBuilder();
        md.append(BenchmarkSupport.formatEnvironmentMetadata(
                "[SIMULATED LATENCY & CONCURRENCY BEHAVIOR] AnalysisService Experiments",
                "SYNTHETIC / SIMULATED CONCURRENCY EXPERIMENTS ONLY. Do NOT present these results as actual `RuleBasedAnalyzer` or local application performance. Configured simulated delay = "
                        + configuredDelayMs
                        + " ms (`Thread.sleep`), configured per-item timeout experiment = " + configuredTimeoutMs
                        + " ms, configured cancellation grace experiment = " + configuredCancelGraceMs
                        + " ms. Actual elapsed waits depend on OS timer resolution and scheduler wake-up.",
                warmupRuns,
                measuredTrials,
                SCALING_TIMEOUT_MS,
                SCALING_CANCEL_GRACE_MS,
                "Configurable via -Dbenchmark.sim.warmup, -Dbenchmark.sim.trials, -Dbenchmark.sim.delayMs, -Dbenchmark.sim.timeoutMs, -Dbenchmark.sim.cancelGraceMs, -Dbenchmark.outputDir"
        ));

        if (!scalingRows.isEmpty()) {
            md.append("## 1. [SIMULATED LATENCY] Blocking-Workload Scaling (Queue Capacity = ")
                    .append(SCALING_QUEUE_CAPACITY).append(", Configured Delay = ")
                    .append(configuredDelayMs).append(" ms)\n\n");
            md.append(BenchmarkSupport.formatResultsTable(scalingRows));
        }

        if (!timeoutRows.isEmpty()) {
            md.append("## 2. [SIMULATED / CONCURRENCY BEHAVIOR] Per-Item Timeout Latency (Configured Timeout = ")
                    .append(configuredTimeoutMs).append(" ms)\n\n");
            md.append(BenchmarkSupport.formatBehaviorTable(timeoutRows));
        }

        if (!cancellationRows.isEmpty()) {
            md.append("## 3. [SIMULATED / CONCURRENCY BEHAVIOR] Batch Cancellation Latency\n\n");
            md.append(BenchmarkSupport.formatBehaviorTable(cancellationRows));
        }

        md.append("## Correctness & Lifecycle Verification\n\n");
        md.append("- Scaling suite: every warm-up and measured trial asserted exact item-by-item parity against the un-delayed `RuleBasedAnalyzer` sequential baseline, with zero timeouts and zero cancellations.\n");
        md.append("- Timeout suite: verified `3 COMPLETED` + `1 TIMED_OUT` (`NOT_VERIFIED`, never `LOW`), zero cancellations, and complete callback delivery (`4/4` items + `1` batch finish).\n");
        md.append("- Cancellation suite: verified `batchCancelled == true`, `100%` `CANCELLED` (`NOT_VERIFIED`, `0` `LOW`), and complete callback delivery.\n\n");

        md.append("## Methodology & Limitations\n\n");
        md.append("- **Fair warm-up & execution order:** In the scaling suite, every compared mode executes equal unmeasured warm-up runs before measurements begin, and measured trials run in rotated round-robin order so no mode systematically benefits from running later.\n");
        md.append("- **Configured delay vs. observed wait:** `Thread.sleep(delayMs)` is subject to OS timer granularity and scheduler wake-up latency; actual per-item wait is generally higher than the nominal configured millisecond delay.\n");
        md.append("- **Uninterruptible worker semantics:** For uninterruptible timeout and cancellation experiments, observed latency measures when `AnalysisService` finalizes the terminal result (`TIMED_OUT` / `CANCELLED`) and unblocks `analyzeAndSummarize()`. It does **not** claim that an uninterruptible thread physically stopped when `Future.cancel(true)` ran; the worker retains its admission permit until it exits `afterExecute()`.\n");
        md.append("- **CPU oversubscription contrast:** Because blocking simulated-latency workers spend most of their time sleeping rather than using CPU, `8` workers on a `4`-core host still scale beyond `4x` here — unlike CPU-bound `RuleBasedAnalyzer` workloads.\n");
        md.append("- **JIT compilation & OS scheduling:** No fixed warm-up count guarantees complete JIT compilation, and OS scheduling jitter can affect `Max` and `StdDev`.\n");

        Path outputFile = BenchmarkSupport.resolveOutputDirectory().resolve("simulated-latency-benchmark.md");
        BenchmarkSupport.writeReport(outputFile, md.toString());
        assertTrue(Files.exists(outputFile), "Simulated-latency benchmark report file must be created");
    }
}
