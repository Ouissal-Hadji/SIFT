package com.threatscan.benchmark;

import com.threatscan.model.BatchConfig;
import com.threatscan.model.BatchSummary;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.AnalysisService;
import com.threatscan.service.RuleBasedAnalyzer;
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
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Sprint 2 Phase 4 benchmark suite for ACTUAL local {@link RuleBasedAnalyzer} performance.
 *
 * Strictly separated from {@link SimulatedLatencyBenchmarkTest}:
 * - Uses only deterministic, local, in-memory rule evaluation (zero Gemini AI, network, or disk I/O).
 * - Required matrix: dataset sizes 50, 250, 1,000, and 5,000 across DirectSeq and AnalysisService
 *   worker counts 1, 2, 4, and 8, plus a 5,000-item bounded queue-capacity sweep (16, 64, 256).
 * - Optional stress test: 20,000-item batch reported separately from required benchmark sizes.
 * - Fair execution methodology: for each dataset size, all compared modes complete equal unmeasured
 *   warm-up rounds first, then measured trials execute in rotated round-robin order so no mode
 *   systematically benefits from running later.
 * - Timeout semantics: {@code perItemTimeoutMs = 10_000 ms} is armed inside {@code AnalysisService.runSlot()}
 *   only when a worker starts executing an item (never while waiting in the bounded queue).
 * - Contains ZERO hardcoded timing/speedup assertions; asserts deterministic correctness parity,
 *   zero unexpected timeouts/cancellations, callback completeness, and clean pool shutdown.
 *
 * Run via: {@code mvn clean test -Pbenchmark}
 * Configurable properties:
 * - {@code -Dbenchmark.rule.warmup=3}
 * - {@code -Dbenchmark.rule.trials=7}
 * - {@code -Dbenchmark.outputDir=target/benchmark-reports}
 */
@Tag("benchmark")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class RuleEngineBenchmarkTest {

    private static final int[] REQUIRED_DATASET_SIZES = {50, 250, 1_000, 5_000};
    private static final int OPTIONAL_STRESS_SIZE = 20_000;
    private static final int[] WORKER_COUNTS = {1, 2, 4, 8};

    private static final int QUEUE_SWEEP_SIZE = 5_000;
    private static final int QUEUE_SWEEP_WORKERS = 4;
    private static final int[] QUEUE_CAPACITIES = {16, 64, 256};

    private static final int DEFAULT_WARMUP_RUNS = 3;
    private static final int DEFAULT_MEASURED_TRIALS = 7;
    private static final long PER_ITEM_TIMEOUT_MS = BatchConfig.DEFAULT_PER_ITEM_TIMEOUT_MS;
    private static final long CANCEL_GRACE_MS = BatchConfig.DEFAULT_CANCEL_GRACE_MS;

    private final int warmupRuns = BenchmarkSupport.intProperty("benchmark.rule.warmup", DEFAULT_WARMUP_RUNS, 0);
    private final int measuredTrials = BenchmarkSupport.intProperty("benchmark.rule.trials", DEFAULT_MEASURED_TRIALS, 1);

    private final List<BenchmarkSupport.BenchmarkRow> requiredScalingRows = new ArrayList<>();
    private final List<BenchmarkSupport.BenchmarkRow> queueSweepRows = new ArrayList<>();
    private final List<BenchmarkSupport.BenchmarkRow> optionalStressRows = new ArrayList<>();

    @Test
    @Order(1)
    void benchmarkRuleEngineAcrossApprovedDatasetSizesAndWorkerCounts() throws Exception {
        RuleBasedAnalyzer analyzer = new RuleBasedAnalyzer();
        int queueCapacity = BatchConfig.DEFAULT_QUEUE_CAPACITY;

        for (int size : REQUIRED_DATASET_SIZES) {
            runWorkerMatrixForSize(analyzer, size, queueCapacity, requiredScalingRows);
        }
    }

    @Test
    @Order(2)
    void benchmarkRuleEngineBoundedQueueCapacitySweep() throws Exception {
        RuleBasedAnalyzer analyzer = new RuleBasedAnalyzer();
        List<ThreatItem> dataset = BenchmarkDataset.createMixedDataset(QUEUE_SWEEP_SIZE);
        BenchmarkSupport.CountingListener listener = new BenchmarkSupport.CountingListener();

        listener.reset();
        BatchSummary baselineSummary = BenchmarkDataset.runDirectSequential(analyzer, dataset, listener);
        listener.assertBatchDelivered(QUEUE_SWEEP_SIZE);

        List<AnalysisService> createdServices = new ArrayList<>();
        try {
            List<BenchmarkSupport.MeasuredMode> modes = new ArrayList<>();

            modes.add(new BenchmarkSupport.MeasuredMode(
                    "DirectSeq",
                    1,
                    0,
                    () -> {
                        listener.reset();
                        return BenchmarkDataset.runDirectSequential(analyzer, dataset, listener);
                    },
                    summary -> {
                        listener.assertBatchDelivered(QUEUE_SWEEP_SIZE);
                        BenchmarkDataset.assertExactParity(baselineSummary, summary);
                    }
            ));

            AnalysisService singleWorkerService = new AnalysisService(
                    analyzer,
                    new BatchConfig(1, BatchConfig.DEFAULT_QUEUE_CAPACITY, PER_ITEM_TIMEOUT_MS, CANCEL_GRACE_MS)
            );
            createdServices.add(singleWorkerService);
            modes.add(new BenchmarkSupport.MeasuredMode(
                    "Pool (1w ref)",
                    1,
                    BatchConfig.DEFAULT_QUEUE_CAPACITY,
                    () -> {
                        listener.reset();
                        return singleWorkerService.analyzeAndSummarize(dataset, listener);
                    },
                    summary -> {
                        listener.assertBatchDelivered(QUEUE_SWEEP_SIZE);
                        BenchmarkDataset.assertExactParity(baselineSummary, summary);
                    }
            ));

            for (int queueCapacity : QUEUE_CAPACITIES) {
                AnalysisService service = new AnalysisService(
                        analyzer,
                        new BatchConfig(QUEUE_SWEEP_WORKERS, queueCapacity, PER_ITEM_TIMEOUT_MS, CANCEL_GRACE_MS)
                );
                createdServices.add(service);
                modes.add(new BenchmarkSupport.MeasuredMode(
                        "Pool (" + QUEUE_SWEEP_WORKERS + "w, q=" + queueCapacity + ")",
                        QUEUE_SWEEP_WORKERS,
                        queueCapacity,
                        () -> {
                            listener.reset();
                            return service.analyzeAndSummarize(dataset, listener);
                        },
                        summary -> {
                            listener.assertBatchDelivered(QUEUE_SWEEP_SIZE);
                            BenchmarkDataset.assertExactParity(baselineSummary, summary);
                        }
                ));
            }

            Map<String, BenchmarkSupport.TimingStats> statsByLabel = BenchmarkSupport.measureInterleaved(
                    QUEUE_SWEEP_SIZE,
                    warmupRuns,
                    measuredTrials,
                    modes
            );

            double directMedianMs = statsByLabel.get("DirectSeq").medianMs();
            double pool1MedianMs = statsByLabel.get("Pool (1w ref)").medianMs();

            for (BenchmarkSupport.MeasuredMode mode : modes) {
                BenchmarkSupport.TimingStats stats = statsByLabel.get(mode.label());
                boolean isDirect = mode.label().equals("DirectSeq");
                double speedupVsDirect = stats.medianMs() > 0.0 ? directMedianMs / stats.medianMs() : Double.NaN;
                double speedupVsPool1 = isDirect
                        ? Double.NaN
                        : (stats.medianMs() > 0.0 ? pool1MedianMs / stats.medianMs() : Double.NaN);
                double efficiencyPct = Double.isNaN(speedupVsPool1)
                        ? Double.NaN
                        : (speedupVsPool1 / mode.workerCount()) * 100.0;

                queueSweepRows.add(new BenchmarkSupport.BenchmarkRow(
                        QUEUE_SWEEP_SIZE,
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

    @Test
    @Order(3)
    void benchmarkRuleEngineOptionalLargeBatchStress20k() throws Exception {
        RuleBasedAnalyzer analyzer = new RuleBasedAnalyzer();
        runWorkerMatrixForSize(analyzer, OPTIONAL_STRESS_SIZE, BatchConfig.DEFAULT_QUEUE_CAPACITY, optionalStressRows);
    }

    private void runWorkerMatrixForSize(
            RuleBasedAnalyzer analyzer,
            int size,
            int queueCapacity,
            List<BenchmarkSupport.BenchmarkRow> targetRows
    ) throws InterruptedException {
        List<ThreatItem> dataset = BenchmarkDataset.createMixedDataset(size);
        BenchmarkSupport.CountingListener listener = new BenchmarkSupport.CountingListener();

        // Unmeasured sequential reference for strict parity checks
        listener.reset();
        BatchSummary baselineSummary = BenchmarkDataset.runDirectSequential(analyzer, dataset, listener);
        listener.assertBatchDelivered(size);

        List<AnalysisService> createdServices = new ArrayList<>();
        try {
            List<BenchmarkSupport.MeasuredMode> modes = new ArrayList<>();

            modes.add(new BenchmarkSupport.MeasuredMode(
                    "DirectSeq",
                    1,
                    0,
                    () -> {
                        listener.reset();
                        return BenchmarkDataset.runDirectSequential(analyzer, dataset, listener);
                    },
                    summary -> {
                        listener.assertBatchDelivered(size);
                        BenchmarkDataset.assertExactParity(baselineSummary, summary);
                    }
            ));

            for (int workers : WORKER_COUNTS) {
                BatchConfig config = new BatchConfig(workers, queueCapacity, PER_ITEM_TIMEOUT_MS, CANCEL_GRACE_MS);
                AnalysisService service = new AnalysisService(analyzer, config);
                createdServices.add(service);
                modes.add(new BenchmarkSupport.MeasuredMode(
                        "Pool (" + workers + "w)",
                        workers,
                        queueCapacity,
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

            double directMedianMs = statsByLabel.get("DirectSeq").medianMs();
            double pool1MedianMs = statsByLabel.get("Pool (1w)").medianMs();

            for (BenchmarkSupport.MeasuredMode mode : modes) {
                BenchmarkSupport.TimingStats stats = statsByLabel.get(mode.label());
                boolean isDirect = mode.label().equals("DirectSeq");
                double speedupVsDirect = stats.medianMs() > 0.0 ? directMedianMs / stats.medianMs() : Double.NaN;
                double speedupVsPool1 = isDirect
                        ? Double.NaN
                        : (stats.medianMs() > 0.0 ? pool1MedianMs / stats.medianMs() : Double.NaN);
                double efficiencyPct = Double.isNaN(speedupVsPool1)
                        ? Double.NaN
                        : (speedupVsPool1 / mode.workerCount()) * 100.0;

                targetRows.add(new BenchmarkSupport.BenchmarkRow(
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
    void writeRuleEngineReport() throws IOException {
        StringBuilder md = new StringBuilder();
        md.append(BenchmarkSupport.formatEnvironmentMetadata(
                "Actual Rule-Based Engine Benchmark (`RuleBasedAnalyzer`)",
                "Measures real local `RuleBasedAnalyzer` execution on deterministic mixed URL/MESSAGE batches (50% URL, 50% MESSAGE; 90% valid LOW/MEDIUM/HIGH + 10% invalid FAILED/NOT_VERIFIED). Zero network, zero Gemini AI, zero disk I/O during timed runs. Strictly separate from simulated-latency experiments.",
                warmupRuns,
                measuredTrials,
                PER_ITEM_TIMEOUT_MS,
                CANCEL_GRACE_MS,
                "Required sizes = {50, 250, 1000, 5000}; optional stress size = 20000. Configurable via -Dbenchmark.rule.warmup, -Dbenchmark.rule.trials, -Dbenchmark.outputDir"
        ));

        if (!requiredScalingRows.isEmpty()) {
            md.append("## 1. Required Benchmark Results: Dataset Sizes (50, 250, 1,000, 5,000) & Worker-Pool Scaling (Queue Capacity = ")
                    .append(BatchConfig.DEFAULT_QUEUE_CAPACITY).append(")\n\n");
            md.append(BenchmarkSupport.formatResultsTable(requiredScalingRows));
        }

        if (!queueSweepRows.isEmpty()) {
            md.append("## 2. Required Benchmark Results: Bounded Queue-Capacity Sweep (N = ").append(QUEUE_SWEEP_SIZE)
                    .append(", Workers = ").append(QUEUE_SWEEP_WORKERS).append(")\n\n");
            md.append(BenchmarkSupport.formatResultsTable(queueSweepRows));
        }

        if (!optionalStressRows.isEmpty()) {
            md.append("## 3. Optional Stress Test (Separate from Required Sizes): Large Batch (N = ")
                    .append(OPTIONAL_STRESS_SIZE).append(", Queue Capacity = ")
                    .append(BatchConfig.DEFAULT_QUEUE_CAPACITY).append(")\n\n");
            md.append(BenchmarkSupport.formatResultsTable(optionalStressRows));
        }

        md.append("## Correctness & Parity Verification\n\n");
        md.append("- Every warm-up and measured trial asserted exact item-by-item parity against `DirectSeq` (item ID order, outcome, status, risk level, score, reasons, message).\n");
        md.append("- Every trial asserted zero unexpected cancellations (`cancelledCount == 0`) and zero timeouts (`timedOutCount == 0`).\n");
        md.append("- Non-completed items were verified to always map to `NOT_VERIFIED` (never `LOW`).\n\n");

        md.append("## Methodology & Limitations\n\n");
        md.append("- **Fair warm-up & execution order:** For each dataset size, every compared execution mode (`DirectSeq` and all worker-pool configurations) executes the same number of unmeasured warm-up runs before any timed measurement starts, and measured trials run in rotated round-robin order so no mode systematically benefits from running later.\n");
        md.append("- **JIT compilation limitation:** No fixed warm-up count guarantees complete HotSpot C1/C2 compilation across all code paths. Small datasets (`N = 50`, `N = 250`) run early in the JVM lifecycle with sub-millisecond to low-millisecond durations where startup, JIT compilation, and timer/scheduling noise dominate; speedup ratios on small batches should not be treated as steady-state throughput scaling.\n");
        md.append("- **OS scheduling & GC variance:** Elapsed times are measured with `System.nanoTime()` on a general-purpose desktop OS; occasional GC pauses or OS thread preemption can increase `Max` and `StdDev`, so `Median` is used as the primary comparison statistic.\n");
        md.append("- **CPU oversubscription & orchestration overhead:** `RuleBasedAnalyzer` is CPU-bound and microsecond-fast per item. At `1` worker, pool/semaphore/watchdog/trampoline coordination adds overhead compared to `DirectSeq`; above the host processor count (`8` workers on a `4`-core machine), context switching and shared-structure contention (`queueLock`, `LinkedBlockingQueue`, `watchdog`) can reduce throughput.\n");

        Path outputFile = BenchmarkSupport.resolveOutputDirectory().resolve("rule-engine-benchmark.md");
        BenchmarkSupport.writeReport(outputFile, md.toString());
        assertTrue(Files.exists(outputFile), "Rule-engine benchmark report file must be created");
    }
}
