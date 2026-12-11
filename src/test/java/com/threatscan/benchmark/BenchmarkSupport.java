package com.threatscan.benchmark;

import com.threatscan.model.BatchSummary;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.ProgressListener;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Pure-Java measurement, statistics, metadata, and Markdown report helper for Phase 4 benchmarks.
 * Uses {@link System#nanoTime()} and {@link Locale#ROOT} formatting with zero extra dependencies.
 */
final class BenchmarkSupport {

    static final String OUTPUT_DIR_PROP = "benchmark.outputDir";
    static final Path DEFAULT_OUTPUT_DIR = Path.of("target", "benchmark-reports");

    private BenchmarkSupport() {
    }

    static int intProperty(String key, int defaultValue, int minValue) {
        String raw = System.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        int parsed = Integer.parseInt(raw.trim());
        if (parsed < minValue) {
            throw new IllegalArgumentException(key + " must be >= " + minValue + ", got " + parsed);
        }
        return parsed;
    }

    static long longProperty(String key, long defaultValue, long minValue) {
        String raw = System.getProperty(key);
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        long parsed = Long.parseLong(raw.trim());
        if (parsed < minValue) {
            throw new IllegalArgumentException(key + " must be >= " + minValue + ", got " + parsed);
        }
        return parsed;
    }

    static Path resolveOutputDirectory() {
        String raw = System.getProperty(OUTPUT_DIR_PROP);
        if (raw == null || raw.isBlank()) {
            return DEFAULT_OUTPUT_DIR;
        }
        return Path.of(raw.trim());
    }

    /**
     * Runs fair interleaved warm-up and measured rounds across all compared execution modes:
     * 1. Every mode receives the same {@code warmupRuns} unmeasured iterations (in rotated order)
     *    before ANY mode records a measured sample.
     * 2. Measured trials execute in rotated round-robin order ({@code (round + i) % modes.size()})
     *    so no execution mode systematically benefits from always running later in the JVM lifecycle.
     * 3. Verification executes immediately after stopping the timer to enforce parity and prevent
     *    dead-code elimination without inflating measured elapsed time.
     */
    static Map<String, TimingStats> measureInterleaved(
            int datasetSize,
            int warmupRuns,
            int measuredTrials,
            List<MeasuredMode> modes
    ) {
        if (modes == null || modes.isEmpty()) {
            throw new IllegalArgumentException("At least one benchmark mode is required");
        }
        int modeCount = modes.size();

        // Phase 1: Unmeasured warm-up across all compared modes (rotated per round)
        for (int w = 0; w < warmupRuns; w++) {
            for (int i = 0; i < modeCount; i++) {
                MeasuredMode mode = modes.get((w + i) % modeCount);
                BatchSummary warmupSummary = mode.runAction().get();
                mode.postTrialVerifier().accept(warmupSummary);
            }
        }

        // Phase 2: Rotated round-robin measured trials across all compared modes
        long[][] samplesNs = new long[modeCount][measuredTrials];
        for (int t = 0; t < measuredTrials; t++) {
            for (int i = 0; i < modeCount; i++) {
                int modeIndex = (t + i) % modeCount;
                MeasuredMode mode = modes.get(modeIndex);
                long startNs = System.nanoTime();
                BatchSummary summary = mode.runAction().get();
                long elapsedNs = System.nanoTime() - startNs;
                mode.postTrialVerifier().accept(summary);
                samplesNs[modeIndex][t] = elapsedNs;
            }
        }

        Map<String, TimingStats> results = new LinkedHashMap<>(modeCount);
        for (int m = 0; m < modeCount; m++) {
            results.put(modes.get(m).label(), TimingStats.fromSamples(datasetSize, samplesNs[m]));
        }
        return results;
    }

    /**
     * Runs {@code warmupRuns} unmeasured executions followed by {@code measuredTrials} timed
     * executions where the supplied action returns the measured elapsed duration in nanoseconds
     * (used for timeout and cancellation latency experiments).
     */
    static TimingStats measureElapsedNanos(
            int itemCount,
            int warmupRuns,
            int measuredTrials,
            LongSupplier timedTrialNanos
    ) {
        for (int w = 0; w < warmupRuns; w++) {
            timedTrialNanos.getAsLong();
        }
        long[] samplesNs = new long[measuredTrials];
        for (int t = 0; t < measuredTrials; t++) {
            samplesNs[t] = timedTrialNanos.getAsLong();
        }
        return TimingStats.fromSamples(itemCount, samplesNs);
    }

    static String formatEnvironmentMetadata(
            String title,
            String disclaimer,
            int warmupRuns,
            int measuredTrials,
            long perItemTimeoutMs,
            long cancelGraceMs,
            String extraNotes
    ) {
        Runtime rt = Runtime.getRuntime();
        long maxHeapMiB = rt.maxMemory() / (1024L * 1024L);
        StringBuilder sb = new StringBuilder();
        sb.append("# ").append(title).append('\n').append('\n');
        if (disclaimer != null && !disclaimer.isBlank()) {
            sb.append("> **Notice:** ").append(disclaimer).append('\n').append('\n');
        }
        sb.append("## Execution Environment & Configuration\n\n");
        sb.append("| Property | Value |\n");
        sb.append("|---|---|\n");
        sb.append("| Timestamp (UTC) | ").append(Instant.now()).append(" |\n");
        sb.append("| Java Version | ").append(System.getProperty("java.version"))
                .append(" (").append(System.getProperty("java.vm.name")).append(") |\n");
        sb.append("| Operating System | ").append(System.getProperty("os.name")).append(' ')
                .append(System.getProperty("os.version")).append(" (")
                .append(System.getProperty("os.arch")).append(") |\n");
        sb.append("| Available Processors | ").append(rt.availableProcessors()).append(" |\n");
        sb.append("| JVM Max Heap | ").append(maxHeapMiB).append(" MiB |\n");
        sb.append("| Warm-up Trials (per mode, excluded) | ").append(warmupRuns).append(" |\n");
        sb.append("| Measured Trials (per mode, rotated round-robin) | ").append(measuredTrials).append(" |\n");
        sb.append("| Per-Item Timeout | ").append(perItemTimeoutMs)
                .append(" ms (armed inside worker execution in `runSlot()`, NOT while queued) |\n");
        sb.append("| Cancel Grace Period | ").append(cancelGraceMs).append(" ms |\n");
        if (extraNotes != null && !extraNotes.isBlank()) {
            sb.append("| Benchmark Notes | ").append(extraNotes).append(" |\n");
        }
        sb.append('\n');
        return sb.toString();
    }

    static String formatResultsTable(List<BenchmarkRow> rows) {
        StringBuilder sb = new StringBuilder();
        sb.append("| Dataset (N) | Mode / Workers | Queue Cap | Median (ms) | Mean (ms) | Min (ms) | Max (ms) | StdDev (ms) | Throughput (items/s) | Speedup vs DirectSeq | Speedup vs 1-Worker | Parallel Efficiency | Outcomes (OK/Fail/Cancel/TO) |\n");
        sb.append("|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|\n");
        for (BenchmarkRow r : rows) {
            String speedupPoolStr = Double.isNaN(r.speedupVsSingleWorker())
                    ? "N/A"
                    : String.format(Locale.ROOT, "%.2fx", r.speedupVsSingleWorker());
            String efficiencyStr = Double.isNaN(r.parallelEfficiencyPct())
                    ? "N/A"
                    : String.format(Locale.ROOT, "%.1f%%", r.parallelEfficiencyPct());
            String queueStr = r.queueCapacity() > 0 ? Integer.toString(r.queueCapacity()) : "N/A";
            sb.append(String.format(
                    Locale.ROOT,
                    "| %d | %s | %s | %.3f | %.3f | %.3f | %.3f | %.3f | %.1f | %.2fx | %s | %s | %d / %d / %d / %d |\n",
                    r.datasetSize(),
                    r.label(),
                    queueStr,
                    r.stats().medianMs(),
                    r.stats().meanMs(),
                    r.stats().minMs(),
                    r.stats().maxMs(),
                    r.stats().stdDevMs(),
                    r.stats().throughputItemsPerSec(),
                    r.speedupVsDirectSeq(),
                    speedupPoolStr,
                    efficiencyStr,
                    r.completedCount(),
                    r.failedCount(),
                    r.cancelledCount(),
                    r.timedOutCount()
            ));
        }
        sb.append('\n');
        return sb.toString();
    }

    static String formatBehaviorTable(List<BehaviorRow> rows) {
        StringBuilder sb = new StringBuilder();
        sb.append("| Scenario | Dataset (N) | Workers | Queue Cap | Configured Limit | Median (ms) | Mean (ms) | Min (ms) | Max (ms) | StdDev (ms) | Outcomes (OK/Fail/Cancel/TO) | Semantics Note |\n");
        sb.append("|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---|---|\n");
        for (BehaviorRow r : rows) {
            sb.append(String.format(
                    Locale.ROOT,
                    "| %s | %d | %d | %d | %s | %.3f | %.3f | %.3f | %.3f | %.3f | %d / %d / %d / %d | %s |\n",
                    r.scenario(),
                    r.datasetSize(),
                    r.workerCount(),
                    r.queueCapacity(),
                    r.configuredLimit(),
                    r.stats().medianMs(),
                    r.stats().meanMs(),
                    r.stats().minMs(),
                    r.stats().maxMs(),
                    r.stats().stdDevMs(),
                    r.completedCount(),
                    r.failedCount(),
                    r.cancelledCount(),
                    r.timedOutCount(),
                    r.semanticsNote()
            ));
        }
        sb.append('\n');
        return sb.toString();
    }

    static void writeReport(Path outputFile, String content) throws IOException {
        Path parent = outputFile.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(outputFile, content, StandardCharsets.UTF_8);
        System.out.println();
        System.out.println("=== Benchmark report written to: " + outputFile.toAbsolutePath() + " ===");
        System.out.println(content);
    }

    record MeasuredMode(
            String label,
            int workerCount,
            int queueCapacity,
            Supplier<BatchSummary> runAction,
            Consumer<BatchSummary> postTrialVerifier
    ) {}

    record TimingStats(
            double medianMs,
            double meanMs,
            double minMs,
            double maxMs,
            double stdDevMs,
            double throughputItemsPerSec
    ) {
        static TimingStats fromSamples(int datasetSize, long[] samplesNs) {
            if (samplesNs.length == 0) {
                throw new IllegalArgumentException("At least one sample is required");
            }
            double[] samplesMs = new double[samplesNs.length];
            double sum = 0.0;
            for (int i = 0; i < samplesNs.length; i++) {
                samplesMs[i] = samplesNs[i] / 1_000_000.0;
                sum += samplesMs[i];
            }
            Arrays.sort(samplesMs);
            int n = samplesMs.length;
            double median = (n % 2 == 1)
                    ? samplesMs[n / 2]
                    : (samplesMs[n / 2 - 1] + samplesMs[n / 2]) / 2.0;
            double mean = sum / n;
            double min = samplesMs[0];
            double max = samplesMs[n - 1];

            double stdDev = 0.0;
            if (n > 1) {
                double sq = 0.0;
                for (double v : samplesMs) {
                    double d = v - mean;
                    sq += d * d;
                }
                stdDev = Math.sqrt(sq / (n - 1));
            }

            double medianSeconds = median / 1_000.0;
            double throughput = medianSeconds > 0.0 ? (datasetSize / medianSeconds) : Double.POSITIVE_INFINITY;
            return new TimingStats(median, mean, min, max, stdDev, throughput);
        }
    }

    record BenchmarkRow(
            int datasetSize,
            String label,
            int workerCount,
            int queueCapacity,
            TimingStats stats,
            double speedupVsDirectSeq,
            double speedupVsSingleWorker,
            double parallelEfficiencyPct,
            int completedCount,
            int failedCount,
            int cancelledCount,
            int timedOutCount
    ) {}

    record BehaviorRow(
            String scenario,
            int datasetSize,
            int workerCount,
            int queueCapacity,
            String configuredLimit,
            TimingStats stats,
            int completedCount,
            int failedCount,
            int cancelledCount,
            int timedOutCount,
            String semanticsNote
    ) {}

    /** Silent, lock-free ProgressListener for benchmark runs (no console/UI I/O overhead). */
    static final class CountingListener implements ProgressListener {
        private final AtomicInteger started = new AtomicInteger(0);
        private final AtomicInteger completed = new AtomicInteger(0);
        private final AtomicInteger progress = new AtomicInteger(0);
        private final AtomicInteger finished = new AtomicInteger(0);

        void reset() {
            started.set(0);
            completed.set(0);
            progress.set(0);
            finished.set(0);
        }

        void assertBatchDelivered(int expectedItems) {
            assertEquals(expectedItems, completed.get(), "Every item must emit exactly one onItemCompleted");
            assertEquals(expectedItems, progress.get(), "Every item must emit one onProgress update");
            assertEquals(1, finished.get(), "Exactly one onBatchFinished callback must be delivered");
        }

        @Override
        public void onBatchStarted(List<ThreatItem> items) {}

        @Override
        public void onItemStarted(ThreatItem item) {
            started.incrementAndGet();
        }

        @Override
        public void onItemCompleted(ScanResult result) {
            completed.incrementAndGet();
        }

        @Override
        public void onProgress(int done, int total) {
            progress.incrementAndGet();
        }

        @Override
        public void onBatchFinished() {
            finished.incrementAndGet();
        }

        @Override
        public void onBatchFinished(BatchSummary summary) {
            finished.incrementAndGet();
        }

        @Override
        public void onWarning(String message) {}

        @Override
        public void onError(String message) {}
    }
}
