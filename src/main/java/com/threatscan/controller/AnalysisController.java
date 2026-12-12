package com.threatscan.controller;

import com.threatscan.exception.CsvFormatException;
import com.threatscan.exception.InvalidInputException;
import com.threatscan.model.BatchConfig;
import com.threatscan.model.BatchSummary;
import com.threatscan.model.InputType;
import com.threatscan.model.ParseResult;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.AnalysisService;
import com.threatscan.service.CsvParserService;
import com.threatscan.service.GroqAiService;
import com.threatscan.service.InputValidator;
import com.threatscan.service.ProgressListener;
import com.threatscan.service.RuleBasedAnalyzer;
import com.threatscan.service.ScanHistoryService;
import com.threatscan.service.ThreatAnalyzer;
import javafx.application.Platform;

import java.io.File;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The primary backend facade for the UI.
 * Coordinates validation, CSV parsing, concurrent batch execution via {@link AnalysisService},
 * bounded in-memory batch history via {@link ScanHistoryService}, and bounded on-demand AI requests.
 * Every callback to the UI is delivered through the configured UI {@link Executor}.
 */
public class AnalysisController {
    private static final Logger LOG = Logger.getLogger(AnalysisController.class.getName());
    private static final int AI_POOL_SIZE = 2;
    private static final int AI_QUEUE_CAPACITY = 32;

    private final UiListener ui;
    private final Executor uiExecutor;
    private final CsvParserService csvParser;
    private final AnalysisService service;
    private final ScanHistoryService historyService;
    private final GroqAiService aiService;

    // Single atomic state representing both busy status (non-null) and the active batch's cancel token.
    private final AtomicReference<AtomicBoolean> activeCancelFlag = new AtomicReference<>(null);
    private final AtomicBoolean shutdownRequested = new AtomicBoolean(false);
    private final AtomicLong historyBatchId = new AtomicLong(0);
    private final AtomicLong droppedUiCallbacks = new AtomicLong(0);

    private final ExecutorService worker = Executors.newSingleThreadExecutor(namedDaemonFactory("analysis-coordinator-"));
    private final ThreadPoolExecutor aiExecutor = createBoundedAiExecutor();

    /** Normal use (P1): callbacks are delivered on the JavaFX thread. */
    public AnalysisController(ProgressListener listener) {
        this(listener, Platform::runLater, new RuleBasedAnalyzer(), new CsvParserService(),
                BatchConfig.defaults(), new ScanHistoryService(), null);
    }

    /** Full constructor preserved for backward compatibility (tests without JavaFX, or another analyzer). */
    public AnalysisController(ProgressListener listener, Executor uiExecutor,
            ThreatAnalyzer analyzer, CsvParserService csvParser) {
        this(listener, uiExecutor, analyzer, csvParser,
                BatchConfig.defaults(), new ScanHistoryService(), null);
    }

    /** Sprint 2 constructor with explicit concurrency configuration and history service. */
    public AnalysisController(ProgressListener listener, Executor uiExecutor,
            ThreatAnalyzer analyzer, CsvParserService csvParser,
            BatchConfig config, ScanHistoryService historyService) {
        this(listener, uiExecutor, analyzer, csvParser, config, historyService, null);
    }

    /** Package-private constructor allowing test injection of GroqAiService. */
    AnalysisController(ProgressListener listener, Executor uiExecutor,
            ThreatAnalyzer analyzer, CsvParserService csvParser,
            BatchConfig config, ScanHistoryService historyService, GroqAiService aiService) {
        this(listener, uiExecutor, analyzer, csvParser, config, historyService, aiService,
                UiListener.DEFAULT_MAX_BUFFERED_RESULTS,
                UiListener.DEFAULT_MAX_PENDING_STARTED,
                UiListener.DEFAULT_MAX_ITEMS_PER_PULSE);
    }

    /** Package-private constructor allowing deterministic testing of coalescing and backpressure bounds. */
    AnalysisController(ProgressListener listener, Executor uiExecutor,
            ThreatAnalyzer analyzer, CsvParserService csvParser,
            BatchConfig config, ScanHistoryService historyService, GroqAiService aiService,
            int maxBufferedUiResults, int maxPendingUiStarted, int maxUiItemsPerPulse) {
        Objects.requireNonNull(listener, "listener");
        Objects.requireNonNull(uiExecutor, "uiExecutor");
        Objects.requireNonNull(analyzer, "analyzer");
        Objects.requireNonNull(csvParser, "csvParser");
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(historyService, "historyService");

        this.uiExecutor = uiExecutor;
        this.ui = new UiListener(
                listener,
                uiExecutor,
                droppedUiCallbacks,
                maxBufferedUiResults,
                maxPendingUiStarted,
                maxUiItemsPerPulse
        );
        this.csvParser = csvParser;
        this.service = new AnalysisService(analyzer, config);
        this.historyService = historyService;
        this.aiService = aiService;
    }

    // ---------------------------------------------------------------- API for the UI

    public void analyzeSingle(String text, InputType type) {
        runInBackground(cancelFlag -> {
            if (cancelFlag.get()) {
                finishCancelledWithoutItems();
                return;
            }
            try {
                InputValidator.validate(text, type);
            } catch (InvalidInputException e) {
                ui.onError(e.getMessage());
                return;
            }
            start(List.of(new ThreatItem(1, type, text.trim())), cancelFlag);
        });
    }

    public void analyzeCsv(File file) {
        runInBackground(cancelFlag -> {
            if (cancelFlag.get()) {
                finishCancelledWithoutItems();
                return;
            }
            if (file == null) {
                ui.onError("No file selected");
                return;
            }
            ParseResult parsed;
            try {
                parsed = csvParser.parse(file, cancelFlag::get);
            } catch (CsvFormatException e) {
                ui.onError(e.getMessage());
                return;
            }

            if (parsed.isCancelled()) {
                finishCancelledWithoutItems();
                return;
            }

            List<ThreatItem> validItems = parsed.getItems();
            List<ScanResult> invalidResults = parsed.getInvalidResults();

            if (cancelFlag.get() && validItems.isEmpty() && invalidResults.isEmpty()) {
                finishCancelledWithoutItems();
                return;
            }

            if (!cancelFlag.get()) {
                parsed.getErrors().forEach(ui::onWarning);
            }

            if (validItems.isEmpty() && invalidResults.isEmpty()) {
                ui.onError("The file contains no valid rows");
                return;
            }

            if (invalidResults.isEmpty()) {
                start(validItems, cancelFlag);
                return;
            }

            List<ThreatItem> allItems = new ArrayList<>(validItems.size() + invalidResults.size());
            allItems.addAll(validItems);

            int nextDisplayId = validItems.size() + 1;
            List<ScanResult> displayInvalidResults = new ArrayList<>(invalidResults.size());
            for (ScanResult r : invalidResults) {
                ThreatItem original = r.getItem();
                ThreatItem renumbered = new ThreatItem(nextDisplayId++, original.getType(), original.getContent());
                displayInvalidResults.add(ScanResult.failed(renumbered, r.getMessage()));
                allItems.add(renumbered);
            }

            List<ThreatItem> immutableAllItems = List.copyOf(allItems);
            Instant startedAt = Instant.now();

            if (cancelFlag.get()) {
                finishCancelledBeforeAnalysis(validItems, displayInvalidResults, immutableAllItems, startedAt);
                return;
            }

            ui.onBatchStarted(immutableAllItems);

            for (ScanResult r : displayInvalidResults) {
                ui.onItemCompleted(r);
            }
            ui.onProgress(displayInvalidResults.size(), immutableAllItems.size());

            if (!validItems.isEmpty()) {
                if (cancelFlag.get()) {
                    List<ScanResult> combinedResults = new ArrayList<>(immutableAllItems.size());
                    for (ThreatItem item : validItems) {
                        ScanResult cancelled = ScanResult.cancelled(item);
                        combinedResults.add(cancelled);
                        ui.onItemCompleted(cancelled);
                    }
                    combinedResults.addAll(displayInvalidResults);
                    ui.onProgress(immutableAllItems.size(), immutableAllItems.size());

                    BatchSummary combinedSummary = BatchSummary.fromResults(
                            historyBatchId.incrementAndGet(),
                            startedAt,
                            Instant.now(),
                            service.getConfig().workerCount(),
                            true,
                            combinedResults
                    );
                    historyService.record(combinedSummary);
                    ui.onBatchFinished(combinedSummary);
                    return;
                }

                int invalidCount = displayInvalidResults.size();
                int totalCount = immutableAllItems.size();
                BatchSummary validSummary = service.analyzeAndSummarize(
                        validItems,
                        new OffsetForwardingListener(ui, invalidCount, totalCount),
                        cancelFlag
                );

                List<ScanResult> combinedResults = new ArrayList<>(totalCount);
                combinedResults.addAll(validSummary.results());
                combinedResults.addAll(displayInvalidResults);

                BatchSummary combinedSummary = BatchSummary.fromResults(
                        historyBatchId.incrementAndGet(),
                        startedAt,
                        Instant.now(),
                        service.getConfig().workerCount(),
                        validSummary.batchCancelled() || cancelFlag.get(),
                        combinedResults
                );
                historyService.record(combinedSummary);
                ui.onBatchFinished(combinedSummary);
            } else {
                BatchSummary invalidOnlySummary = BatchSummary.fromResults(
                        historyBatchId.incrementAndGet(),
                        startedAt,
                        Instant.now(),
                        service.getConfig().workerCount(),
                        cancelFlag.get(),
                        displayInvalidResults
                );
                historyService.record(invalidOnlySummary);
                ui.onBatchFinished(invalidOnlySummary);
            }
        });
    }

    public void cancel() {
        AtomicBoolean flag = activeCancelFlag.get();
        if (flag != null) {
            flag.set(true);
        }
        service.cancel();
    }

    public void explainWithAi(ThreatItem item, ScanResult result,
            Consumer<GroqAiService.DetailedAiResponse> callback) {
        if (callback == null) {
            return;
        }
        if (item == null || result == null) {
            dispatchToUi("explainWithAi(null-input)", () -> callback.accept(null));
            return;
        }
        try {
            aiExecutor.execute(() -> {
                try {
                    GroqAiService.DetailedAiResponse resp = resolveAiService().explainProblemAndSolution(
                            item.getType(),
                            item.getContent(),
                            result.getScore(),
                            result.getRisk(),
                            result.getReasons()
                    );
                    dispatchToUi("explainWithAi", () -> callback.accept(resp));
                } catch (RuntimeException e) {
                    LOG.log(Level.FINE, "Error during AI explanation: " + e.getMessage());
                    dispatchToUi("explainWithAi(error)", () -> callback.accept(null));
                }
            });
        } catch (RejectedExecutionException rejected) {
            LOG.log(Level.FINE, "AI explanation request rejected: " + rejected.getMessage());
            dispatchToUi("explainWithAi(rejected)", () -> callback.accept(null));
        }
    }

    public boolean isAiConfigured() {
        return resolveAiService().isConfigured();
    }

    public ScanHistoryService getHistoryService() {
        return historyService;
    }

    public Optional<BatchSummary> getLastBatchSummary() {
        return historyService.getLatest();
    }

    public BatchConfig getConfig() {
        return service.getConfig();
    }

    public boolean isBusy() {
        return activeCancelFlag.get() != null;
    }

    /**
     * Initiates non-blocking shutdown safe to invoke from the JavaFX Application Thread.
     *
     * Cancels active work and shuts down {@link AnalysisService} immediately (unblocking the
     * active batch cleanly), while calling graceful {@link ExecutorService#shutdown()} on the
     * coordinator executor so an active batch can finish recording its summary and clearing busy
     * state without being abruptly interrupted mid-finalization.
     */
    public void shutdown() {
        shutdownRequested.set(true);
        ui.onControllerShutdown();
        cancel();
        service.shutdown();
        worker.shutdown();
        aiExecutor.shutdownNow();
    }

    public boolean awaitTermination(long timeout, TimeUnit unit) throws InterruptedException {
        Objects.requireNonNull(unit, "unit");
        long deadlineNanos = System.nanoTime() + unit.toNanos(Math.max(0L, timeout));

        long remWorker = Math.max(0L, deadlineNanos - System.nanoTime());
        boolean workerDone = worker.awaitTermination(remWorker, TimeUnit.NANOSECONDS);

        long remService = Math.max(0L, deadlineNanos - System.nanoTime());
        boolean serviceDone = service.awaitTermination(remService, TimeUnit.NANOSECONDS);

        long remAi = Math.max(0L, deadlineNanos - System.nanoTime());
        boolean aiDone = aiExecutor.awaitTermination(remAi, TimeUnit.NANOSECONDS);

        return workerDone && serviceDone && aiDone;
    }

    // Package-private observability hooks for tests
    long getDroppedUiCallbackCount() {
        return droppedUiCallbacks.get();
    }

    long getUiDispatchCount() {
        return ui.getDispatchCount();
    }

    int getPeakBufferedUiResults() {
        return ui.getPeakBufferedCompleted();
    }

    // ---------------------------------------------------------------- internals

    private void start(List<ThreatItem> items, AtomicBoolean cancelFlag) {
        List<ThreatItem> snapshot = List.copyOf(items);
        Instant startedAt = Instant.now();
        if (cancelFlag.get()) {
            finishCancelledBeforeAnalysis(snapshot, List.of(), snapshot, startedAt);
            return;
        }
        ui.onBatchStarted(snapshot);
        BatchSummary rawSummary = service.analyzeAndSummarize(
                snapshot,
                new SuppressFinishedListener(ui),
                cancelFlag
        );
        BatchSummary recordedSummary = BatchSummary.fromResults(
                historyBatchId.incrementAndGet(),
                startedAt,
                Instant.now(),
                rawSummary.workerPoolSize(),
                rawSummary.batchCancelled() || cancelFlag.get(),
                rawSummary.results()
        );
        historyService.record(recordedSummary);
        ui.onBatchFinished(recordedSummary);
    }

    /**
     * Finalizes a parsed batch directly as cancelled without submitting items to
     * {@link AnalysisService} when cancellation arrived just after parsing completed.
     */
    private void finishCancelledBeforeAnalysis(
            List<ThreatItem> validItems,
            List<ScanResult> displayInvalidResults,
            List<ThreatItem> immutableAllItems,
            Instant startedAt
    ) {
        ui.onBatchStarted(immutableAllItems);
        List<ScanResult> combinedResults = new ArrayList<>(immutableAllItems.size());
        for (ThreatItem item : validItems) {
            ScanResult cancelled = ScanResult.cancelled(item);
            combinedResults.add(cancelled);
            ui.onItemCompleted(cancelled);
        }
        for (ScanResult invalid : displayInvalidResults) {
            combinedResults.add(invalid);
            ui.onItemCompleted(invalid);
        }
        ui.onProgress(immutableAllItems.size(), immutableAllItems.size());

        BatchSummary summary = BatchSummary.fromResults(
                historyBatchId.incrementAndGet(),
                startedAt,
                Instant.now(),
                service.getConfig().workerCount(),
                true,
                combinedResults
        );
        historyService.record(summary);
        ui.onBatchFinished(summary);
    }

    /**
     * Releases UI busy state when cancellation arrives before any batch has started.
     * Deliberately does NOT record a 0-item ghost batch into {@link ScanHistoryService}.
     */
    private void finishCancelledWithoutItems() {
        Instant now = Instant.now();
        BatchSummary cancelledSummary = BatchSummary.fromResults(
                0L,
                now,
                now,
                service.getConfig().workerCount(),
                true,
                List.of()
        );
        ui.onBatchFinished(cancelledSummary);
    }

    /** One batch at a time. Never leaves busy locked on rejection or RuntimeException. */
    private void runInBackground(Consumer<AtomicBoolean> task) {
        if (shutdownRequested.get()) {
            ui.onError("Analysis controller is shut down.");
            return;
        }
        AtomicBoolean cancelFlag = new AtomicBoolean(false);
        if (!activeCancelFlag.compareAndSet(null, cancelFlag)) {
            ui.onError("An analysis is already running. Wait or press Cancel.");
            return;
        }
        try {
            worker.execute(() -> {
                try {
                    task.accept(cancelFlag);
                } catch (RuntimeException e) {
                    LOG.log(Level.WARNING, "Unexpected error", e);
                    ui.onError("Unexpected error: " + e.getMessage());
                } finally {
                    activeCancelFlag.compareAndSet(cancelFlag, null);
                }
            });
        } catch (RejectedExecutionException rejected) {
            activeCancelFlag.compareAndSet(cancelFlag, null);
            ui.onError("Analysis controller is shut down.");
        }
    }

    private GroqAiService resolveAiService() {
        return aiService != null ? aiService : GroqAiService.getInstance();
    }

    private void dispatchToUi(String eventName, Runnable runnable) {
        try {
            uiExecutor.execute(() -> {
                try {
                    runnable.run();
                } catch (RuntimeException e) {
                    LOG.log(Level.WARNING, "UI callback " + eventName + " failed", e);
                }
            });
        } catch (RejectedExecutionException rejected) {
            droppedUiCallbacks.incrementAndGet();
            LOG.log(Level.WARNING, "UI executor rejected " + eventName + ": " + rejected.getMessage());
        } catch (RuntimeException e) {
            droppedUiCallbacks.incrementAndGet();
            LOG.log(Level.WARNING, "UI dispatch failed for " + eventName + ": " + e.getMessage());
        }
    }

    private static ThreadPoolExecutor createBoundedAiExecutor() {
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                AI_POOL_SIZE,
                AI_POOL_SIZE,
                30L,
                TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(AI_QUEUE_CAPACITY),
                namedDaemonFactory("sift-ai-"),
                new ThreadPoolExecutor.AbortPolicy()
        );
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    private static ThreadFactory namedDaemonFactory(String prefix) {
        AtomicInteger counter = new AtomicInteger(0);
        return runnable -> {
            Thread t = new Thread(runnable, prefix + counter.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
    }

    /** Forwards all callbacks except onBatchFinished so the controller records history first. */
    private static class SuppressFinishedListener implements ProgressListener {
        final ProgressListener delegate;

        SuppressFinishedListener(ProgressListener delegate) {
            this.delegate = delegate;
        }

        @Override
        public void onBatchStarted(List<ThreatItem> items) {
            // Already emitted by controller
        }

        @Override
        public void onItemStarted(ThreatItem item) {
            delegate.onItemStarted(item);
        }

        @Override
        public void onItemCompleted(ScanResult result) {
            delegate.onItemCompleted(result);
        }

        @Override
        public void onProgress(int done, int total) {
            delegate.onProgress(done, total);
        }

        @Override
        public void onBatchFinished() {
            // Controller emits final summary after recording history
        }

        @Override
        public void onBatchFinished(BatchSummary summary) {
            // Controller emits final summary after recording history
        }

        @Override
        public void onWarning(String message) {
            delegate.onWarning(message);
        }

        @Override
        public void onError(String message) {
            delegate.onError(message);
        }
    }

    private static final class OffsetForwardingListener extends SuppressFinishedListener {
        private final int completedOffset;
        private final int grandTotal;

        OffsetForwardingListener(ProgressListener delegate, int completedOffset, int grandTotal) {
            super(delegate);
            this.completedOffset = completedOffset;
            this.grandTotal = grandTotal;
        }

        @Override
        public void onProgress(int done, int total) {
            delegate.onProgress(done + completedOffset, grandTotal);
        }
    }

    /**
     * Bounded, single-flight coalescing UI dispatcher.
     *
     * Prevents high-throughput batches from flooding the JavaFX Application Thread with
     * 3*N individual {@code Platform.runLater} submissions while guaranteeing:
     * <ul>
     *   <li>Strict FIFO barrier ordering: {@code onBatchStarted -> item updates -> onBatchFinished}.</li>
     *   <li>Progress coalescing: intermediate {@code onProgress} updates collapse into one monotonic
     *       update per drain pulse.</li>
     *   <li>Bounded memory without silently dropping final {@code ScanResult}s: completed results
     *       apply smooth producer backpressure at {@code maxBufferedResults}, while transient
     *       {@code onItemStarted} hints stay capped at {@code maxPendingStarted}.</li>
     *   <li>Chunked UI yielding: at most {@code maxItemsPerPulse} item updates run per UI executor
     *       task so JavaFX remains responsive to mouse clicks and frame rendering between pulses.</li>
     *   <li>Zero target callbacks or {@code ui.execute} calls invoked while holding {@code stateLock}.</li>
     * </ul>
     */
    private static final class UiListener implements ProgressListener {
        static final int DEFAULT_MAX_BUFFERED_RESULTS = 2048;
        static final int DEFAULT_MAX_PENDING_STARTED = 256;
        static final int DEFAULT_MAX_ITEMS_PER_PULSE = 128;
        static final int DEFAULT_MAX_PENDING_WARNINGS = 64;
        private static final long BACKPRESSURE_WAIT_MS = 25L;

        private sealed interface UiEvent permits BatchStartedEvent, ItemEpoch, WarningBucket, ErrorEvent, BatchFinishedEvent {}

        private record BatchStartedEvent(List<ThreatItem> items) implements UiEvent {}

        private record ErrorEvent(String message) implements UiEvent {}

        private record BatchFinishedEvent(BatchSummary summary, boolean hasSummary) implements UiEvent {}

        private static final class WarningBucket implements UiEvent {
            final Deque<String> messages = new ArrayDeque<>();
            int suppressedCount = 0;
        }

        private static final class ItemEpoch implements UiEvent {
            final Deque<ThreatItem> started = new ArrayDeque<>();
            final Deque<ScanResult> completed = new ArrayDeque<>();
            boolean hasProgress = false;
            int latestDone = 0;
            int latestTotal = 0;
            int lastDeliveredDone = -1;
        }

        private final ProgressListener target;
        private final Executor ui;
        private final AtomicLong droppedCounter;
        private final AtomicLong dispatchCount = new AtomicLong(0);
        private final int maxBufferedResults;
        private final int maxPendingStarted;
        private final int maxItemsPerPulse;
        private final int maxPendingWarnings;

        private final Object stateLock = new Object();
        private final Deque<UiEvent> events = new ArrayDeque<>();
        private ItemEpoch openEpoch;
        private WarningBucket openWarnings;
        private int bufferedCompleted = 0;
        private int peakBufferedCompleted = 0;
        private boolean flushScheduled = false;
        private boolean bypassBackpressure = false;
        private boolean uiExecutorBroken = false;
        private volatile Thread activeDrainThread;

        private final ThreadLocal<Boolean> inDrain = ThreadLocal.withInitial(() -> Boolean.FALSE);
        private final ThreadLocal<Boolean> reenteredDrain = ThreadLocal.withInitial(() -> Boolean.FALSE);

        UiListener(
                ProgressListener target,
                Executor ui,
                AtomicLong droppedCounter,
                int maxBufferedResults,
                int maxPendingStarted,
                int maxItemsPerPulse
        ) {
            this.target = target;
            this.ui = ui;
            this.droppedCounter = droppedCounter;
            this.maxBufferedResults = Math.max(1, maxBufferedResults);
            this.maxPendingStarted = Math.max(1, maxPendingStarted);
            this.maxItemsPerPulse = Math.max(1, maxItemsPerPulse);
            this.maxPendingWarnings = DEFAULT_MAX_PENDING_WARNINGS;
        }

        void onControllerShutdown() {
            synchronized (stateLock) {
                bypassBackpressure = true;
                stateLock.notifyAll();
            }
        }

        long getDispatchCount() {
            return dispatchCount.get();
        }

        int getPeakBufferedCompleted() {
            synchronized (stateLock) {
                return peakBufferedCompleted;
            }
        }

        @Override
        public void onBatchStarted(List<ThreatItem> items) {
            boolean needSchedule;
            synchronized (stateLock) {
                uiExecutorBroken = false;
                sealOpenBucketsLocked();
                events.addLast(new BatchStartedEvent(items));
                needSchedule = markFlushNeededLocked();
            }
            if (needSchedule) {
                scheduleFlush();
            }
        }

        @Override
        public void onItemStarted(ThreatItem item) {
            boolean needSchedule;
            synchronized (stateLock) {
                if (uiExecutorBroken) {
                    droppedCounter.incrementAndGet();
                    return;
                }
                ItemEpoch epoch = getOrCreateOpenEpochLocked();
                if (epoch.started.size() >= maxPendingStarted) {
                    // Bounded transient "Analyzing" hint; final ScanResults are never dropped here.
                    epoch.started.pollFirst();
                }
                epoch.started.addLast(item);
                needSchedule = markFlushNeededLocked();
            }
            if (needSchedule) {
                scheduleFlush();
            }
        }

        @Override
        public void onItemCompleted(ScanResult result) {
            boolean interrupted = false;
            boolean needSchedule;
            while (true) {
                boolean triggerFlushNow = false;
                synchronized (stateLock) {
                    if (uiExecutorBroken) {
                        droppedCounter.incrementAndGet();
                        if (interrupted) {
                            Thread.currentThread().interrupt();
                        }
                        return;
                    }
                    if (bufferedCompleted < maxBufferedResults
                            || bypassBackpressure
                            || interrupted
                            || Thread.currentThread() == activeDrainThread) {
                        ItemEpoch epoch = getOrCreateOpenEpochLocked();
                        epoch.completed.addLast(result);
                        bufferedCompleted++;
                        if (bufferedCompleted > peakBufferedCompleted) {
                            peakBufferedCompleted = bufferedCompleted;
                        }
                        needSchedule = markFlushNeededLocked();
                        break;
                    }
                    if (!flushScheduled) {
                        flushScheduled = true;
                        triggerFlushNow = true;
                    } else {
                        try {
                            stateLock.wait(BACKPRESSURE_WAIT_MS);
                        } catch (InterruptedException e) {
                            interrupted = true;
                        }
                    }
                }
                if (triggerFlushNow) {
                    scheduleFlush();
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
            if (needSchedule) {
                scheduleFlush();
            }
        }

        @Override
        public void onProgress(int done, int total) {
            boolean needSchedule;
            synchronized (stateLock) {
                if (uiExecutorBroken) {
                    droppedCounter.incrementAndGet();
                    return;
                }
                ItemEpoch epoch = getOrCreateOpenEpochLocked();
                epoch.hasProgress = true;
                epoch.latestDone = done;
                epoch.latestTotal = total;
                needSchedule = markFlushNeededLocked();
            }
            if (needSchedule) {
                scheduleFlush();
            }
        }

        @Override
        public void onBatchFinished() {
            enqueueBatchFinished(null, false);
        }

        @Override
        public void onBatchFinished(BatchSummary summary) {
            enqueueBatchFinished(summary, true);
        }

        @Override
        public void onWarning(String message) {
            boolean needSchedule;
            synchronized (stateLock) {
                if (uiExecutorBroken) {
                    droppedCounter.incrementAndGet();
                    return;
                }
                if (openWarnings == null) {
                    sealOpenBucketsLocked();
                    openWarnings = new WarningBucket();
                    events.addLast(openWarnings);
                }
                if (openWarnings.messages.size() < maxPendingWarnings) {
                    openWarnings.messages.addLast(message);
                } else {
                    openWarnings.suppressedCount++;
                }
                needSchedule = markFlushNeededLocked();
            }
            if (needSchedule) {
                scheduleFlush();
            }
        }

        @Override
        public void onError(String message) {
            boolean needSchedule;
            synchronized (stateLock) {
                uiExecutorBroken = false;
                sealOpenBucketsLocked();
                events.addLast(new ErrorEvent(message));
                needSchedule = markFlushNeededLocked();
            }
            if (needSchedule) {
                scheduleFlush();
            }
        }

        private void enqueueBatchFinished(BatchSummary summary, boolean hasSummary) {
            boolean needSchedule;
            synchronized (stateLock) {
                if (uiExecutorBroken) {
                    droppedCounter.incrementAndGet();
                    return;
                }
                sealOpenBucketsLocked();
                events.addLast(new BatchFinishedEvent(summary, hasSummary));
                needSchedule = markFlushNeededLocked();
            }
            if (needSchedule) {
                scheduleFlush();
            }
        }

        private ItemEpoch getOrCreateOpenEpochLocked() {
            if (openEpoch == null) {
                openWarnings = null;
                openEpoch = new ItemEpoch();
                events.addLast(openEpoch);
            }
            return openEpoch;
        }

        private void sealOpenBucketsLocked() {
            openEpoch = null;
            openWarnings = null;
        }

        private boolean markFlushNeededLocked() {
            if (!flushScheduled) {
                flushScheduled = true;
                return true;
            }
            return false;
        }

        private void scheduleFlush() {
            dispatchCount.incrementAndGet();
            try {
                ui.execute(this::drainSlice);
            } catch (RejectedExecutionException rejected) {
                onDispatchRejected("RejectedExecutionException: " + rejected.getMessage());
            } catch (RuntimeException e) {
                onDispatchRejected(e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }

        private void onDispatchRejected(String reason) {
            int dropped;
            synchronized (stateLock) {
                uiExecutorBroken = true;
                flushScheduled = false;
                dropped = clearPendingEventsLocked();
                stateLock.notifyAll();
            }
            droppedCounter.addAndGet(Math.max(1, dropped));
            LOG.log(Level.WARNING, "UI executor rejected/failed coalesced flush: " + reason);
        }

        private int clearPendingEventsLocked() {
            int count = 0;
            for (UiEvent event : events) {
                if (event instanceof ItemEpoch epoch) {
                    count += epoch.started.size() + epoch.completed.size() + (epoch.hasProgress ? 1 : 0);
                } else if (event instanceof WarningBucket bucket) {
                    count += bucket.messages.size() + (bucket.suppressedCount > 0 ? 1 : 0);
                } else {
                    count++;
                }
            }
            events.clear();
            openEpoch = null;
            openWarnings = null;
            bufferedCompleted = 0;
            return count;
        }

        private void drainSlice() {
            if (Boolean.TRUE.equals(inDrain.get())) {
                // Synchronous uiExecutor (e.g. Runnable::run) re-entered on the same stack:
                // signal outer loop to continue iteratively without unbounded recursion.
                reenteredDrain.set(Boolean.TRUE);
                return;
            }
            inDrain.set(Boolean.TRUE);
            try {
                while (true) {
                    reenteredDrain.set(Boolean.FALSE);
                    boolean hasMore = drainOneSlice();
                    if (!hasMore) {
                        break;
                    }
                    scheduleFlush();
                    if (!Boolean.TRUE.equals(reenteredDrain.get())) {
                        // Asynchronous uiExecutor (e.g. Platform::runLater) queued next slice;
                        // yield now so JavaFX handles input events and frame rendering.
                        break;
                    }
                }
            } finally {
                inDrain.set(Boolean.FALSE);
                reenteredDrain.set(Boolean.FALSE);
            }
        }

        private boolean drainOneSlice() {
            UiEvent singleBarrier = null;
            List<String> warningSlice = null;
            List<ThreatItem> startedSlice = null;
            List<ScanResult> completedSlice = null;
            boolean emitProgress = false;
            int progressDone = 0;
            int progressTotal = 0;

            synchronized (stateLock) {
                UiEvent head = events.peekFirst();
                if (head == null) {
                    flushScheduled = false;
                    return false;
                }
                if (head instanceof WarningBucket bucket) {
                    int limit = Math.min(maxItemsPerPulse, bucket.messages.size());
                    warningSlice = new ArrayList<>(limit + 1);
                    for (int i = 0; i < limit; i++) {
                        warningSlice.add(bucket.messages.pollFirst());
                    }
                    if (bucket.messages.isEmpty()) {
                        if (bucket.suppressedCount > 0) {
                            warningSlice.add(bucket.suppressedCount
                                    + " additional CSV warning(s) omitted to keep UI responsive.");
                            bucket.suppressedCount = 0;
                        }
                        events.pollFirst();
                        if (openWarnings == bucket) {
                            openWarnings = null;
                        }
                    }
                } else if (head instanceof ItemEpoch epoch) {
                    int completedLimit = Math.min(maxItemsPerPulse, epoch.completed.size());
                    if (completedLimit > 0) {
                        completedSlice = new ArrayList<>(completedLimit);
                        for (int i = 0; i < completedLimit; i++) {
                            completedSlice.add(epoch.completed.pollFirst());
                        }
                        bufferedCompleted -= completedLimit;
                        stateLock.notifyAll();
                    }

                    int startedLimit = Math.min(maxItemsPerPulse, epoch.started.size());
                    if (startedLimit > 0) {
                        startedSlice = new ArrayList<>(startedLimit);
                        for (int i = 0; i < startedLimit; i++) {
                            startedSlice.add(epoch.started.pollFirst());
                        }
                    }

                    if (epoch.hasProgress) {
                        int remainingCompleted = epoch.completed.size();
                        if (remainingCompleted == 0) {
                            progressDone = epoch.latestDone;
                            progressTotal = epoch.latestTotal;
                            epoch.lastDeliveredDone = Math.max(epoch.lastDeliveredDone, progressDone);
                            epoch.hasProgress = false;
                            emitProgress = true;
                        } else {
                            int candidateDone = Math.max(0, epoch.latestDone - remainingCompleted);
                            candidateDone = Math.min(candidateDone, epoch.latestDone);
                            if (candidateDone > epoch.lastDeliveredDone) {
                                progressDone = candidateDone;
                                progressTotal = epoch.latestTotal;
                                epoch.lastDeliveredDone = candidateDone;
                                emitProgress = true;
                            }
                        }
                    }

                    if (epoch.started.isEmpty() && epoch.completed.isEmpty() && !epoch.hasProgress) {
                        events.pollFirst();
                        if (openEpoch == epoch) {
                            openEpoch = null;
                        }
                    }
                } else {
                    singleBarrier = events.pollFirst();
                }
            }

            boolean shouldReschedule = false;
            boolean escapedWithError = true;
            activeDrainThread = Thread.currentThread();
            try {
                if (singleBarrier instanceof BatchStartedEvent started) {
                    invokeTarget("onBatchStarted", () -> target.onBatchStarted(started.items()));
                } else if (singleBarrier instanceof ErrorEvent err) {
                    invokeTarget("onError", () -> target.onError(err.message()));
                } else if (singleBarrier instanceof BatchFinishedEvent finished) {
                    if (finished.hasSummary()) {
                        invokeTarget("onBatchFinished(summary)", () -> target.onBatchFinished(finished.summary()));
                    } else {
                        invokeTarget("onBatchFinished", target::onBatchFinished);
                    }
                } else if (warningSlice != null) {
                    for (String msg : warningSlice) {
                        invokeTarget("onWarning", () -> target.onWarning(msg));
                    }
                } else {
                    Set<Integer> completedIdsInSlice = null;
                    if (startedSlice != null && completedSlice != null && !completedSlice.isEmpty()) {
                        completedIdsInSlice = new HashSet<>(completedSlice.size() * 2);
                        for (ScanResult r : completedSlice) {
                            if (r != null && r.getItem() != null) {
                                completedIdsInSlice.add(r.getItem().getId());
                            }
                        }
                    }
                    if (startedSlice != null) {
                        for (ThreatItem item : startedSlice) {
                            if (completedIdsInSlice != null && item != null
                                    && completedIdsInSlice.contains(item.getId())) {
                                continue;
                            }
                            invokeTarget("onItemStarted", () -> target.onItemStarted(item));
                        }
                    }
                    if (completedSlice != null) {
                        for (ScanResult result : completedSlice) {
                            invokeTarget("onItemCompleted", () -> target.onItemCompleted(result));
                        }
                    }
                    if (emitProgress) {
                        final int done = progressDone;
                        final int total = progressTotal;
                        invokeTarget("onProgress", () -> target.onProgress(done, total));
                    }
                }
                escapedWithError = false;
            } finally {
                activeDrainThread = null;
                synchronized (stateLock) {
                    shouldReschedule = !events.isEmpty() && !uiExecutorBroken;
                    if (!shouldReschedule) {
                        flushScheduled = false;
                    }
                    if (escapedWithError) {
                        stateLock.notifyAll();
                    }
                }
                if (escapedWithError && shouldReschedule) {
                    scheduleFlush();
                }
            }
            return shouldReschedule;
        }

        private static void invokeTarget(String eventName, Runnable targetAction) {
            try {
                targetAction.run();
            } catch (RuntimeException e) {
                LOG.log(Level.WARNING, "UI callback " + eventName + " failed", e);
            }
        }
    }
}
