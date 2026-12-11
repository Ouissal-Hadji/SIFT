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
import com.threatscan.service.GeminiAiService;
import com.threatscan.service.InputValidator;
import com.threatscan.service.ProgressListener;
import com.threatscan.service.RuleBasedAnalyzer;
import com.threatscan.service.ScanHistoryService;
import com.threatscan.service.ThreatAnalyzer;
import javafx.application.Platform;

import java.io.File;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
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

    private final ProgressListener ui;
    private final Executor uiExecutor;
    private final CsvParserService csvParser;
    private final AnalysisService service;
    private final ScanHistoryService historyService;
    private final GeminiAiService aiService;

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

    /** Package-private constructor allowing test injection of GeminiAiService. */
    AnalysisController(ProgressListener listener, Executor uiExecutor,
            ThreatAnalyzer analyzer, CsvParserService csvParser,
            BatchConfig config, ScanHistoryService historyService, GeminiAiService aiService) {
        Objects.requireNonNull(listener, "listener");
        Objects.requireNonNull(uiExecutor, "uiExecutor");
        Objects.requireNonNull(analyzer, "analyzer");
        Objects.requireNonNull(csvParser, "csvParser");
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(historyService, "historyService");

        this.uiExecutor = uiExecutor;
        this.ui = new UiListener(listener, uiExecutor, droppedUiCallbacks);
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
                parsed = csvParser.parse(file);
            } catch (CsvFormatException e) {
                ui.onError(e.getMessage());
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
            ui.onBatchStarted(immutableAllItems);

            for (ScanResult r : displayInvalidResults) {
                ui.onItemCompleted(r);
            }
            ui.onProgress(displayInvalidResults.size(), immutableAllItems.size());

            if (!validItems.isEmpty()) {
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
            Consumer<GeminiAiService.DetailedAiResponse> callback) {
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
                    GeminiAiService.DetailedAiResponse resp = resolveAiService().explainProblemAndSolution(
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

    // Package-private observability hook for tests
    long getDroppedUiCallbackCount() {
        return droppedUiCallbacks.get();
    }

    // ---------------------------------------------------------------- internals

    private void start(List<ThreatItem> items, AtomicBoolean cancelFlag) {
        List<ThreatItem> snapshot = List.copyOf(items);
        Instant startedAt = Instant.now();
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

    private GeminiAiService resolveAiService() {
        return aiService != null ? aiService : GeminiAiService.getInstance();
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
     * Forwards every callback through the UI executor (FIFO: the order is kept).
     * Handles rejected/failing UI-executor submissions consistently without breaking backend cleanup.
     */
    private static final class UiListener implements ProgressListener {
        private final ProgressListener target;
        private final Executor ui;
        private final AtomicLong droppedCounter;

        UiListener(ProgressListener target, Executor ui, AtomicLong droppedCounter) {
            this.target = target;
            this.ui = ui;
            this.droppedCounter = droppedCounter;
        }

        private void dispatch(String eventName, Runnable targetAction) {
            try {
                ui.execute(() -> {
                    try {
                        targetAction.run();
                    } catch (RuntimeException e) {
                        LOG.log(Level.WARNING, "UI callback " + eventName + " failed", e);
                    }
                });
            } catch (RejectedExecutionException rejected) {
                droppedCounter.incrementAndGet();
                LOG.log(Level.WARNING, "UI executor rejected " + eventName + ": " + rejected.getMessage());
            } catch (RuntimeException e) {
                droppedCounter.incrementAndGet();
                LOG.log(Level.WARNING, "UI executor failed on " + eventName + ": " + e.getMessage());
            }
        }

        @Override
        public void onBatchStarted(List<ThreatItem> items) {
            dispatch("onBatchStarted", () -> target.onBatchStarted(items));
        }

        @Override
        public void onItemStarted(ThreatItem item) {
            dispatch("onItemStarted", () -> target.onItemStarted(item));
        }

        @Override
        public void onItemCompleted(ScanResult result) {
            dispatch("onItemCompleted", () -> target.onItemCompleted(result));
        }

        @Override
        public void onProgress(int done, int total) {
            dispatch("onProgress", () -> target.onProgress(done, total));
        }

        @Override
        public void onBatchFinished() {
            dispatch("onBatchFinished", target::onBatchFinished);
        }

        @Override
        public void onBatchFinished(BatchSummary summary) {
            dispatch("onBatchFinished(batchId=" + (summary != null ? summary.batchId() : "null") + ")",
                    () -> target.onBatchFinished(summary));
        }

        @Override
        public void onWarning(String message) {
            dispatch("onWarning", () -> target.onWarning(message));
        }

        @Override
        public void onError(String message) {
            dispatch("onError(" + message + ")", () -> target.onError(message));
        }
    }
}
