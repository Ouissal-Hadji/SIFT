package com.threatscan.controller;

import com.threatscan.exception.CsvFormatException;
import com.threatscan.exception.InvalidInputException;
import com.threatscan.model.*;
import com.threatscan.service.*;
import javafx.application.Platform;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The ONLY class the UI talks to (Sprint 1, sequential).
 * The items are analyzed one by one on ONE background thread, only so that the
 * window never freezes.
 * Every callback to the UI is delivered on the JavaFX thread.
 */
public class AnalysisController {
    private static final Logger LOG = Logger.getLogger(AnalysisController.class.getName());

    private final ProgressListener ui;
    private final CsvParserService csvParser;
    private final AnalysisService service;
    private final AtomicBoolean busy = new AtomicBoolean(false);
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "analysis-thread");
        t.setDaemon(true);
        return t;
    });
    private final ExecutorService aiExecutor = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "gemini-ai-thread");
        t.setDaemon(true);
        return t;
    });

    /** Normal use (P1): callbacks are delivered on the JavaFX thread. Scans run instantly via rule engine. */
    public AnalysisController(ProgressListener listener) {
        this(listener, Platform::runLater, new RuleBasedAnalyzer(), new CsvParserService());
    }

    /** Full constructor (tests without JavaFX, or another analyzer). */
    public AnalysisController(ProgressListener listener, Executor uiExecutor,
            ThreatAnalyzer analyzer, CsvParserService csvParser) {
        this.ui = new UiListener(listener, uiExecutor);
        this.csvParser = csvParser;
        this.service = new AnalysisService(analyzer);
    }

    // ---------------------------------------------------------------- API for the
    // UI

    public void analyzeSingle(String text, InputType type) {
        runInBackground(() -> {
            try {
                InputValidator.validate(text, type);
            } catch (InvalidInputException e) {
                ui.onError(e.getMessage());
                return;
            }
            start(List.of(new ThreatItem(1, type, text.trim())));
        });
    }

    public void analyzeCsv(File file) {
        runInBackground(() -> {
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
            parsed.getErrors().forEach(ui::onWarning);

            List<ThreatItem> validItems = parsed.getItems();
            List<ScanResult> invalidResults = parsed.getInvalidResults();

            if (validItems.isEmpty() && invalidResults.isEmpty()) {
                ui.onError("The file contains no valid rows");
                return;
            }

            if (invalidResults.isEmpty()) {
                start(validItems);
                return;
            }

            List<ThreatItem> allItems = new ArrayList<>(validItems.size() + invalidResults.size());
            allItems.addAll(validItems);

            int nextDisplayId = validItems.size() + 1;
            List<ScanResult> displayInvalidResults = new ArrayList<>();
            for (ScanResult r : invalidResults) {
                ThreatItem original = r.getItem();
                ThreatItem renumbered = new ThreatItem(nextDisplayId++, original.getType(), original.getContent());
                displayInvalidResults.add(ScanResult.notVerified(renumbered, r.getMessage()));
                allItems.add(renumbered);
            }

            ui.onBatchStarted(allItems);

            for (ScanResult r : displayInvalidResults) {
                ui.onItemCompleted(r);
            }

            if (!validItems.isEmpty()) {
                service.analyzeAll(validItems, new ProgressListener() {
                    @Override
                    public void onBatchStarted(List<ThreatItem> items) {
                    }

                    @Override
                    public void onItemStarted(ThreatItem item) {
                        ui.onItemStarted(item);
                    }

                    @Override
                    public void onItemCompleted(ScanResult result) {
                        ui.onItemCompleted(result);
                    }

                    @Override
                    public void onProgress(int done, int total) {
                        ui.onProgress(done + displayInvalidResults.size(), allItems.size());
                    }

                    @Override
                    public void onBatchFinished() {
                        ui.onBatchFinished();
                    }

                    @Override
                    public void onWarning(String message) {
                        ui.onWarning(message);
                    }

                    @Override
                    public void onError(String message) {
                        ui.onError(message);
                    }
                });
            } else {
                ui.onProgress(allItems.size(), allItems.size());
                ui.onBatchFinished();
            }
        });
    }

    public void cancel() {
        service.cancel();
    }

    public void explainWithAi(ThreatItem item, ScanResult result,
            java.util.function.Consumer<GeminiAiService.DetailedAiResponse> callback) {
        if (item == null || result == null || callback == null) {
            if (callback != null) {
                callback.accept(null);
            }
            return;
        }
        aiExecutor.submit(() -> {
            try {
                GeminiAiService.DetailedAiResponse resp = GeminiAiService.getInstance().explainProblemAndSolution(
                        item.getType(),
                        item.getContent(),
                        result.getScore(),
                        result.getRisk(),
                        result.getReasons()
                );
                Platform.runLater(() -> callback.accept(resp));
            } catch (Throwable t) {
                LOG.log(Level.FINE, "Error during AI explanation: " + t.getMessage());
                Platform.runLater(() -> callback.accept(null));
            }
        });
    }

    public void shutdown() {
        service.cancel();
        worker.shutdownNow();
        aiExecutor.shutdownNow();
    }

    // ---------------------------------------------------------------- internals

    private void start(List<ThreatItem> items) {
        ui.onBatchStarted(items); // the UI shows all rows as PENDING first
        service.analyzeAll(items, ui); // then analyzes them one by one
    }

    /** One analysis at a time. Nothing the user does may crash the app. */
    private void runInBackground(Runnable task) {
        if (!busy.compareAndSet(false, true)) {
            ui.onError("An analysis is already running. Wait or press Cancel.");
            return;
        }
        worker.execute(() -> {
            try {
                task.run();
            } catch (Throwable t) {
                LOG.log(Level.WARNING, "Unexpected error", t);
                ui.onError("Unexpected error: " + t.getMessage());
            } finally {
                busy.set(false);
            }
        });
    }

    /**
     * Forwards every callback through the UI executor (FIFO: the order is kept).
     */
    private static final class UiListener implements ProgressListener {
        private final ProgressListener target;
        private final Executor ui;

        UiListener(ProgressListener target, Executor ui) {
            this.target = target;
            this.ui = ui;
        }

        @Override
        public void onBatchStarted(List<ThreatItem> items) {
            ui.execute(() -> target.onBatchStarted(items));
        }

        @Override
        public void onItemStarted(ThreatItem item) {
            ui.execute(() -> target.onItemStarted(item));
        }

        @Override
        public void onItemCompleted(ScanResult result) {
            ui.execute(() -> target.onItemCompleted(result));
        }

        @Override
        public void onProgress(int done, int total) {
            ui.execute(() -> target.onProgress(done, total));
        }

        @Override
        public void onBatchFinished() {
            ui.execute(target::onBatchFinished);
        }

        @Override
        public void onWarning(String message) {
            ui.execute(() -> target.onWarning(message));
        }

        @Override
        public void onError(String message) {
            ui.execute(() -> target.onError(message));
        }
    }
}