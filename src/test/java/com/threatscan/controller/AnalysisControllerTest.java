package com.threatscan.controller;

import com.threatscan.exception.CsvFormatException;
import com.threatscan.model.BatchConfig;
import com.threatscan.model.BatchSummary;
import com.threatscan.model.InputType;
import com.threatscan.model.ParseResult;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.CsvParserService;
import com.threatscan.service.GroqAiService;
import com.threatscan.service.ProgressListener;
import com.threatscan.service.RuleBasedAnalyzer;
import com.threatscan.service.ScanHistoryService;
import com.threatscan.service.ThreatAnalyzer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnalysisControllerTest {

    @Test
    void cancelDuringSlowCsvParseIsNotLostAndUnlocksController(@TempDir Path tempDir) throws Exception {
        Path csv = tempDir.resolve("dummy.csv");
        Files.writeString(csv, "type,content\nURL,https://example.com\n", StandardCharsets.UTF_8);

        CountDownLatch parseEntered = new CountDownLatch(1);
        CountDownLatch allowParseFinish = new CountDownLatch(1);
        AtomicInteger analyzerInvocations = new AtomicInteger(0);

        CsvParserService slowParser = new CsvParserService() {
            @Override
            public ParseResult parse(File file) throws CsvFormatException {
                parseEntered.countDown();
                try {
                    assertTrue(allowParseFinish.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                List<ThreatItem> valid = List.of(
                        new ThreatItem(1, InputType.URL, "https://a.example"),
                        new ThreatItem(2, InputType.URL, "https://b.example"),
                        new ThreatItem(3, InputType.URL, "https://c.example")
                );
                List<ScanResult> invalid = List.of(
                        ScanResult.failed(new ThreatItem(4, InputType.URL, "ht!tp://bad"), "Malformed URL")
                );
                return new ParseResult(valid, List.of("Line 5: Malformed URL"), invalid);
            }
        };

        ThreatAnalyzer countingAnalyzer = item -> {
            analyzerInvocations.incrementAndGet();
            return ScanResult.done(item, 0, RiskLevel.LOW, List.of("ok"));
        };

        TestUiListener listener = new TestUiListener();
        ScanHistoryService history = new ScanHistoryService();
        AnalysisController controller = new AnalysisController(
                listener, Runnable::run, countingAnalyzer, slowParser, BatchConfig.defaults(), history);

        try {
            controller.analyzeCsv(csv.toFile());
            assertTrue(parseEntered.await(5, TimeUnit.SECONDS));

            // User clicks Cancel while CSV parsing is still running
            controller.cancel();
            allowParseFinish.countDown();

            assertTrue(listener.finishedLatch.await(5, TimeUnit.SECONDS));
            waitUntilIdle(controller, 2_000L);

            assertFalse(controller.isBusy());
            assertEquals(0, analyzerInvocations.get(), "No valid items should run after cancel during parse");

            BatchSummary summary = listener.lastSummary.get();
            assertNotNull(summary);
            assertTrue(summary.batchCancelled());
            assertEquals(4, summary.totalItems());
            assertEquals(3, summary.cancelledCount());
            assertEquals(1, summary.failedCount());
            assertEquals(0, summary.lowCount());
            assertEquals(1, history.size());
            assertEquals(summary, controller.getLastBatchSummary().orElseThrow());
        } finally {
            allowParseFinish.countDown();
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void concurrentSubmissionWhileBusyReportsErrorWithoutDisruptingRunningBatch() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);

        ThreatAnalyzer slowAnalyzer = item -> {
            started.countDown();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return ScanResult.done(item, 0, RiskLevel.LOW, List.of("ok"));
        };

        TestUiListener listener = new TestUiListener();
        ScanHistoryService history = new ScanHistoryService();
        AnalysisController controller = new AnalysisController(
                listener, Runnable::run, slowAnalyzer, new CsvParserService(), BatchConfig.defaults(), history);

        try {
            controller.analyzeSingle("https://example.com", InputType.URL);
            assertTrue(started.await(5, TimeUnit.SECONDS));
            assertTrue(controller.isBusy());

            controller.analyzeSingle("https://second.example", InputType.URL);
            assertTrue(listener.errors.stream().anyMatch(e -> e.contains("already running")));

            release.countDown();
            assertTrue(listener.finishedLatch.await(5, TimeUnit.SECONDS));
            waitUntilIdle(controller, 2_000L);

            assertFalse(controller.isBusy());
            assertEquals(1, history.size());
            assertEquals(1, listener.lastSummary.get().completedCount());
        } finally {
            release.countDown();
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void mixedCsvReportsMonotonicProgressAndRecordsHistoryBeforeBatchFinished(@TempDir Path tempDir) throws Exception {
        Path csv = tempDir.resolve("mixed.csv");
        String content = "type,content\n"
                + "URL,https://www.example.edu/courses\n"
                + "URL,http://192.168.1.50/login\n"
                + "MESSAGE,Hello world\n"
                + "URL,ht!tp://malformed\n"
                + "MESSAGE,\n";
        Files.writeString(csv, content, StandardCharsets.UTF_8);

        ScanHistoryService history = new ScanHistoryService();
        AtomicBoolean historyPresentDuringCallback = new AtomicBoolean(false);
        TestUiListener listener = new TestUiListener() {
            @Override
            public void onBatchFinished(BatchSummary summary) {
                historyPresentDuringCallback.set(history.getLatest().isPresent());
                super.onBatchFinished(summary);
            }
        };

        AnalysisController controller = new AnalysisController(
                listener, Runnable::run, new RuleBasedAnalyzer(), new CsvParserService(),
                new BatchConfig(2, 16, 5_000L, 500L), history);

        try {
            controller.analyzeCsv(csv.toFile());
            assertTrue(listener.finishedLatch.await(5, TimeUnit.SECONDS));
            waitUntilIdle(controller, 2_000L);

            assertTrue(historyPresentDuringCallback.get(),
                    "History must already contain the batch when onBatchFinished fires");

            // Invalid rows (2) report initial progress (2/5), then valid rows advance 3/5, 4/5, 5/5
            assertEquals(List.of(2, 3, 4, 5), listener.progressDone);
            assertEquals(List.of(5, 5, 5, 5), listener.progressTotal);
            assertEquals(1, listener.batchFinishedCount.get());

            BatchSummary summary = listener.lastSummary.get();
            assertNotNull(summary);
            assertEquals(5, summary.totalItems());
            assertEquals(3, summary.completedCount());
            assertEquals(2, summary.failedCount());
            assertEquals(2, summary.notVerifiedCount());
            assertEquals(ScanOutcome.FAILED, summary.results().get(3).getOutcome());
            assertEquals(ScanOutcome.FAILED, summary.results().get(4).getOutcome());
        } finally {
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void explainWithAiRoutesCallbacksThroughInjectedUiExecutorWithoutJavaFx() throws Exception {
        AtomicInteger uiExecutorInvocations = new AtomicInteger(0);
        Executor trackingUiExecutor = runnable -> {
            uiExecutorInvocations.incrementAndGet();
            runnable.run();
        };

        GroqAiService stubAi = new GroqAiService() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public DetailedAiResponse explainProblemAndSolution(
                    InputType type, String content, int ruleScore, RiskLevel ruleRisk, List<String> ruleReasons) {
                return new DetailedAiResponse("Technical detail", "Remediation steps");
            }
        };

        AnalysisController controller = new AnalysisController(
                new TestUiListener(), trackingUiExecutor, new RuleBasedAnalyzer(),
                new CsvParserService(), BatchConfig.defaults(), new ScanHistoryService(), stubAi);

        try {
            assertTrue(controller.isAiConfigured());

            // Null arguments still route through injected uiExecutor
            AtomicReference<GroqAiService.DetailedAiResponse> nullResp = new AtomicReference<>(
                    new GroqAiService.DetailedAiResponse("sentinel", "sentinel"));
            controller.explainWithAi(null, null, nullResp::set);
            assertNull(nullResp.get());
            assertEquals(1, uiExecutorInvocations.get());

            // Valid request executes on bounded AI pool and delivers via injected uiExecutor
            ThreatItem item = new ThreatItem(1, InputType.URL, "http://192.168.1.50/login");
            ScanResult scanResult = ScanResult.done(item, 7, RiskLevel.HIGH, List.of("Uses HTTP"));
            CountDownLatch aiDone = new CountDownLatch(1);
            AtomicReference<GroqAiService.DetailedAiResponse> received = new AtomicReference<>();

            controller.explainWithAi(item, scanResult, resp -> {
                received.set(resp);
                aiDone.countDown();
            });

            assertTrue(aiDone.await(5, TimeUnit.SECONDS));
            assertNotNull(received.get());
            assertEquals("Technical detail", received.get().problemDetails());
            assertEquals(2, uiExecutorInvocations.get());
        } finally {
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void shutdownTerminatesAllPoolsAndRecoversBusyFlagOnPostShutdownSubmission() throws Exception {
        TestUiListener listener = new TestUiListener();
        AnalysisController controller = new AnalysisController(
                listener, Runnable::run, new RuleBasedAnalyzer(), new CsvParserService(),
                new BatchConfig(2, 8, 5_000L, 500L), new ScanHistoryService());

        controller.shutdown();
        assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));

        // Submitting after shutdown hits RejectedExecutionException and must NOT leave busy stuck true
        controller.analyzeSingle("https://example.com", InputType.URL);
        assertFalse(controller.isBusy());
        assertTrue(listener.errors.stream().anyMatch(e -> e.contains("shut down")));

        // AI request after shutdown also delivers null safely via uiExecutor
        AtomicBoolean callbackCalled = new AtomicBoolean(false);
        ThreatItem item = new ThreatItem(1, InputType.URL, "https://example.com");
        controller.explainWithAi(item, ScanResult.done(item, 0, RiskLevel.LOW, List.of()), resp -> {
            assertNull(resp);
            callbackCalled.set(true);
        });
        assertTrue(callbackCalled.get());
    }

    @Test
    void shutdownDuringActiveBatchFinalizesCleanlyAndDoesNotBlockCaller() throws Exception {
        CountDownLatch started = new CountDownLatch(2);
        ThreatAnalyzer slowAnalyzer = item -> {
            started.countDown();
            try {
                Thread.sleep(5_000L);
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("done"));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new com.threatscan.exception.AnalysisException("Cancelled", e);
            }
        };

        TestUiListener listener = new TestUiListener();
        ScanHistoryService history = new ScanHistoryService();
        AnalysisController controller = new AnalysisController(
                listener, Runnable::run, slowAnalyzer, new CsvParserService(),
                new BatchConfig(2, 8, 10_000L, 500L), history);

        File csv = Files.createTempFile("sift-shutdown-", ".csv").toFile();
        try {
            StringBuilder sb = new StringBuilder("type,content\n");
            for (int i = 1; i <= 10; i++) {
                sb.append("URL,https://example").append(i).append(".com\n");
            }
            Files.writeString(csv.toPath(), sb.toString(), StandardCharsets.UTF_8);

            controller.analyzeCsv(csv);
            assertTrue(started.await(5, TimeUnit.SECONDS));

            long t0 = System.nanoTime();
            controller.shutdown();
            long shutdownCallMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
            assertTrue(shutdownCallMs < 1_000L, "shutdown() must remain non-blocking for FX thread");

            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
            assertTrue(listener.finishedLatch.await(5, TimeUnit.SECONDS));
            assertFalse(controller.isBusy());

            BatchSummary summary = listener.lastSummary.get();
            assertNotNull(summary);
            assertTrue(summary.batchCancelled());
            assertEquals(10, summary.totalItems());
            assertEquals(10, summary.cancelledCount());
            assertEquals(0, summary.lowCount());
            for (ScanResult r : summary.results()) {
                assertNotNull(r);
            }
            assertEquals(1, history.size());
        } finally {
            csv.delete();
        }
    }

    @Test
    void cancelBeforeBatchStartDoesNotRecordZeroItemGhostHistory(@TempDir Path tempDir) throws Exception {
        Path emptyHeaderCsv = tempDir.resolve("header_only.csv");
        Files.writeString(emptyHeaderCsv, "type,content\n", StandardCharsets.UTF_8);

        CountDownLatch parseEntered = new CountDownLatch(1);
        CountDownLatch allowParseReturn = new CountDownLatch(1);
        CsvParserService slowEmptyParser = new CsvParserService() {
            @Override
            public ParseResult parse(File file) throws CsvFormatException {
                parseEntered.countDown();
                try {
                    assertTrue(allowParseReturn.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return new ParseResult(List.of(), List.of(), List.of());
            }
        };

        TestUiListener listener = new TestUiListener();
        ScanHistoryService history = new ScanHistoryService();
        AnalysisController controller = new AnalysisController(
                listener, Runnable::run, new RuleBasedAnalyzer(), slowEmptyParser,
                BatchConfig.defaults(), history);

        try {
            controller.analyzeCsv(emptyHeaderCsv.toFile());
            assertTrue(parseEntered.await(5, TimeUnit.SECONDS));

            controller.cancel();
            allowParseReturn.countDown();

            assertTrue(listener.finishedLatch.await(5, TimeUnit.SECONDS));
            waitUntilIdle(controller, 2_000L);

            assertFalse(controller.isBusy());
            assertEquals(0, history.size(), "Zero-item pre-start cancel must NOT pollute ScanHistoryService");
            assertTrue(controller.getLastBatchSummary().isEmpty());
            assertEquals(1, listener.batchFinishedCount.get());
            assertTrue(listener.lastSummary.get().batchCancelled());
            assertEquals(0, listener.lastSummary.get().totalItems());
        } finally {
            allowParseReturn.countDown();
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void rejectedUiExecutorDoesNotLeaveControllerBusyAndPreservesHistory() throws Exception {
        Executor rejectingUiExecutor = runnable -> {
            throw new RejectedExecutionException("UI executor shut down");
        };

        ScanHistoryService history = new ScanHistoryService();
        TestUiListener listener = new TestUiListener();
        AnalysisController controller = new AnalysisController(
                listener, rejectingUiExecutor, new RuleBasedAnalyzer(), new CsvParserService(),
                new BatchConfig(2, 8, 5_000L, 500L), history);

        try {
            controller.analyzeSingle("https://example.com", InputType.URL);
            waitUntilIdle(controller, 2_000L);

            assertFalse(controller.isBusy(), "Controller must not remain busy when uiExecutor rejects");
            assertEquals(1, history.size(), "Completed BatchSummary must still be preserved in ScanHistoryService");
            assertEquals(1, controller.getLastBatchSummary().orElseThrow().completedCount());
            assertTrue(controller.getDroppedUiCallbackCount() > 0);
        } finally {
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void aiExecutorSaturationRejectsOverflowGracefullyWithNullCallback() throws Exception {
        CountDownLatch twoRunning = new CountDownLatch(2);
        CountDownLatch releaseAi = new CountDownLatch(1);

        GroqAiService blockingAi = new GroqAiService() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public DetailedAiResponse explainProblemAndSolution(
                    InputType type, String content, int ruleScore, RiskLevel ruleRisk, List<String> ruleReasons) {
                twoRunning.countDown();
                try {
                    releaseAi.await(10, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return null;
                }
                return new DetailedAiResponse("Detail", "Solution");
            }
        };

        AnalysisController controller = new AnalysisController(
                new TestUiListener(), Runnable::run, new RuleBasedAnalyzer(),
                new CsvParserService(), BatchConfig.defaults(), new ScanHistoryService(), blockingAi);

        ThreatItem item = new ThreatItem(1, InputType.URL, "http://192.168.1.50/login");
        ScanResult result = ScanResult.done(item, 7, RiskLevel.HIGH, List.of("HTTP"));

        int totalSubmitted = 45; // AI_POOL_SIZE (2) + AI_QUEUE_CAPACITY (32) = 34 max in-flight -> >= 11 rejected
        CountDownLatch allCallbacks = new CountDownLatch(totalSubmitted);
        AtomicInteger nullCallbacks = new AtomicInteger(0);
        AtomicInteger nonNullCallbacks = new AtomicInteger(0);

        try {
            for (int i = 0; i < 2; i++) {
                controller.explainWithAi(item, result, resp -> {
                    if (resp == null) nullCallbacks.incrementAndGet();
                    else nonNullCallbacks.incrementAndGet();
                    allCallbacks.countDown();
                });
            }
            assertTrue(twoRunning.await(5, TimeUnit.SECONDS));

            for (int i = 2; i < totalSubmitted; i++) {
                controller.explainWithAi(item, result, resp -> {
                    if (resp == null) nullCallbacks.incrementAndGet();
                    else nonNullCallbacks.incrementAndGet();
                    allCallbacks.countDown();
                });
            }

            assertTrue(nullCallbacks.get() >= 11,
                    "Overflow requests past 2 workers + 32 queue must fail gracefully with null callback, got "
                            + nullCallbacks.get());

            releaseAi.countDown();
            assertTrue(allCallbacks.await(10, TimeUnit.SECONDS));
            assertEquals(totalSubmitted, nullCallbacks.get() + nonNullCallbacks.get());
            assertTrue(nonNullCallbacks.get() >= 34);
        } finally {
            releaseAi.countDown();
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void controllerOnBatchFinishedAssertionErrorStillPreservesHistoryAndClearsBusyState() throws Exception {
        ScanHistoryService history = new ScanHistoryService();
        AtomicInteger callbackAttempts = new AtomicInteger(0);
        AtomicBoolean historyRecordedBeforeThrow = new AtomicBoolean(false);
        CountDownLatch callbackEntered = new CountDownLatch(1);

        ProgressListener throwingListener = new ProgressListener() {
            @Override public void onBatchStarted(List<ThreatItem> items) {}
            @Override public void onItemStarted(ThreatItem item) {}
            @Override public void onItemCompleted(ScanResult result) {}
            @Override public void onProgress(int done, int total) {}
            @Override public void onBatchFinished() {
                callbackAttempts.incrementAndGet();
            }
            @Override public void onBatchFinished(BatchSummary summary) {
                callbackAttempts.incrementAndGet();
                Optional<BatchSummary> latest = history.getLatest();
                historyRecordedBeforeThrow.set(
                        history.size() == 1
                                && latest.isPresent()
                                && latest.get().equals(summary)
                );
                callbackEntered.countDown();
                throw new AssertionError("onBatchFinished boom");
            }
            @Override public void onWarning(String message) {}
            @Override public void onError(String message) {}
        };

        AnalysisController controller = new AnalysisController(
                throwingListener, Runnable::run, new RuleBasedAnalyzer(), new CsvParserService(),
                new BatchConfig(2, 8, 5_000L, 500L), history);

        try {
            controller.analyzeSingle("https://example.com", InputType.URL);

            assertTrue(callbackEntered.await(5, TimeUnit.SECONDS),
                    "onBatchFinished callback must be invoked");
            waitUntilIdle(controller, 2_000L);

            assertFalse(controller.isBusy(),
                    "Controller must clear busy state even when onBatchFinished throws AssertionError");
            assertTrue(historyRecordedBeforeThrow.get(),
                    "BatchSummary must be recorded in ScanHistoryService before onBatchFinished throws");
            assertEquals(1, callbackAttempts.get(),
                    "Exactly one onBatchFinished callback attempt must occur");
            assertEquals(1, history.size());

            BatchSummary stored = controller.getLastBatchSummary().orElseThrow();
            assertFalse(stored.batchCancelled());
            assertEquals(1, stored.totalItems());
            assertEquals(1, stored.completedCount());
            assertEquals(0, stored.failedCount());
            assertEquals(1, stored.results().size());
            assertEquals(ScanOutcome.COMPLETED, stored.results().get(0).getOutcome());
            assertEquals(RiskLevel.LOW, stored.results().get(0).getRisk());
            assertEquals("https://example.com", stored.results().get(0).getItem().getContent());
        } finally {
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void largeBatchCoalescesUiExecutorSubmissionsAndDeliversAllFinalResultsInOrder(@TempDir Path tempDir)
            throws Exception {
        int totalRows = 2_500;
        Path csv = tempDir.resolve("large_coalesce.csv");
        StringBuilder sb = new StringBuilder("type,content\n");
        for (int i = 1; i <= totalRows; i++) {
            if (i % 2 == 0) {
                sb.append("URL,https://example").append(i).append(".edu/page/").append(i).append('\n');
            } else {
                sb.append("MESSAGE,Urgent account alert #").append(i).append('\n');
            }
        }
        Files.writeString(csv, sb.toString(), StandardCharsets.UTF_8);

        AtomicReference<Thread> uiThreadRef = new AtomicReference<>();
        ExecutorService simulatedFx = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "test-simulated-fx");
            t.setDaemon(true);
            uiThreadRef.set(t);
            return t;
        });

        AtomicBoolean wrongThreadSeen = new AtomicBoolean(false);
        AtomicBoolean startedFirst = new AtomicBoolean(false);
        AtomicBoolean itemBeforeStart = new AtomicBoolean(false);
        AtomicBoolean itemAfterFinish = new AtomicBoolean(false);
        AtomicBoolean progressAfterFinish = new AtomicBoolean(false);
        AtomicInteger batchStartedCount = new AtomicInteger(0);
        AtomicInteger batchFinishedCount = new AtomicInteger(0);
        AtomicInteger duplicateCompletions = new AtomicInteger(0);
        Map<Integer, ScanResult> deliveredById = new HashMap<>();
        List<Integer> progressDone = new ArrayList<>();
        List<Integer> progressTotal = new ArrayList<>();
        AtomicReference<BatchSummary> finishedSummary = new AtomicReference<>();
        CountDownLatch finishedLatch = new CountDownLatch(1);

        ProgressListener strictUiListener = new ProgressListener() {
            private void verifyFxThread() {
                if (Thread.currentThread() != uiThreadRef.get()) {
                    wrongThreadSeen.set(true);
                }
            }

            @Override
            public void onBatchStarted(List<ThreatItem> items) {
                verifyFxThread();
                if (deliveredById.isEmpty() && batchFinishedCount.get() == 0) {
                    startedFirst.set(true);
                }
                batchStartedCount.incrementAndGet();
            }

            @Override
            public void onItemStarted(ThreatItem item) {
                verifyFxThread();
                if (batchStartedCount.get() == 0) {
                    itemBeforeStart.set(true);
                }
                if (batchFinishedCount.get() > 0) {
                    itemAfterFinish.set(true);
                }
            }

            @Override
            public void onItemCompleted(ScanResult result) {
                verifyFxThread();
                if (batchStartedCount.get() == 0) {
                    itemBeforeStart.set(true);
                }
                if (batchFinishedCount.get() > 0) {
                    itemAfterFinish.set(true);
                }
                if (deliveredById.put(result.getItem().getId(), result) != null) {
                    duplicateCompletions.incrementAndGet();
                }
            }

            @Override
            public void onProgress(int done, int total) {
                verifyFxThread();
                if (batchFinishedCount.get() > 0) {
                    progressAfterFinish.set(true);
                }
                progressDone.add(done);
                progressTotal.add(total);
            }

            @Override
            public void onBatchFinished() {
                verifyFxThread();
                batchFinishedCount.incrementAndGet();
                finishedLatch.countDown();
            }

            @Override
            public void onBatchFinished(BatchSummary summary) {
                verifyFxThread();
                finishedSummary.set(summary);
                onBatchFinished();
            }

            @Override public void onWarning(String message) { verifyFxThread(); }
            @Override public void onError(String message) { verifyFxThread(); }
        };

        AnalysisController controller = new AnalysisController(
                strictUiListener, simulatedFx, new RuleBasedAnalyzer(), new CsvParserService(),
                new BatchConfig(4, 256, 10_000L, 500L), new ScanHistoryService());

        try {
            controller.analyzeCsv(csv.toFile());
            assertTrue(finishedLatch.await(15, TimeUnit.SECONDS), "Batch finish must arrive on simulated FX thread");
            waitUntilIdle(controller, 5_000L);

            assertFalse(wrongThreadSeen.get(), "All callbacks must execute on the UI executor thread");
            assertEquals(1, batchStartedCount.get());
            assertEquals(1, batchFinishedCount.get());
            assertTrue(startedFirst.get(), "onBatchStarted must precede all item updates");
            assertFalse(itemBeforeStart.get(), "No item update may arrive before onBatchStarted");
            assertFalse(itemAfterFinish.get(), "onBatchFinished must never overtake pending item updates");
            assertFalse(progressAfterFinish.get(), "onBatchFinished must never overtake pending progress updates");

            // Every single item must receive its exact final result with zero drops or duplicates
            assertEquals(0, duplicateCompletions.get());
            assertEquals(totalRows, deliveredById.size(), "All 2,500 final item results must be delivered");

            BatchSummary summary = finishedSummary.get();
            assertNotNull(summary);
            assertEquals(totalRows, summary.completedCount());
            for (ScanResult expected : summary.results()) {
                ScanResult actual = deliveredById.get(expected.getItem().getId());
                assertNotNull(actual, "Missing delivered UI result for item #" + expected.getItem().getId());
                assertEquals(expected.getOutcome(), actual.getOutcome());
                assertEquals(expected.getRisk(), actual.getRisk());
                assertEquals(expected.getScore(), actual.getScore());
            }

            // Progress must be coalesced, strictly non-decreasing, and reach (totalRows, totalRows)
            assertFalse(progressDone.isEmpty());
            assertTrue(progressDone.size() < totalRows / 2,
                    "Expected coalesced progress callbacks (< " + (totalRows / 2) + "), got " + progressDone.size());
            int prev = -1;
            for (int i = 0; i < progressDone.size(); i++) {
                int done = progressDone.get(i);
                assertTrue(done >= prev, "Progress must be monotonic: prev=" + prev + ", curr=" + done);
                assertEquals(totalRows, progressTotal.get(i));
                prev = done;
            }
            assertEquals(totalRows, progressDone.get(progressDone.size() - 1),
                    "Final delivered progress must equal totalRows");

            // UI executor submissions must be drastically lower than uncoalesced 3*N + 2 (= 7,502)
            long dispatches = controller.getUiDispatchCount();
            assertTrue(dispatches < totalRows / 2,
                    "Expected coalesced uiExecutor submissions (< " + (totalRows / 2) + "), got " + dispatches);
        } finally {
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
            simulatedFx.shutdown();
            assertTrue(simulatedFx.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void boundedUiBufferAppliesBackpressureWithoutDroppingFinalResultsAndYieldsForUiEvents(@TempDir Path tempDir)
            throws Exception {
        int totalRows = 120;
        int maxBuffered = 16;
        int maxPerPulse = 4;
        Path csv = tempDir.resolve("bounded_backpressure.csv");
        StringBuilder sb = new StringBuilder("type,content\n");
        for (int i = 1; i <= totalRows; i++) {
            sb.append("URL,https://bounded").append(i).append(".example/path").append('\n');
        }
        Files.writeString(csv, sb.toString(), StandardCharsets.UTF_8);

        ExecutorService simulatedFx = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "test-slow-fx");
            t.setDaemon(true);
            return t;
        });

        CountDownLatch firstItemsDelivered = new CountDownLatch(1);
        CountDownLatch userClickRan = new CountDownLatch(1);
        AtomicBoolean userClickRanBeforeFinish = new AtomicBoolean(false);
        AtomicBoolean finishedFlag = new AtomicBoolean(false);
        CountDownLatch finishedLatch = new CountDownLatch(1);
        Map<Integer, ScanResult> delivered = new HashMap<>();

        ProgressListener slowUiListener = new ProgressListener() {
            @Override public void onBatchStarted(List<ThreatItem> items) {}
            @Override public void onItemStarted(ThreatItem item) {}

            @Override
            public void onItemCompleted(ScanResult result) {
                delivered.put(result.getItem().getId(), result);
                firstItemsDelivered.countDown();
                try {
                    Thread.sleep(2L);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            @Override public void onProgress(int done, int total) {}

            @Override
            public void onBatchFinished() {
                finishedFlag.set(true);
                finishedLatch.countDown();
            }

            @Override public void onWarning(String message) {}
            @Override public void onError(String message) {}
        };

        AnalysisController controller = new AnalysisController(
                slowUiListener, simulatedFx, new RuleBasedAnalyzer(), new CsvParserService(),
                new BatchConfig(4, 32, 10_000L, 500L), new ScanHistoryService(), null,
                maxBuffered, 8, maxPerPulse);

        try {
            controller.analyzeCsv(csv.toFile());
            assertTrue(firstItemsDelivered.await(5, TimeUnit.SECONDS),
                    "First UI item slice must start draining");

            // Simulate a user clicking Cancel or another button while chunked UI draining is active
            simulatedFx.execute(() -> {
                userClickRanBeforeFinish.set(!finishedFlag.get());
                userClickRan.countDown();
            });

            assertTrue(userClickRan.await(5, TimeUnit.SECONDS),
                    "Simulated user click must not be starved behind all 120 items");
            assertTrue(userClickRanBeforeFinish.get(),
                    "Chunked yielding must allow UI input events to run before batch draining finishes");

            assertTrue(finishedLatch.await(15, TimeUnit.SECONDS));
            waitUntilIdle(controller, 5_000L);

            assertEquals(totalRows, delivered.size(), "Zero final results may be dropped under backpressure");
            assertTrue(controller.getPeakBufferedUiResults() <= maxBuffered,
                    "Buffered completed results must stay bounded at <= " + maxBuffered
                            + ", observed peak=" + controller.getPeakBufferedUiResults());
        } finally {
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
            simulatedFx.shutdown();
            assertTrue(simulatedFx.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void backToBackBatchesPreserveStrictBarrierOrderingWithoutInterleaving(@TempDir Path tempDir) throws Exception {
        Path csv1 = tempDir.resolve("batch1.csv");
        Path csv2 = tempDir.resolve("batch2.csv");
        StringBuilder sb1 = new StringBuilder("type,content\n");
        for (int i = 1; i <= 200; i++) {
            sb1.append("URL,https://b1-").append(i).append(".example\n");
        }
        StringBuilder sb2 = new StringBuilder("type,content\n");
        for (int i = 1; i <= 150; i++) {
            sb2.append("URL,https://b2-").append(i).append(".example\n");
        }
        Files.writeString(csv1, sb1.toString(), StandardCharsets.UTF_8);
        Files.writeString(csv2, sb2.toString(), StandardCharsets.UTF_8);

        ExecutorService simulatedFx = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "test-barrier-fx");
            t.setDaemon(true);
            return t;
        });

        CountDownLatch batch1StartEntered = new CountDownLatch(1);
        CountDownLatch releaseBatch1Start = new CountDownLatch(1);
        CountDownLatch twoBatchesFinished = new CountDownLatch(2);
        List<String> phaseLog = new ArrayList<>();
        AtomicInteger activeBatch = new AtomicInteger(0);
        AtomicInteger b1Items = new AtomicInteger(0);
        AtomicInteger b2Items = new AtomicInteger(0);
        AtomicBoolean orderViolation = new AtomicBoolean(false);

        ProgressListener barrierListener = new ProgressListener() {
            @Override
            public void onBatchStarted(List<ThreatItem> items) {
                int batchNum = activeBatch.incrementAndGet();
                phaseLog.add("START-" + batchNum + ":" + items.size());
                if (batchNum == 1) {
                    batch1StartEntered.countDown();
                    try {
                        releaseBatch1Start.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            }

            @Override public void onItemStarted(ThreatItem item) {}

            @Override
            public void onItemCompleted(ScanResult result) {
                int batchNum = activeBatch.get();
                String content = result.getItem().getContent();
                if (batchNum == 1) {
                    if (!content.contains("b1-")) orderViolation.set(true);
                    b1Items.incrementAndGet();
                } else if (batchNum == 2) {
                    if (!content.contains("b2-")) orderViolation.set(true);
                    b2Items.incrementAndGet();
                } else {
                    orderViolation.set(true);
                }
            }

            @Override public void onProgress(int done, int total) {}

            @Override
            public void onBatchFinished(BatchSummary summary) {
                int batchNum = activeBatch.get();
                phaseLog.add("FINISH-" + batchNum + ":" + summary.completedCount());
                twoBatchesFinished.countDown();
            }

            @Override public void onBatchFinished() { twoBatchesFinished.countDown(); }
            @Override public void onWarning(String message) {}
            @Override public void onError(String message) {}
        };

        AnalysisController controller = new AnalysisController(
                barrierListener, simulatedFx, new RuleBasedAnalyzer(), new CsvParserService(),
                new BatchConfig(4, 64, 10_000L, 500L), new ScanHistoryService(), null,
                512, 64, 32);

        try {
            controller.analyzeCsv(csv1.toFile());
            assertTrue(batch1StartEntered.await(5, TimeUnit.SECONDS));

            // Wait for Batch 1 backend to finish while FX thread is still paused inside B1's onBatchStarted
            waitUntilIdle(controller, 5_000L);
            assertFalse(controller.isBusy());

            // Immediately submit Batch 2 before Batch 1's UI items have drained
            controller.analyzeCsv(csv2.toFile());
            releaseBatch1Start.countDown();

            assertTrue(twoBatchesFinished.await(15, TimeUnit.SECONDS));
            waitUntilIdle(controller, 5_000L);

            assertFalse(orderViolation.get(), "Items from Batch 1 and Batch 2 must never interleave");
            assertEquals(200, b1Items.get());
            assertEquals(150, b2Items.get());
            assertEquals(List.of("START-1:200", "FINISH-1:200", "START-2:150", "FINISH-2:150"), phaseLog);
        } finally {
            releaseBatch1Start.countDown();
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
            simulatedFx.shutdown();
            assertTrue(simulatedFx.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void shutdownWhileUiBufferIsFullUnblocksProducerPromptlyWithoutDeadlock(@TempDir Path tempDir) throws Exception {
        Path csv = tempDir.resolve("stalled_fx.csv");
        StringBuilder sb = new StringBuilder("type,content\n");
        for (int i = 1; i <= 60; i++) {
            sb.append("URL,https://stalled").append(i).append(".example\n");
        }
        Files.writeString(csv, sb.toString(), StandardCharsets.UTF_8);

        CountDownLatch fxBlocked = new CountDownLatch(1);
        CountDownLatch releaseFx = new CountDownLatch(1);
        ExecutorService stalledFx = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "test-stalled-fx");
            t.setDaemon(true);
            return t;
        });

        ProgressListener blockingListener = new ProgressListener() {
            @Override
            public void onBatchStarted(List<ThreatItem> items) {
                fxBlocked.countDown();
                try {
                    releaseFx.await(15, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            @Override public void onItemStarted(ThreatItem item) {}
            @Override public void onItemCompleted(ScanResult result) {}
            @Override public void onProgress(int done, int total) {}
            @Override public void onBatchFinished() {}
            @Override public void onWarning(String message) {}
            @Override public void onError(String message) {}
        };

        AnalysisController controller = new AnalysisController(
                blockingListener, stalledFx, new RuleBasedAnalyzer(), new CsvParserService(),
                new BatchConfig(2, 16, 10_000L, 200L), new ScanHistoryService(), null,
                8, 4, 4);

        try {
            controller.analyzeCsv(csv.toFile());
            assertTrue(fxBlocked.await(5, TimeUnit.SECONDS));
            // Give workers a brief moment to fill the 8-item UI buffer and enter backpressure wait
            Thread.sleep(60L);

            // Shutdown must unblock backpressure immediately even while simulated FX is still stalled
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS),
                    "Controller shutdown must not deadlock when UI executor is stalled");
            assertFalse(controller.isBusy());
        } finally {
            releaseFx.countDown();
            controller.shutdown();
            stalledFx.shutdownNow();
            stalledFx.awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    @Test
    void excessiveCsvWarningsAreBoundedWhilePreservingFinalItemsAndOrder(@TempDir Path tempDir) throws Exception {
        Path csv = tempDir.resolve("many_warnings.csv");
        StringBuilder sb = new StringBuilder("type,content\n");
        for (int i = 1; i <= 200; i++) {
            sb.append("UNKNOWN_TYPE,bad-row-").append(i).append('\n');
        }
        for (int i = 1; i <= 5; i++) {
            sb.append("URL,https://valid").append(i).append(".example\n");
        }
        Files.writeString(csv, sb.toString(), StandardCharsets.UTF_8);

        List<Runnable> queuedUiTasks = Collections.synchronizedList(new ArrayList<>());
        Executor deferredUi = queuedUiTasks::add;

        List<String> warningList = new ArrayList<>();
        List<ScanResult> completedList = new ArrayList<>();
        AtomicBoolean warningAfterBatchStart = new AtomicBoolean(false);
        AtomicInteger startedCount = new AtomicInteger(0);
        AtomicInteger finishedCount = new AtomicInteger(0);

        ProgressListener listener = new ProgressListener() {
            @Override
            public void onBatchStarted(List<ThreatItem> items) {
                startedCount.incrementAndGet();
            }

            @Override public void onItemStarted(ThreatItem item) {}

            @Override
            public void onItemCompleted(ScanResult result) {
                completedList.add(result);
            }

            @Override public void onProgress(int done, int total) {}

            @Override
            public void onBatchFinished(BatchSummary summary) {
                finishedCount.incrementAndGet();
            }

            @Override public void onBatchFinished() { finishedCount.incrementAndGet(); }

            @Override
            public void onWarning(String message) {
                if (startedCount.get() > 0) {
                    warningAfterBatchStart.set(true);
                }
                warningList.add(message);
            }

            @Override public void onError(String message) {}
        };

        AnalysisController controller = new AnalysisController(
                listener, deferredUi, new RuleBasedAnalyzer(), new CsvParserService(),
                new BatchConfig(2, 16, 10_000L, 500L), new ScanHistoryService());

        try {
            controller.analyzeCsv(csv.toFile());
            waitUntilIdle(controller, 5_000L);

            // Drain deferred UI slices iteratively (simulating async FX pulses)
            int safety = 0;
            while (!queuedUiTasks.isEmpty() && safety++ < 500) {
                Runnable next = queuedUiTasks.remove(0);
                next.run();
            }

            assertFalse(warningAfterBatchStart.get(), "Warnings must stay ordered before onBatchStarted");
            assertEquals(65, warningList.size(),
                    "200 warnings must be bounded to 64 + 1 omission summary notice");
            assertTrue(warningList.get(64).contains("136 additional CSV warning(s)"));
            assertEquals(1, startedCount.get());
            assertEquals(5, completedList.size(), "All 5 valid final ScanResults must be delivered");
            assertEquals(1, finishedCount.get());
        } finally {
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void cancelDuringCancellableCsvParsingAbortsReadWithoutSubmittingItemsOrGhostHistory(@TempDir Path tempDir)
            throws Exception {
        Path csv = tempDir.resolve("abort_mid_parse.csv");
        StringBuilder sb = new StringBuilder("type,content\n");
        for (int i = 1; i <= 1_200; i++) {
            sb.append("URL,https://parse-cancel-").append(i).append(".example\n");
        }
        Files.writeString(csv, sb.toString(), StandardCharsets.UTF_8);

        CountDownLatch parseEntered = new CountDownLatch(1);
        CountDownLatch cancelTriggered = new CountDownLatch(1);
        AtomicInteger analyzerInvocations = new AtomicInteger(0);
        AtomicInteger batchStartedCount = new AtomicInteger(0);

        CsvParserService realParser = new CsvParserService();
        CsvParserService coordinatedParser = new CsvParserService() {
            @Override
            public ParseResult parse(File file, BooleanSupplier isCancelled) throws CsvFormatException {
                parseEntered.countDown();
                try {
                    assertTrue(cancelTriggered.await(5, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                // Delegate to real CsvParserService with controller's live cancel signal
                return realParser.parse(file, isCancelled);
            }
        };

        ThreatAnalyzer countingAnalyzer = item -> {
            analyzerInvocations.incrementAndGet();
            return ScanResult.done(item, 0, RiskLevel.LOW, List.of("ok"));
        };

        TestUiListener listener = new TestUiListener() {
            @Override
            public void onBatchStarted(List<ThreatItem> items) {
                batchStartedCount.incrementAndGet();
            }
        };
        ScanHistoryService history = new ScanHistoryService();
        AnalysisController controller = new AnalysisController(
                listener, Runnable::run, countingAnalyzer, coordinatedParser, BatchConfig.defaults(), history);

        try {
            controller.analyzeCsv(csv.toFile());
            assertTrue(parseEntered.await(5, TimeUnit.SECONDS));

            controller.cancel();
            cancelTriggered.countDown();

            assertTrue(listener.finishedLatch.await(5, TimeUnit.SECONDS));
            waitUntilIdle(controller, 2_000L);

            assertFalse(controller.isBusy());
            assertEquals(0, analyzerInvocations.get(),
                    "Cancellation during parsing must prevent any items from reaching AnalysisService");
            assertEquals(0, batchStartedCount.get(),
                    "Aborted parse must not emit onBatchStarted for partial or unstarted items");
            assertEquals(0, history.size(),
                    "Parse-phase cancellation must not record a 0-item ghost batch in history");

            BatchSummary summary = listener.lastSummary.get();
            assertNotNull(summary);
            assertTrue(summary.batchCancelled());
            assertEquals(0, summary.totalItems());
            assertEquals(0, summary.completedCount());
        } finally {
            cancelTriggered.countDown();
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    @Test
    void cancelDuringRunningCsvBatchCancelsInFlightAnalysisViaAnalysisService(@TempDir Path tempDir)
            throws Exception {
        Path csv = tempDir.resolve("running_cancel.csv");
        StringBuilder sb = new StringBuilder("type,content\n");
        for (int i = 1; i <= 16; i++) {
            sb.append("URL,https://running-cancel-").append(i).append(".example\n");
        }
        Files.writeString(csv, sb.toString(), StandardCharsets.UTF_8);

        CountDownLatch twoWorkersRunning = new CountDownLatch(2);
        ThreatAnalyzer blockingAnalyzer = item -> {
            twoWorkersRunning.countDown();
            try {
                Thread.sleep(5_000L);
                return ScanResult.done(item, 0, RiskLevel.LOW, List.of("done"));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new com.threatscan.exception.AnalysisException("Cancelled", e);
            }
        };

        TestUiListener listener = new TestUiListener();
        ScanHistoryService history = new ScanHistoryService();
        AnalysisController controller = new AnalysisController(
                listener, Runnable::run, blockingAnalyzer, new CsvParserService(),
                new BatchConfig(2, 8, 10_000L, 500L), history);

        try {
            controller.analyzeCsv(csv.toFile());
            assertTrue(twoWorkersRunning.await(5, TimeUnit.SECONDS),
                    "Workers must enter AnalysisService before cancelling running batch");

            controller.cancel();

            assertTrue(listener.finishedLatch.await(5, TimeUnit.SECONDS));
            waitUntilIdle(controller, 2_000L);

            assertFalse(controller.isBusy());
            BatchSummary summary = listener.lastSummary.get();
            assertNotNull(summary);
            assertTrue(summary.batchCancelled());
            assertEquals(16, summary.totalItems());
            assertEquals(16, summary.cancelledCount());
            assertEquals(0, summary.completedCount());
            assertEquals(0, summary.lowCount());
            assertEquals(16, summary.notVerifiedCount());
            assertEquals(1, history.size());
        } finally {
            controller.shutdown();
            assertTrue(controller.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    private static void waitUntilIdle(AnalysisController controller, long timeoutMs) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        while (controller.isBusy() && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
    }

    private static class TestUiListener implements ProgressListener {
        final List<Integer> progressDone = Collections.synchronizedList(new ArrayList<>());
        final List<Integer> progressTotal = Collections.synchronizedList(new ArrayList<>());
        final List<String> warnings = Collections.synchronizedList(new ArrayList<>());
        final List<String> errors = Collections.synchronizedList(new ArrayList<>());
        final AtomicInteger batchFinishedCount = new AtomicInteger(0);
        final AtomicReference<BatchSummary> lastSummary = new AtomicReference<>();
        final CountDownLatch finishedLatch = new CountDownLatch(1);

        @Override
        public void onBatchStarted(List<ThreatItem> items) {}

        @Override
        public void onItemStarted(ThreatItem item) {}

        @Override
        public void onItemCompleted(ScanResult result) {}

        @Override
        public void onProgress(int done, int total) {
            progressDone.add(done);
            progressTotal.add(total);
        }

        @Override
        public void onBatchFinished() {
            batchFinishedCount.incrementAndGet();
            finishedLatch.countDown();
        }

        @Override
        public void onBatchFinished(BatchSummary summary) {
            lastSummary.set(summary);
            onBatchFinished();
        }

        @Override
        public void onWarning(String message) {
            warnings.add(message);
        }

        @Override
        public void onError(String message) {
            errors.add(message);
        }
    }
}
