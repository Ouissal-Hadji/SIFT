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
import com.threatscan.service.GeminiAiService;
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
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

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

        GeminiAiService stubAi = new GeminiAiService() {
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
            AtomicReference<GeminiAiService.DetailedAiResponse> nullResp = new AtomicReference<>(
                    new GeminiAiService.DetailedAiResponse("sentinel", "sentinel"));
            controller.explainWithAi(null, null, nullResp::set);
            assertNull(nullResp.get());
            assertEquals(1, uiExecutorInvocations.get());

            // Valid request executes on bounded AI pool and delivers via injected uiExecutor
            ThreatItem item = new ThreatItem(1, InputType.URL, "http://192.168.1.50/login");
            ScanResult scanResult = ScanResult.done(item, 7, RiskLevel.HIGH, List.of("Uses HTTP"));
            CountDownLatch aiDone = new CountDownLatch(1);
            AtomicReference<GeminiAiService.DetailedAiResponse> received = new AtomicReference<>();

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

        GeminiAiService blockingAi = new GeminiAiService() {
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
