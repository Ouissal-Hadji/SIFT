package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.Status;
import com.threatscan.model.ThreatItem;
import org.junit.jupiter.api.Test;

import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RuleEngineConcurrencyTest {

    @Test
    void ruleBasedAnalyzerIsStatelessAndDeterministicUnderConcurrentLoad() throws Exception {
        RuleBasedAnalyzer sharedAnalyzer = new RuleBasedAnalyzer();

        List<ThreatItem> corpus = List.of(
                new ThreatItem(1, InputType.URL, "https://www.example.edu/courses/cs302"),
                new ThreatItem(2, InputType.URL, "http://192.168.1.50/portal/update"),
                new ThreatItem(3, InputType.URL, "http://brand.account-security.example-portal.net/login"),
                new ThreatItem(4, InputType.URL, "http://user:token@secure-portal.net/auth"),
                new ThreatItem(5, InputType.URL, "https://bit.ly/3xYzAb"),
                new ThreatItem(6, InputType.URL, "https://xn--pple-43d.com/verify"),
                new ThreatItem(7, InputType.URL, "https://example.com/" + "a".repeat(70)),
                new ThreatItem(8, InputType.MESSAGE, "Your lab appointment is confirmed for tomorrow at 2:00 PM."),
                new ThreatItem(9, InputType.MESSAGE, "URGENT: account suspended, send your password now http://192.168.1.50/login"),
                new ThreatItem(10, InputType.MESSAGE, "Please review your weekly account digest and notification settings."),
                new ThreatItem(11, InputType.MESSAGE, "You won a prize! Claim your gift at www.example.com"),
                new ThreatItem(12, InputType.MESSAGE, "Line 1 notice\nVisit http://10.0.0.5/verify immediately")
        );

        // Sequential baseline
        List<ScanResult> expected = new ArrayList<>(corpus.size());
        for (ThreatItem item : corpus) {
            expected.add(sharedAnalyzer.analyze(item));
        }

        int threads = 16;
        int iterationsPerThread = 625; // 16 * 625 = 10,000 concurrent evaluations
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);

        try {
            List<Future<Void>> futures = new ArrayList<>(threads);
            for (int t = 0; t < threads; t++) {
                final int threadIdx = t;
                Callable<Void> task = () -> {
                    ready.countDown();
                    assertTrue(start.await(5, TimeUnit.SECONDS));
                    for (int i = 0; i < iterationsPerThread; i++) {
                        int idx = (threadIdx + i) % corpus.size();
                        ScanResult actual = sharedAnalyzer.analyze(corpus.get(idx));
                        ScanResult baseline = expected.get(idx);
                        assertEquals(baseline.getScore(), actual.getScore());
                        assertEquals(baseline.getRisk(), actual.getRisk());
                        assertEquals(Status.DONE, actual.getStatus());
                        assertEquals(ScanOutcome.COMPLETED, actual.getOutcome());
                        assertEquals(baseline.getReasons(), actual.getReasons());
                    }
                    return null;
                };
                futures.add(pool.submit(task));
            }

            assertTrue(ready.await(5, TimeUnit.SECONDS));
            start.countDown();

            for (Future<Void> future : futures) {
                future.get(15, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
            pool.awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    @Test
    void ruleBasedAnalyzerRejectsBlankInputsAndPreservesMessageRulesEmptyContract() {
        RuleBasedAnalyzer analyzer = new RuleBasedAnalyzer();

        assertThrows(AnalysisException.class, () -> analyzer.analyze(null));
        assertThrows(AnalysisException.class,
                () -> analyzer.analyze(new ThreatItem(1, InputType.MESSAGE, "")));
        assertThrows(AnalysisException.class,
                () -> analyzer.analyze(new ThreatItem(2, InputType.MESSAGE, "   \t\n  ")));
        assertThrows(AnalysisException.class,
                () -> analyzer.analyze(new ThreatItem(3, InputType.URL, "   ")));

        // Legacy MessageRules.evaluate("") contract remains unchanged
        RuleOutcome emptyOutcome = MessageRules.evaluate("");
        assertEquals(0, emptyOutcome.score());
        assertTrue(emptyOutcome.reasons().isEmpty());
    }

    @Test
    void urlRulesChecksTrimmedLengthAndPreservesMalformedUrlCause() throws Exception {
        String paddedShortUrl = "   https://example.com/" + "a".repeat(50) + "          ";
        assertTrue(paddedShortUrl.length() > 75);
        assertTrue(paddedShortUrl.trim().length() <= 75);
        RuleOutcome shortOutcome = UrlRules.evaluate(paddedShortUrl);
        assertEquals(0, shortOutcome.score());

        String genuineLongUrl = "https://example.com/" + "a".repeat(60);
        assertTrue(genuineLongUrl.length() > 75);
        RuleOutcome longOutcome = UrlRules.evaluate(genuineLongUrl);
        assertEquals(1, longOutcome.score());

        AnalysisException ex = assertThrows(AnalysisException.class,
                () -> UrlRules.evaluate("http://bad host with spaces.com"));
        assertEquals("Malformed URL", ex.getMessage());
        assertInstanceOf(URISyntaxException.class, ex.getCause());
    }

    @Test
    void messageRulesDetectsIpUrlAcrossMultipleLines() {
        String multiline = "Hello user,\nPlease visit http://192.168.1.50/portal\nThank you.";
        RuleOutcome outcome = MessageRules.evaluate(multiline);
        // Link (+1) + IP-based URL (+3) = 4
        assertEquals(4, outcome.score());
        assertEquals(RiskLevel.MEDIUM, ScoreMapper.map(outcome.score()));
        assertTrue(outcome.reasons().stream().anyMatch(r -> r.contains("IP-based URL")));
    }

    @Test
    void hybridThreatAnalyzerThrowsCancelledWhenInterruptedDuringAiAssess() {
        GeminiAiService interruptedService = new GeminiAiService() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public AiAssessment assess(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
                Thread.currentThread().interrupt();
                return null;
            }
        };

        HybridThreatAnalyzer analyzer = new HybridThreatAnalyzer(new RuleBasedAnalyzer(), interruptedService);
        ThreatItem safeItem = new ThreatItem(1, InputType.URL, "https://www.google.com");

        try {
            AnalysisException ex = assertThrows(AnalysisException.class, () -> analyzer.analyze(safeItem));
            assertEquals("Cancelled", ex.getMessage());
            assertTrue(Thread.currentThread().isInterrupted(), "Interrupt status must remain preserved");
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void hybridThreatAnalyzerThrowsCancelledWhenInterruptedWithRuntimeException() {
        GeminiAiService interruptedThrowingService = new GeminiAiService() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public AiAssessment assess(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
                Thread.currentThread().interrupt();
                throw new RuntimeException("aborted");
            }
        };

        HybridThreatAnalyzer analyzer = new HybridThreatAnalyzer(new RuleBasedAnalyzer(), interruptedThrowingService);
        ThreatItem safeItem = new ThreatItem(1, InputType.URL, "https://www.google.com");

        try {
            AnalysisException ex = assertThrows(AnalysisException.class, () -> analyzer.analyze(safeItem));
            assertEquals("Cancelled", ex.getMessage());
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void hybridThreatAnalyzerPropagatesSeriousJvmError() {
        GeminiAiService errorService = new GeminiAiService() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public AiAssessment assess(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
                throw new AssertionError("Simulated serious JVM error");
            }
        };

        HybridThreatAnalyzer analyzer = new HybridThreatAnalyzer(new RuleBasedAnalyzer(), errorService);
        ThreatItem item = new ThreatItem(1, InputType.URL, "https://example.com");

        assertThrows(AssertionError.class, () -> analyzer.analyze(item));
    }

    @Test
    void aiAnalyzerDistinguishesInterruptionFromUnavailableService() {
        GeminiAiService interruptedService = new GeminiAiService() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public AiAssessment assess(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
                Thread.currentThread().interrupt();
                return null;
            }
        };

        AiAnalyzer interruptedAnalyzer = new AiAnalyzer(interruptedService);
        ThreatItem item = new ThreatItem(1, InputType.URL, "https://example.com");

        try {
            AnalysisException ex = assertThrows(AnalysisException.class, () -> interruptedAnalyzer.analyze(item));
            assertEquals("Cancelled", ex.getMessage());
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }

        GeminiAiService offlineService = new GeminiAiService() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public AiAssessment assess(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
                return null;
            }
        };

        AiAnalyzer offlineAnalyzer = new AiAnalyzer(offlineService);
        AnalysisException offlineEx = assertThrows(AnalysisException.class, () -> offlineAnalyzer.analyze(item));
        assertEquals("AI service unavailable or timed out", offlineEx.getMessage());
        assertFalse(Thread.currentThread().isInterrupted());
    }
}
