package com.threatscan.benchmark;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.BatchSummary;
import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.ProgressListener;
import com.threatscan.service.ThreatAnalyzer;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Deterministic, local, in-memory dataset generator and sequential baseline verifier
 * for Sprint 2 concurrency benchmarks.
 *
 * Uses zero network access, zero Gemini AI calls, and zero disk I/O during timed runs.
 */
final class BenchmarkDataset {

    private BenchmarkDataset() {
    }

    /**
     * Generates a reproducible mixed dataset of URLs (50%) and Messages (50%) covering
     * LOW, MEDIUM, HIGH, and FAILED (NOT_VERIFIED) outcomes in a fixed 20-item cycle:
     * - 6 LOW, 6 MEDIUM, 6 HIGH (18 COMPLETED per 20 items)
     * - 2 invalid inputs (1 malformed URL + 1 blank message -> 2 FAILED / NOT_VERIFIED per 20 items)
     */
    static List<ThreatItem> createMixedDataset(int size) {
        if (size < 1) {
            throw new IllegalArgumentException("Dataset size must be at least 1");
        }
        List<ThreatItem> items = new ArrayList<>(size);
        for (int i = 0; i < size; i++) {
            int id = i + 1;
            int slot = i % 20;
            items.add(buildItem(id, slot));
        }
        return List.copyOf(items);
    }

    private static ThreatItem buildItem(int id, int slot) {
        return switch (slot) {
            // URL - LOW (3)
            case 0 -> new ThreatItem(id, InputType.URL,
                    "https://www.example.edu/courses/cs302/item-" + id);
            case 1 -> new ThreatItem(id, InputType.URL,
                    "https://docs.university.org/syllabus/module-" + id);
            case 2 -> new ThreatItem(id, InputType.URL,
                    "https://portal.campus.edu/library/catalog/" + id);

            // URL - MEDIUM (3)
            case 3 -> new ThreatItem(id, InputType.URL,
                    "http://www.example-news-blog.org/articles/guide-" + id + ".html");
            case 4 -> new ThreatItem(id, InputType.URL,
                    "http://bit.ly/promo-offer-" + id);
            case 5 -> new ThreatItem(id, InputType.URL,
                    "http://service.example.org/portal/verify/session/" + id + "/details/confirmation/index.html");

            // URL - HIGH (3)
            case 6 -> new ThreatItem(id, InputType.URL,
                    "http://192.168.1.50/portal/update/item-" + id);
            case 7 -> new ThreatItem(id, InputType.URL,
                    "http://brand.account-security.example-portal.net/login?id=" + id);
            case 8 -> new ThreatItem(id, InputType.URL,
                    "http://user:token@xn--secure-portal.net/auth/" + id);

            // URL - FAILED / NOT_VERIFIED (1)
            case 9 -> new ThreatItem(id, InputType.URL,
                    "ht!tp://invalid_url_format.com/test/" + id);

            // MESSAGE - LOW (3)
            case 10 -> new ThreatItem(id, InputType.MESSAGE,
                    "Your lab appointment #" + id + " is confirmed for tomorrow at 2:00 PM. Reply 1 to confirm.");
            case 11 -> new ThreatItem(id, InputType.MESSAGE,
                    "Reminder: CS302 project review session #" + id + " starts at 10:00 AM in Room B12.");
            case 12 -> new ThreatItem(id, InputType.MESSAGE,
                    "Your course schedule update #" + id + " has been published on the student intranet.");

            // MESSAGE - MEDIUM (3)
            case 13 -> new ThreatItem(id, InputType.MESSAGE,
                    "Please review your weekly account digest and notification settings (ref #" + id + ").");
            case 14 -> new ThreatItem(id, InputType.MESSAGE,
                    "Urgent notice #" + id + ": please check https://campus.example.edu/notices for schedule changes.");
            case 15 -> new ThreatItem(id, InputType.MESSAGE,
                    "Final reminder #" + id + ": your account suspended alert requires visiting https://help.example.org/status.");

            // MESSAGE - HIGH (3)
            case 16 -> new ThreatItem(id, InputType.MESSAGE,
                    "Notice #" + id + ": Account verification required within 24 hours. Visit http://192.168.1.50/verify to prevent suspension.");
            case 17 -> new ThreatItem(id, InputType.MESSAGE,
                    "URGENT #" + id + ": Claim your cash prize immediately! Enter your password and OTP at http://10.0.0.5/claim.");
            case 18 -> new ThreatItem(id, InputType.MESSAGE,
                    "Last chance #" + id + ": Account blocked. Confirm your card number within 24 hours at https://verify.example.net/fix.");

            // MESSAGE - FAILED / NOT_VERIFIED (1)
            default -> new ThreatItem(id, InputType.MESSAGE, "   ");
        };
    }

    /**
     * Direct sequential baseline (Sprint 1 execution style): runs items one-by-one on the
     * calling thread with symmetric ProgressListener notifications and zero executor/queue overhead.
     */
    static BatchSummary runDirectSequential(
            ThreatAnalyzer analyzer,
            List<ThreatItem> items,
            ProgressListener listener
    ) {
        Objects.requireNonNull(analyzer, "analyzer");
        Objects.requireNonNull(items, "items");
        Objects.requireNonNull(listener, "listener");

        Instant startedAt = Instant.now();
        int total = items.size();
        List<ScanResult> results = new ArrayList<>(total);

        for (int i = 0; i < total; i++) {
            ThreatItem item = items.get(i);
            listener.onItemStarted(item);

            ScanResult result;
            try {
                ScanResult raw = analyzer.analyze(item);
                result = raw != null ? raw : ScanResult.failed(item, "Analyzer returned no result");
            } catch (AnalysisException e) {
                result = ScanResult.failed(item, e.getMessage());
            } catch (RuntimeException e) {
                String detail = (e.getMessage() != null && !e.getMessage().isBlank())
                        ? "Unexpected error: " + e.getMessage()
                        : "Unexpected error: " + e.getClass().getSimpleName();
                result = ScanResult.failed(item, detail);
            }

            results.add(result);
            listener.onItemCompleted(result);
            listener.onProgress(i + 1, total);
        }

        BatchSummary summary = BatchSummary.fromResults(
                0L,
                startedAt,
                Instant.now(),
                1,
                false,
                results
        );
        listener.onBatchFinished(summary);
        return summary;
    }

    /**
     * Asserts strict functional parity between a concurrent run and the sequential baseline,
     * plus zero unexpected cancellations/timeouts and never reporting non-completed items as LOW.
     */
    static void assertExactParity(BatchSummary baseline, BatchSummary actual) {
        assertFalse(actual.batchCancelled(), "Benchmark batch must not be cancelled");
        assertEquals(0, actual.cancelledCount(), "Benchmark batch must have zero cancelled items");
        assertEquals(0, actual.timedOutCount(), "Benchmark batch must have zero timed-out items");

        assertEquals(baseline.totalItems(), actual.totalItems(), "Total item count mismatch");
        assertEquals(baseline.completedCount(), actual.completedCount(), "Completed count mismatch");
        assertEquals(baseline.failedCount(), actual.failedCount(), "Failed count mismatch");
        assertEquals(baseline.lowCount(), actual.lowCount(), "LOW risk count mismatch");
        assertEquals(baseline.mediumCount(), actual.mediumCount(), "MEDIUM risk count mismatch");
        assertEquals(baseline.highCount(), actual.highCount(), "HIGH risk count mismatch");
        assertEquals(baseline.notVerifiedCount(), actual.notVerifiedCount(), "NOT_VERIFIED count mismatch");

        List<ScanResult> expectedResults = baseline.results();
        List<ScanResult> actualResults = actual.results();
        assertEquals(expectedResults.size(), actualResults.size(), "Result list size mismatch");

        for (int i = 0; i < expectedResults.size(); i++) {
            ScanResult exp = expectedResults.get(i);
            ScanResult act = actualResults.get(i);
            assertEquals(exp.getItem().getId(), act.getItem().getId(), "Item ID order mismatch at index " + i);
            assertEquals(exp.getItem().getType(), act.getItem().getType(), "Item type mismatch at index " + i);
            assertEquals(exp.getItem().getContent(), act.getItem().getContent(), "Item content mismatch at index " + i);
            assertEquals(exp.getOutcome(), act.getOutcome(), "Outcome mismatch at index " + i);
            assertEquals(exp.getStatus(), act.getStatus(), "Status mismatch at index " + i);
            assertEquals(exp.getRisk(), act.getRisk(), "Risk level mismatch at index " + i);
            assertEquals(exp.getScore(), act.getScore(), "Score mismatch at index " + i);
            assertEquals(exp.getReasons(), act.getReasons(), "Reasons mismatch at index " + i);
            assertEquals(exp.getMessage(), act.getMessage(), "Message mismatch at index " + i);

            if (act.getOutcome() != ScanOutcome.COMPLETED) {
                assertEquals(RiskLevel.NOT_VERIFIED, act.getRisk(),
                        "Non-completed item must be NOT_VERIFIED at index " + i);
                assertNotEquals(RiskLevel.LOW, act.getRisk(),
                        "Non-completed item must never be LOW at index " + i);
            }
        }
    }
}
