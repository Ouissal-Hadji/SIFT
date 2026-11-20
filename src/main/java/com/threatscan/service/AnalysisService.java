package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;

import java.util.List;
import java.util.Objects;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * SPRINT 1 - SEQUENTIAL engine: analyzes the items ONE BY ONE, in order.
 * (The thread-pool version is kept for Sprint 2 in the branch sprint2/concurrent-service.)
 *
 * Rule: every item produces EXACTLY ONE ScanResult. If anything goes wrong -> NOT_VERIFIED, never "safe".
 */
public class AnalysisService {
    private static final Logger LOG = Logger.getLogger(AnalysisService.class.getName());

    private final ThreatAnalyzer analyzer;
    private volatile boolean cancelled;   // written by the UI thread (Cancel button), read by the analysis thread

    public AnalysisService(ThreatAnalyzer analyzer) {
        this.analyzer = Objects.requireNonNull(analyzer, "analyzer");
    }

    /** Analyzes all items one after another. Returns when the last item is done (or after Cancel). */
    public void analyzeAll(List<ThreatItem> items, ProgressListener listener) {
        Objects.requireNonNull(items, "items");
        Objects.requireNonNull(listener, "listener");
        cancelled = false;
        int total = items.size();
        int done = 0;
        try {
            for (ThreatItem item : items) {
                ScanResult result;
                if (cancelled) {
                    result = ScanResult.notVerified(item, "Cancelled");
                } else {
                    safely(() -> listener.onItemStarted(item));
                    result = analyzeOne(item);
                }
                done++;
                ScanResult r = result;
                int d = done;
                safely(() -> listener.onItemCompleted(r));
                safely(() -> listener.onProgress(d, total));
            }
        } finally {
            safely(listener::onBatchFinished);
        }
    }

    /** Called by the Cancel button: the remaining items become NOT_VERIFIED "Cancelled". */
    public void cancel() {
        cancelled = true;
    }

    /** Analyzes ONE item. Never throws: any problem becomes NOT_VERIFIED. */
    private ScanResult analyzeOne(ThreatItem item) {
        try {
            ScanResult r = analyzer.analyze(item);
            return r != null ? r : ScanResult.notVerified(item, "Analyzer returned no result");
        } catch (AnalysisException e) {
            return ScanResult.notVerified(item, e.getMessage());          // expected failure (bad URL, API down...)
        } catch (Throwable t) {
            LOG.log(Level.WARNING, "Unexpected analyzer failure for " + item, t);
            return ScanResult.notVerified(item, "Unexpected error: " + t); // safety net
        }
    }

    /** A bug in the UI listener must never break our loop. */
    private static void safely(Runnable r) {
        try { r.run(); } catch (Throwable t) { LOG.log(Level.WARNING, "Listener failed", t); }
    }
}