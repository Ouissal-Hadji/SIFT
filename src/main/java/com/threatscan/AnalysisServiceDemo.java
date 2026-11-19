package com.threatscan;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.*;
import com.threatscan.service.*;

import java.util.List;

public class AnalysisServiceDemo {
    public static void main(String[] args) {
        // fake analyzer: "boom" fails, "crash" is a bug, the others are LOW
        ThreatAnalyzer fake = item -> {
            if (item.getContent().equals("boom")) throw new AnalysisException("API unavailable");
            if (item.getContent().equals("crash")) throw new IllegalStateException("bug in analyzer");
            return ScanResult.done(item, 1, RiskLevel.LOW, List.of("ok"));
        };

        ProgressListener printer = new ProgressListener() {
            public void onBatchStarted(List<ThreatItem> items) { System.out.println("batch started: " + items.size() + " items"); }
            public void onItemStarted(ThreatItem item) { System.out.println("  start  " + item); }
            public void onItemCompleted(ScanResult r) { System.out.println("  result " + r); }
            public void onProgress(int done, int total) { System.out.println("  progress " + done + "/" + total); }
            public void onBatchFinished() { System.out.println("BATCH FINISHED"); }
            public void onWarning(String m) { System.out.println("warning: " + m); }
            public void onError(String m) { System.out.println("error: " + m); }
        };

        AnalysisService service = new AnalysisService(fake);
        service.analyzeAll(List.of(
                new ThreatItem(1, InputType.URL, "http://a.com"),
                new ThreatItem(2, InputType.URL, "boom"),
                new ThreatItem(3, InputType.MESSAGE, "crash"),
                new ThreatItem(4, InputType.MESSAGE, "hello")), printer);
        System.out.println("(analyzeAll returns only when everything is done)");
    }
}