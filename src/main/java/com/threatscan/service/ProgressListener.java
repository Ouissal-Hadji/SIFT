package com.threatscan.service;

import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import java.util.List;

/** Callbacks from the backend to the UI. All are called on the JavaFX thread. */
public interface ProgressListener {
    void onBatchStarted(List<ThreatItem> items);   // show all rows as PENDING
    void onItemStarted(ThreatItem item);           // row -> RUNNING
    void onItemCompleted(ScanResult result);       // row -> DONE / NOT_VERIFIED
    void onProgress(int done, int total);          // global progress bar
    void onBatchFinished();                        // everything finished (or cancelled)
    void onWarning(String message);                // e.g. "Line 7 skipped: invalid type"
    void onError(String message);                  // e.g. "File not found"
}