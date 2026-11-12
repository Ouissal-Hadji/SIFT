package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;

/**
 * Anything that can analyze one item (rule-based, API, AI).
 * Called from several threads at once: keep implementations STATELESS.
 * If the check cannot be completed, throw AnalysisException.
 */
public interface ThreatAnalyzer {
    ScanResult analyze(ThreatItem item) throws AnalysisException;
}