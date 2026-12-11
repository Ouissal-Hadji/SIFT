package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;

import java.util.ArrayList;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Hybrid analyzer combining rule-based detection as primary assessment
 * with Gemini AI as a secondary assessment.
 *
 * Fails gracefully if unavailable and serves as a secondary assessment.
 */
public final class HybridThreatAnalyzer implements ThreatAnalyzer {
    private static final Logger LOG = Logger.getLogger(HybridThreatAnalyzer.class.getName());

    private final ThreatAnalyzer primaryAnalyzer;
    private final GeminiAiService aiService;

    public HybridThreatAnalyzer() {
        this(new RuleBasedAnalyzer(), GeminiAiService.getInstance());
    }

    public HybridThreatAnalyzer(ThreatAnalyzer primaryAnalyzer, GeminiAiService aiService) {
        this.primaryAnalyzer = primaryAnalyzer;
        this.aiService = aiService;
    }

    @Override
    public ScanResult analyze(ThreatItem item) throws AnalysisException {
        if (Thread.currentThread().isInterrupted()) {
            throw new AnalysisException("Cancelled");
        }

        // 1. Primary assessment (deterministic rules)
        ScanResult ruleResult = primaryAnalyzer.analyze(item);
        if (Thread.currentThread().isInterrupted()) {
            throw new AnalysisException("Cancelled");
        }
        if (ruleResult == null || ruleResult.getRisk() == RiskLevel.NOT_VERIFIED) {
            return ruleResult;
        }

        // 2. Secondary assessment (Gemini AI)
        if (!aiService.isConfigured()) {
            return ruleResult;
        }

        try {
            GeminiAiService.AiAssessment ai = aiService.assess(
                    item.getType(),
                    item.getContent(),
                    ruleResult.getScore(),
                    ruleResult.getRisk()
            );

            if (Thread.currentThread().isInterrupted()) {
                throw new AnalysisException("Cancelled");
            }

            if (ai != null && ai.explanation() != null && !ai.explanation().isBlank()) {
                List<String> enrichedReasons = new ArrayList<>(ruleResult.getReasons());
                enrichedReasons.add("AI Assessment (" + ai.risk() + "): " + ai.explanation());

                RiskLevel finalRisk = ruleResult.getRisk();
                if (ai.risk() == RiskLevel.HIGH && finalRisk == RiskLevel.LOW) {
                    finalRisk = RiskLevel.MEDIUM;
                } else if (ai.risk() == RiskLevel.HIGH && finalRisk == RiskLevel.MEDIUM) {
                    finalRisk = RiskLevel.HIGH;
                }

                return ScanResult.done(
                        item,
                        ruleResult.getScore(),
                        finalRisk,
                        enrichedReasons
                );
            }
        } catch (RuntimeException e) {
            if (Thread.currentThread().isInterrupted()) {
                throw new AnalysisException("Cancelled", e);
            }
            LOG.log(Level.FINE, "Gemini secondary assessment unavailable: " + e.getMessage());
        }

        return ruleResult;
    }
}
