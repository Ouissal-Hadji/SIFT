package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;

import java.util.List;

/**
 * Standalone AI Analyzer using the Groq API.
 * Fails gracefully with AnalysisException if AI is unavailable.
 */
public final class AiAnalyzer implements ThreatAnalyzer {

    private final GroqAiService aiService;

    public AiAnalyzer() {
        this(GroqAiService.getInstance());
    }

    public AiAnalyzer(GroqAiService aiService) {
        this.aiService = aiService;
    }

    @Override
    public ScanResult analyze(ThreatItem item) throws AnalysisException {
        if (Thread.currentThread().isInterrupted()) {
            throw new AnalysisException("Cancelled");
        }
        if (item == null) {
            throw new AnalysisException("Threat item cannot be null");
        }

        if (!aiService.isConfigured()) {
            throw new AnalysisException("Groq AI API key is not configured");
        }

        GroqAiService.AiAssessment assessment = aiService.assess(
                item.getType(),
                item.getContent(),
                0,
                RiskLevel.LOW
        );

        if (Thread.currentThread().isInterrupted()) {
            throw new AnalysisException("Cancelled");
        }

        if (assessment == null) {
            throw new AnalysisException("AI service unavailable or timed out");
        }

        int score = switch (assessment.risk()) {
            case HIGH -> 8;
            case MEDIUM -> 4;
            default -> 0;
        };

        return ScanResult.done(
                item,
                score,
                assessment.risk(),
                List.of("Groq AI Analysis: " + assessment.explanation())
        );
    }
}
