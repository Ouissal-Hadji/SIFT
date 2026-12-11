
package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;

public final class RuleBasedAnalyzer implements ThreatAnalyzer {

    @Override
    public ScanResult analyze(ThreatItem item) throws AnalysisException {

        if (item == null) {
            throw new AnalysisException("Threat item cannot be null");
        }

        RuleOutcome outcome;

        // Analyze URL
        if (item.getType() == InputType.URL) {
            outcome = UrlRules.evaluate(item.getContent());
        }

        // Analyze MESSAGE
        else if (item.getType() == InputType.MESSAGE) {
            if (item.getContent() == null || item.getContent().isBlank()) {
                throw new AnalysisException("Message is empty");
            }
            outcome = MessageRules.evaluate(item.getContent());
        }

        else {
            throw new AnalysisException("Unsupported input type");
        }

        // Convert score into risk level
        RiskLevel risk = ScoreMapper.map(outcome.score());

        // Return final result
        return ScanResult.done(
                item,
                outcome.score(),
                risk,
                outcome.reasons()
        );
    }
}
