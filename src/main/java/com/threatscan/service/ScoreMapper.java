package com.threatscan.service;

import com.threatscan.model.RiskLevel;

public final class ScoreMapper {

    private ScoreMapper() {
    }

    public static RiskLevel map(int score) {

        if (score < 0) {
            throw new IllegalArgumentException("Score cannot be negative");
        }

        if (score <= 2) {
            return RiskLevel.LOW;
        }

        if (score <= 5) {
            return RiskLevel.MEDIUM;
        }

        return RiskLevel.HIGH;
    }
}