package com.threatscan.service;

import java.util.List;

public record RuleOutcome(int score, List<String> reasons) {

    public RuleOutcome {
        reasons = List.copyOf(reasons);
    }
}
