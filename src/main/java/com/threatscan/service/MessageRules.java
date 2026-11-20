
package com.threatscan.service;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class MessageRules {

    private MessageRules() {
    }

    public static RuleOutcome evaluate(String message) {

        if (message == null || message.isBlank()) {
            return new RuleOutcome(0, List.of());
        }

        String text = message.toLowerCase(Locale.ROOT);

        int score = 0;
        List<String> reasons = new ArrayList<>();

        // Rule 1: Urgency words (+2)
        String[] urgencyWords = {
                "urgent", "immediately", "last chance", "expires"
        };

        for (String word : urgencyWords) {
            if (text.contains(word)) {
                score += 2;
                reasons.add("Contains urgency language: " + word + " (+2)");
                break;
            }
        }

        // Rule 2: Requests sensitive information (+3)
        String[] sensitiveWords = {
                "password", "otp", "pin", "card number"
        };

        for (String word : sensitiveWords) {
            if (text.contains(word)) {
                score += 3;
                reasons.add("Requests sensitive information: " + word + " (+3)");
                break;
            }
        }

        // Rule 3: Prize, money or gift offers (+2)
        String[] offerWords = {
                "prize", "money", "gift"
        };

        for (String word : offerWords) {
            if (text.contains(word)) {
                score += 2;
                reasons.add("Contains a prize or gift offer (+2)");
                break;
            }
        }

        // Rule 4: Contains a link (+1)
        if (text.contains("http://")
                || text.contains("https://")
                || text.contains("www.")) {

            score += 1;
            reasons.add("Contains a link (+1)");
        }

        // Rule 5: Account blocked or suspended (+2)
        if (text.contains("account blocked")
                || text.contains("account suspended")) {

            score += 2;
            reasons.add("Mentions a blocked or suspended account (+2)");
        }

        return new RuleOutcome(score, reasons);
    }
}
