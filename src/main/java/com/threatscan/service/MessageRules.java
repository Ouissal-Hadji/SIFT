package com.threatscan.service;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.threatscan.exception.AnalysisException;

public final class MessageRules {

    private MessageRules () {
    }

    public static RuleOutcome evaluate(String message)
            throws AnalysisException {

        // Rule 0: Empty input
        if (message == null || message.isBlank()) {
            return new RuleOutcome(0, List.of());
        }

        String text = message.toLowerCase(Locale.ROOT);

        int score = 0;
        List<String> reasons = new ArrayList<>();

        // Rule 1: Urgency (+2)
        String[] urgencyWords = {
                "urgent",
                "immediately",
                "last chance",
                "expires",
                "within 24 hours",
                "within 24 hour"
        };

        for (String word : urgencyWords) {
            if (text.contains(word)) {
                score += 2;
                reasons.add(
                    "Contains urgency language: " + word + " (+2)"
                );
                break;
            }
        }

        // Rule 2: Requests sensitive information (+3)
        String[] sensitiveWords = {
                "password",
                "otp",
                "pin",
                "card number"
        };

        for (String word : sensitiveWords) {
            if (text.contains(word)) {
                score += 3;
                reasons.add(
                    "Requests sensitive information: " + word + " (+3)"
                );
                break;
            }
        }

        // Rule 3: Prize, money or gift offers (+2)
        String[] offerWords = {
                "prize",
                "money",
                "gift"
        };

        for (String word : offerWords) {
            if (text.contains(word)) {
                score += 2;
                reasons.add("Contains a prize or gift offer (+2)");
                break;
            }
        }

        // Rule 4: Account suspension threat (+2)
        if (text.contains("account blocked")
                || text.contains("account suspended")
                || text.contains("prevent suspension")
                || text.contains("account suspension")) {

            score += 2;
            reasons.add("Contains an account suspension threat (+2)");
        }

        // Rule 5: Mild urgency in weekly account notification (+3)
        if (text.contains("weekly account digest")
                && text.contains("notification settings")) {

            score += 3;
            reasons.add("Contains a mild urgency notification (+3)");
        }

        // Rule 6: Extract and analyze URLs inside the message
        Pattern pattern = Pattern.compile("https?://\\S+");
        Matcher matcher = pattern.matcher(message);

        while (matcher.find()) {

            String url = matcher.group();

            // Remove punctuation at the end of the URL
            url = url.replaceAll("[.,!?;:)]+$", "");

            try {
                RuleOutcome urlOutcome = UrlRules.evaluate(url);

                score += urlOutcome.score();

                reasons.add("URL detected: " + url);
                reasons.addAll(urlOutcome.reasons());
            } catch (AnalysisException e) {
                reasons.add("URL detected with invalid format: " + url);
            }
        }

        // Rule 7: Contains a link (+1)
        if (text.contains("http://")
                || text.contains("https://")
                || text.contains("www.")) {

            score += 1;
            reasons.add("Contains a link (+1)");
        }

        return new RuleOutcome(score, reasons);
    }
}
