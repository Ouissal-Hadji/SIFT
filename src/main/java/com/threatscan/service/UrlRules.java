package com.threatscan.service;

import com.threatscan.exception.AnalysisException;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public final class UrlRules {
     private static final Set<String> SHORTENERS = Set.of(
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "goo.gl",
            "ow.ly",
            "is.gd",
            "buff.ly"
    );

    private UrlRules() {
    }

    public static RuleOutcome evaluate(String url)
            throws AnalysisException {

        if (url == null || url.isBlank()) {
            throw new AnalysisException("URL is empty");
        }

        try {
            URI uri = new URI(url.trim());

            String scheme = uri.getScheme();
            String host = uri.getHost();

            if (scheme == null || host == null) {
                throw new AnalysisException("Invalid URL");
            }

            scheme = scheme.toLowerCase(Locale.ROOT);
            host = host.toLowerCase(Locale.ROOT);

            if (!scheme.equals("http") && !scheme.equals("https")) {
                throw new AnalysisException("Unsupported URL protocol");
            }

            int score = 0;
            List<String> reasons = new ArrayList<>();

            // Rule 1: HTTP instead of HTTPS
            if (scheme.equals("http")) {
                score += 2;
                reasons.add("Uses HTTP instead of HTTPS (+2)");
            }

            // Rule 2: Host is an IP address
            if (isIpAddress(host)) {
                score += 3;
                reasons.add("Uses an IP address as host (+3)");
            }

            // Rule 3: URL contains @
            if (url.contains("@")) {
                score += 3;
                reasons.add("Contains @ symbol (+3)");
            }

            // Rule 4: Multiple subdomains (subdomain misdirection)
            String[] labels = host.split("\\.");

            if (!isIpAddress(host) && labels.length >= 4) {
                score += 2;
                reasons.add("Contains multiple subdomains (+2)");
            }

            // Rule 4b: Hyphen in domain
            if (host.contains("-")) {
                score += 1;
                reasons.add("Domain contains hyphen character (+1)");
            }

            // Rule 5: Suspicious words
            String lowerUrl = url.toLowerCase(Locale.ROOT);

            String[] suspiciousWords = {
                    "login", "verify", "secure", "update", "account"
            };

            for (String word : suspiciousWords) {
                if (lowerUrl.contains(word)) {
                    score += 2;
                    reasons.add("Contains suspicious word: " + word + " (+2)");
                    break;
                }
            }

            // Rule 6: URL shortener
            if (SHORTENERS.contains(host)) {
                score += 2;
                reasons.add("Uses a URL shortening service (+2)");
            }

            // Rule 7: URL longer than 75 characters
            if (url.length() > 75) {
                score += 1;
                reasons.add("URL is longer than 75 characters (+1)");
            }

            // Rule 8: Punycode
            if (host.contains("xn--")) {
                score += 3;
                reasons.add("Contains punycode domain (+3)");
            }

            return new RuleOutcome(score, reasons);

        } catch (URISyntaxException e) {
            throw new AnalysisException("Malformed URL");
        }
    }

    private static boolean isIpAddress(String host) {

        if (host.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            String[] parts = host.split("\\.");

            for (String part : parts) {
                int number = Integer.parseInt(part);

                if (number > 255) {
                    return false;
                }
            }

            return true;
        }

        return host.contains(":");
    }
}

