package com.threatscan.service;

import com.threatscan.exception.AnalysisException;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

public final class UrlRules {
    private static final Set<String> SHORTENERS = Set.of(
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "goo.gl",
            "ow.ly",
            "is.gd",
            "buff.ly");

    private static final List<String> SUSPICIOUS_WORDS = List.of(
            "login", "verify", "secure", "update", "account");

    private static final Pattern IPV4_PATTERN = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
    private static final Pattern DOT_SPLIT_PATTERN = Pattern.compile("\\.");

    private UrlRules() {
    }

    public static RuleOutcome evaluate(String url)
            throws AnalysisException {

        if (url == null || url.isBlank()) {
            throw new AnalysisException("URL is empty");
        }

        String trimmedUrl = url.trim();

        try {
            URI uri = new URI(trimmedUrl);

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
            boolean ipAddress = isIpAddress(host);
            if (ipAddress) {
                score += 3;
                reasons.add("Uses an IP address as host (+3)");
            }

            // Rule 3: URL contains @
            if (trimmedUrl.contains("@")) {
                score += 3;
                reasons.add("Contains @ symbol (+3)");
            }

            // Rule 4: Multiple subdomains (subdomain misdirection)
            if (!ipAddress && DOT_SPLIT_PATTERN.split(host).length >= 4) {
                score += 2;
                reasons.add("Contains multiple subdomains (+2)");
            }

            // Rule 4b: Hyphen in domain
            if (host.contains("-")) {
                score += 1;
                reasons.add("Domain contains hyphen character (+1)");
            }

            // Rule 5: Suspicious words
            String lowerUrl = trimmedUrl.toLowerCase(Locale.ROOT);

            for (String word : SUSPICIOUS_WORDS) {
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
            if (trimmedUrl.length() > 75) {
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
            throw new AnalysisException("Malformed URL", e);
        }
    }

    private static boolean isIpAddress(String host) {

        if (IPV4_PATTERN.matcher(host).matches()) {
            String[] parts = DOT_SPLIT_PATTERN.split(host);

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