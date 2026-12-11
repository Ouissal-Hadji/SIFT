package com.threatscan.service;

import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Service integrating Google's Gemini API for AI-based threat classification
 * and explanation generation.
 *
 * Implements graceful degradation: if the API is offline, unconfigured, or fails,
 * calls return null without throwing exceptions or interrupting the application.
 */
public class GeminiAiService {
    private static final Logger LOG = Logger.getLogger(GeminiAiService.class.getName());

    private static final String DEFAULT_MODEL = "gemini-flash-latest";
    private static final String API_URL_TEMPLATE =
            "https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent";

    private static final Pattern TEXT_PATTERN =
            Pattern.compile("\"text\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"");
    private static final Pattern ASSESSMENT_PATTERN =
            Pattern.compile("(?i)ASSESSMENT\\s*:\\s*(LOW|MEDIUM|HIGH)");
    private static final Pattern EXPLANATION_PATTERN =
            Pattern.compile("(?i)EXPLANATION\\s*:\\s*([^\\r\\n]+(?:\\r?\\n(?!ASSESSMENT)[^\\r\\n]+)*)");

    private static final Object KEY_PERSIST_LOCK = new Object();
    private static GeminiAiService instance;

    private volatile HttpClient httpClient;
    private volatile String apiKey;

    public record AiAssessment(RiskLevel risk, String explanation) {}

    public record DetailedAiResponse(String problemDetails, String proposedSolution) {}

    public static synchronized GeminiAiService getInstance() {
        if (instance == null) {
            instance = new GeminiAiService();
        }
        return instance;
    }

    public GeminiAiService() {
        this(null);
    }

    public GeminiAiService(HttpClient httpClient) {
        this.httpClient = httpClient;
        this.apiKey = resolveApiKey();
    }

    private HttpClient getOrCreateHttpClient() {
        if (httpClient == null) {
            synchronized (this) {
                if (httpClient == null) {
                    try {
                        httpClient = HttpClient.newBuilder()
                                .connectTimeout(Duration.ofSeconds(10))
                                .build();
                    } catch (RuntimeException t) {
                        LOG.log(Level.FINE, "Could not create HttpClient: " + t.getMessage());
                        return null;
                    }
                }
            }
        }
        return httpClient;
    }

    public boolean isConfigured() {
        String key = getApiKey();
        return key != null && !key.trim().isEmpty();
    }

    public String getApiKey() {
        return apiKey;
    }

    public void setApiKey(String key) {
        String normalized = (key != null) ? key.trim() : "";
        synchronized (KEY_PERSIST_LOCK) {
            this.apiKey = normalized;
            persistKey(normalized);
        }
    }

    /**
     * Queries Gemini to perform a secondary threat assessment.
     * Returns null if unconfigured, unavailable, or on failure.
     */
    public AiAssessment assess(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
        String key = getApiKey();
        if (key == null || key.isBlank()) {
            return null;
        }

        HttpClient client = getOrCreateHttpClient();
        if (client == null) {
            return null;
        }

        try {
            String prompt = buildPrompt(type, content, ruleScore, ruleRisk);
            String requestBody = buildJsonRequestBody(prompt);

            String url = String.format(API_URL_TEMPLATE, DEFAULT_MODEL);
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .header("Content-Type", "application/json")
                    .header("x-goog-api-key", key)
                    .timeout(Duration.ofSeconds(25))
                    .POST(HttpRequest.BodyPublishers.ofString(requestBody, StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 200) {
                return parseResponse(response.body(), ruleRisk);
            } else {
                LOG.log(Level.FINE, "Gemini API returned HTTP " + response.statusCode() + ": " + response.body());
                return null;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOG.log(Level.FINE, "Gemini request interrupted");
            return null;
        } catch (IOException e) {
            LOG.log(Level.FINE, "Gemini request failed (offline or network error): " + e.getMessage());
            return null;
        } catch (RuntimeException t) {
            LOG.log(Level.FINE, "Unexpected error in Gemini assessment: " + t.getMessage());
            return null;
        }
    }

    /**
     * Generates a detailed threat breakdown and concrete remediation steps on demand.
     * Fails gracefully if unconfigured or on network/API failure.
     */
    public DetailedAiResponse explainProblemAndSolution(InputType type, String content, int ruleScore,
            RiskLevel ruleRisk, List<String> ruleReasons) {
        String key = getApiKey();
        if (key == null || key.isBlank()) {
            return null;
        }

        HttpClient client = getOrCreateHttpClient();
        if (client == null) {
            return null;
        }

        try {
            String triggers = (ruleReasons != null && !ruleReasons.isEmpty())
                    ? String.join("; ", ruleReasons)
                    : "No specific rule flags triggered.";

            String prompt = "You are a cybersecurity expert analyzing a scanned input.\n"
                    + "Input Type: " + type + "\n"
                    + "Input Content: " + content + "\n"
                    + "Rule-based score: " + ruleScore + "/10 (Risk: " + (ruleRisk != null ? ruleRisk.name() : "UNKNOWN") + ")\n"
                    + "Triggers: " + triggers + "\n\n"
                    + "Provide a detailed threat breakdown and an actionable solution.\n"
                    + "Do not use hype adjectives or marketing words. Be concise, direct, and factual.\n"
                    + "Respond in EXACTLY the following structure:\n"
                    + "PROBLEM_DETAILS: [2 to 3 sentences explaining the technical risk, attack vectors, or deceptive techniques present in this input.]\n"
                    + "PROPOSED_SOLUTION: [2 to 3 practical steps for the user or administrator to handle or mitigate this issue.]";

            String requestBody = buildJsonRequestBody(prompt);
            String url = String.format(API_URL_TEMPLATE, DEFAULT_MODEL);

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .header("Content-Type", "application/json")
                    .header("x-goog-api-key", key)
                    .timeout(Duration.ofSeconds(25))
                    .POST(HttpRequest.BodyPublishers.ofString(requestBody, StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() == 200) {
                return parseDetailedResponse(response.body());
            } else {
                LOG.log(Level.FINE, "Gemini API returned HTTP " + response.statusCode() + ": " + response.body());
                return null;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOG.log(Level.FINE, "Gemini request interrupted");
            return null;
        } catch (IOException e) {
            LOG.log(Level.FINE, "Gemini request failed (offline or network error): " + e.getMessage());
            return null;
        } catch (RuntimeException t) {
            LOG.log(Level.FINE, "Unexpected error in Gemini detailed explanation: " + t.getMessage());
            return null;
        }
    }

    DetailedAiResponse parseDetailedResponse(String responseJson) {
        if (responseJson == null || responseJson.isBlank()) {
            return null;
        }

        Matcher textMatcher = TEXT_PATTERN.matcher(responseJson);
        if (!textMatcher.find()) {
            return null;
        }

        String rawText = jsonUnescape(textMatcher.group(1));
        if (rawText.isBlank()) {
            return null;
        }

        String problemDetails = "";
        String proposedSolution = "";

        Pattern detailPat = Pattern.compile("(?is)(?:\\*\\*)?PROBLEM_DETAILS:?\\*?\\*?\\s*(.*?)(?=(?:\\*\\*)?PROPOSED_SOLUTION:?\\*?\\*?|$)");
        Pattern solutionPat = Pattern.compile("(?is)(?:\\*\\*)?PROPOSED_SOLUTION:?\\*?\\*?\\s*(.*)");

        Matcher dMatcher = detailPat.matcher(rawText);
        if (dMatcher.find()) {
            problemDetails = cleanText(dMatcher.group(1));
        }

        Matcher sMatcher = solutionPat.matcher(rawText);
        if (sMatcher.find()) {
            proposedSolution = cleanText(sMatcher.group(1));
        }

        if (problemDetails.isBlank() && proposedSolution.isBlank()) {
            problemDetails = cleanText(rawText);
            proposedSolution = "Exercise caution with this input. Verify the sender or domain through an independent official channel.";
        } else if (proposedSolution.isBlank()) {
            proposedSolution = "Do not click links or provide credentials. Check the address directly via an official browser bookmark.";
        }

        return new DetailedAiResponse(problemDetails, proposedSolution);
    }

    private static String cleanText(String s) {
        if (s == null) return "";
        return s.replace("—", ", ")
                .replaceAll("(?m)^\\s*\\*\\s+", "• ")
                .trim();
    }

    private String buildPrompt(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
        return "You are a cybersecurity expert performing a secondary threat assessment on a suspected phishing input.\n"
                + "Input Type: " + type + "\n"
                + "Input Content: " + content + "\n"
                + "Rule-based score: " + ruleScore + " (Risk: " + (ruleRisk != null ? ruleRisk.name() : "UNKNOWN") + ")\n\n"
                + "Analyze the content for phishing indicators, malicious intent, domain spoofing, urgency cues, or credential harvesting.\n"
                + "Respond in EXACTLY the following format:\n"
                + "ASSESSMENT: [LOW, MEDIUM, or HIGH]\n"
                + "EXPLANATION: [One or two sentences explaining why it is safe, suspicious, or malicious.]";
    }

    String buildJsonRequestBody(String prompt) {
        String escapedPrompt = jsonEscape(prompt);
        return "{\"contents\":[{\"parts\":[{\"text\":\"" + escapedPrompt + "\"}]}],"
                + "\"generationConfig\":{\"temperature\":0.1,\"maxOutputTokens\":2000}}";
    }

    AiAssessment parseResponse(String responseJson, RiskLevel fallbackRisk) {
        if (responseJson == null || responseJson.isBlank()) {
            return null;
        }

        Matcher textMatcher = TEXT_PATTERN.matcher(responseJson);
        if (!textMatcher.find()) {
            return null;
        }

        String rawText = jsonUnescape(textMatcher.group(1));

        RiskLevel risk = fallbackRisk != null ? fallbackRisk : RiskLevel.LOW;
        Matcher riskMatcher = ASSESSMENT_PATTERN.matcher(rawText);
        if (riskMatcher.find()) {
            try {
                risk = RiskLevel.valueOf(riskMatcher.group(1).toUpperCase());
            } catch (IllegalArgumentException ignored) {}
        } else if (rawText.toUpperCase().contains("ASSESSMENT: HIGH") || rawText.toUpperCase().contains("HIGH RISK")) {
            risk = RiskLevel.HIGH;
        } else if (rawText.toUpperCase().contains("ASSESSMENT: MEDIUM") || rawText.toUpperCase().contains("MEDIUM RISK")) {
            risk = RiskLevel.MEDIUM;
        } else if (rawText.toUpperCase().contains("ASSESSMENT: LOW") || rawText.toUpperCase().contains("LOW RISK")) {
            risk = RiskLevel.LOW;
        }

        String explanation = "";
        Matcher expMatcher = EXPLANATION_PATTERN.matcher(rawText);
        if (expMatcher.find()) {
            explanation = expMatcher.group(1).trim();
        } else {
            // Strip any raw label and use the full text
            explanation = rawText.replaceAll("(?i)ASSESSMENT\\s*:\\s*(LOW|MEDIUM|HIGH)", "")
                    .replaceAll("(?i)EXPLANATION\\s*:\\s*", "")
                    .trim();
        }

        if (explanation.isBlank()) {
            explanation = "AI confirmed assessment as " + risk.name() + ".";
        }

        return new AiAssessment(risk, explanation);
    }

    private String resolveApiKey() {
        // 1. System property
        String key = System.getProperty("gemini.api.key");
        if (isValidKey(key)) return key.trim();

        key = System.getProperty("threat.api.key");
        if (isValidKey(key)) return key.trim();

        // 2. Environment variables
        key = System.getenv("GEMINI_API_KEY");
        if (isValidKey(key)) return key.trim();

        key = System.getenv("THREAT_API_KEY");
        if (isValidKey(key)) return key.trim();

        // 3. User home config file (~/.threatscan_gemini_key)
        String userHome = System.getProperty("user.home");
        if (userHome != null) {
            key = readKeyFromEnvFile(Path.of(userHome, ".threatscan_gemini_key"));
            if (isValidKey(key)) return key;
        }

        // 4. Local .env file
        key = readKeyFromEnvFile(Path.of(".env"));
        if (isValidKey(key)) return key;

        key = readKeyFromEnvFile(Path.of("../.env"));
        if (isValidKey(key)) return key;

        return "";
    }

    private static boolean isValidKey(String k) {
        return k != null && !k.trim().isBlank();
    }

    private static String readKeyFromEnvFile(Path path) {
        try {
            if (Files.isRegularFile(path)) {
                List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
                for (String line : lines) {
                    line = line.trim();
                    if (line.isEmpty() || line.startsWith("#")) {
                        continue;
                    }
                    String upper = line.toUpperCase(java.util.Locale.ROOT);
                    if (upper.startsWith("GEMINI_API_KEY") || upper.startsWith("THREAT_API_KEY")) {
                        int eq = line.indexOf('=');
                        if (eq >= 0 && eq + 1 < line.length()) {
                            String val = line.substring(eq + 1).trim().replace("\"", "").replace("'", "");
                            if (!val.isBlank()) {
                                return val;
                            }
                        }
                    } else if (!line.contains("=")) {
                        String val = line.replace("\"", "").replace("'", "").trim();
                        if (!val.isBlank()) {
                            return val;
                        }
                    }
                }
            }
        } catch (IOException | RuntimeException ignored) {}
        return null;
    }

    private static void persistKey(String key) {
        synchronized (KEY_PERSIST_LOCK) {
            try {
                Path envPath = Path.of(".env");
                Files.writeString(envPath, "GEMINI_API_KEY=" + key + System.lineSeparator(), StandardCharsets.UTF_8);
            } catch (IOException | RuntimeException ignored) {}
            try {
                Path parentEnv = Path.of("../.env");
                if (Files.isRegularFile(parentEnv) || Files.isDirectory(Path.of(".."))) {
                    Files.writeString(parentEnv, "GEMINI_API_KEY=" + key + System.lineSeparator(), StandardCharsets.UTF_8);
                }
            } catch (IOException | RuntimeException ignored) {}
            try {
                String userHome = System.getProperty("user.home");
                if (userHome != null) {
                    Path homePath = Path.of(userHome, ".threatscan_gemini_key");
                    Files.writeString(homePath, "GEMINI_API_KEY=" + key + System.lineSeparator(), StandardCharsets.UTF_8);
                }
            } catch (IOException | RuntimeException ignored) {}
        }
    }

    static String jsonEscape(String text) {
        if (text == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    static String jsonUnescape(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        int len = s.length();
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < len) {
                char next = s.charAt(i + 1);
                switch (next) {
                    case '"' -> { sb.append('"'); i++; }
                    case '\\' -> { sb.append('\\'); i++; }
                    case '/' -> { sb.append('/'); i++; }
                    case 'b' -> { sb.append('\b'); i++; }
                    case 'f' -> { sb.append('\f'); i++; }
                    case 'n' -> { sb.append('\n'); i++; }
                    case 'r' -> { sb.append('\r'); i++; }
                    case 't' -> { sb.append('\t'); i++; }
                    case 'u' -> {
                        if (i + 5 < len) {
                            try {
                                int code = Integer.parseInt(s.substring(i + 2, i + 6), 16);
                                sb.append((char) code);
                                i += 5;
                            } catch (NumberFormatException e) {
                                sb.append(c);
                            }
                        } else {
                            sb.append(c);
                        }
                    }
                    default -> sb.append(c);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
