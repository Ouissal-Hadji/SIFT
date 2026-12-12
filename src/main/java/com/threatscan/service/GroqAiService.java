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
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Service integrating Groq's OpenAI-compatible Chat Completions API for optional
 * AI-based threat classification and plain-language explanation generation.
 *
 * Implements graceful degradation: if the API is offline, unconfigured, or fails,
 * calls return null without throwing exceptions or interrupting the application.
 */
public class GroqAiService {
    private static final Logger LOG = Logger.getLogger(GroqAiService.class.getName());

    public static final String DEFAULT_MODEL = "qwen/qwen3.8-27b";
    private static final List<String> FALLBACK_MODELS = List.of(
            DEFAULT_MODEL,
            "openai/gpt-oss-120b",
            "openai/gpt-oss-20b"
    );
    private static final String API_URL = "https://api.groq.com/openai/v1/chat/completions";
    private static final String HOME_KEY_FILENAME = ".threatscan_groq_key";

    private static final Pattern ASSESSMENT_PATTERN =
            Pattern.compile("(?i)ASSESSMENT\\s*:\\s*(LOW|MEDIUM|HIGH)");
    private static final Pattern EXPLANATION_PATTERN =
            Pattern.compile("(?i)EXPLANATION\\s*:\\s*([^\\r\\n]+(?:\\r?\\n(?!ASSESSMENT)[^\\r\\n]+)*)");

    private static final Object KEY_PERSIST_LOCK = new Object();
    private static GroqAiService instance;

    private volatile HttpClient httpClient;
    private volatile String apiKey;
    private volatile String model;

    public record AiAssessment(RiskLevel risk, String explanation) {}

    public record DetailedAiResponse(String problemDetails, String proposedSolution) {}

    public static synchronized GroqAiService getInstance() {
        if (instance == null) {
            instance = new GroqAiService();
        }
        return instance;
    }

    public GroqAiService() {
        this(null);
    }

    public GroqAiService(HttpClient httpClient) {
        this.httpClient = httpClient;
        this.apiKey = resolveApiKey();
        this.model = resolveModel();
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

    public String getModel() {
        String current = model;
        return (current != null && !current.isBlank()) ? current : DEFAULT_MODEL;
    }

    public void setApiKey(String key) {
        String normalized = (key != null) ? key.trim() : "";
        synchronized (KEY_PERSIST_LOCK) {
            this.apiKey = normalized;
            persistKey(normalized);
        }
    }

    /**
     * Queries Groq to perform a secondary threat assessment.
     * Returns null if unconfigured, unavailable, or on failure.
     */
    public AiAssessment assess(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
        String prompt = buildPrompt(type, content, ruleScore, ruleRisk);
        String responseBody = sendChatCompletion(prompt);
        if (responseBody == null) {
            return null;
        }
        return parseResponse(responseBody, ruleRisk);
    }

    /**
     * Generates a detailed threat breakdown and concrete remediation steps on demand.
     * Fails gracefully if unconfigured or on network/API failure.
     */
    public DetailedAiResponse explainProblemAndSolution(InputType type, String content, int ruleScore,
            RiskLevel ruleRisk, List<String> ruleReasons) {
        String triggers = (ruleReasons != null && !ruleReasons.isEmpty())
                ? String.join("; ", ruleReasons)
                : "No specific rule flags triggered.";

        String prompt = "You are a cybersecurity expert analyzing a scanned input.\n"
                + "Input Type: " + type + "\n"
                + "Input Content: " + content + "\n"
                + "Rule-based additive score: " + ruleScore + " (Risk: " + (ruleRisk != null ? ruleRisk.name() : "UNKNOWN") + ")\n"
                + "Triggers: " + triggers + "\n\n"
                + "Provide a detailed threat breakdown and an actionable solution.\n"
                + "Do not use hype adjectives or marketing words. Be concise, direct, and factual.\n"
                + "Respond in EXACTLY the following structure:\n"
                + "PROBLEM_DETAILS: [2 to 3 sentences explaining the technical risk, attack vectors, or deceptive techniques present in this input.]\n"
                + "PROPOSED_SOLUTION: [2 to 3 practical steps for the user or administrator to handle or mitigate this issue.]";

        String responseBody = sendChatCompletion(prompt);
        if (responseBody == null) {
            return null;
        }
        return parseDetailedResponse(responseBody);
    }

    private String sendChatCompletion(String prompt) {
        String key = getApiKey();
        if (key == null || key.isBlank()) {
            return null;
        }

        HttpClient client = getOrCreateHttpClient();
        if (client == null) {
            return null;
        }

        List<String> candidates = candidateModels();
        for (int i = 0; i < candidates.size(); i++) {
            String candidateModel = candidates.get(i);
            try {
                String requestBody = buildJsonRequestBody(candidateModel, prompt);

                HttpRequest request = HttpRequest.newBuilder()
                        .uri(URI.create(API_URL))
                        .header("Content-Type", "application/json")
                        .header("Authorization", "Bearer " + key)
                        .timeout(Duration.ofSeconds(25))
                        .POST(HttpRequest.BodyPublishers.ofString(requestBody, StandardCharsets.UTF_8))
                        .build();

                HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());

                if (response.statusCode() == 200) {
                    if (!candidateModel.equals(this.model)) {
                        this.model = candidateModel;
                    }
                    return response.body();
                }

                String body = response.body() == null ? "" : response.body();
                boolean modelUnavailable = response.statusCode() == 404
                        || (response.statusCode() == 400
                            && (body.contains("model_not_found") || body.contains("model_decommissioned")));
                if (modelUnavailable && i + 1 < candidates.size()) {
                    LOG.log(Level.WARNING, "Groq model '" + candidateModel + "' unavailable (HTTP "
                            + response.statusCode() + "); trying fallback model.");
                    continue;
                }

                LOG.log(Level.WARNING, "Groq API returned HTTP " + response.statusCode() + " for model "
                        + candidateModel + ": " + body);
                return null;
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                LOG.log(Level.FINE, "Groq request interrupted");
                return null;
            } catch (IOException e) {
                LOG.log(Level.WARNING, "Groq request failed (offline or network error): " + e.getMessage());
                return null;
            } catch (RuntimeException t) {
                LOG.log(Level.WARNING, "Unexpected error in Groq request: " + t.getMessage());
                return null;
            }
        }
        return null;
    }

    private List<String> candidateModels() {
        List<String> candidates = new ArrayList<>();
        String primary = getModel();
        candidates.add(primary);
        for (String fallback : FALLBACK_MODELS) {
            if (!candidates.contains(fallback)) {
                candidates.add(fallback);
            }
        }
        return candidates;
    }

    DetailedAiResponse parseDetailedResponse(String responseJson) {
        String rawText = extractAssistantContent(responseJson);
        if (rawText == null || rawText.isBlank()) {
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
        return s.replace("\u2014", ", ")
                .replace("\u2013", "-")
                .replace("\u2011", "-")
                .replaceAll("(?m)^\\s*\\*\\s+", "\u2022 ")
                .trim();
    }

    private String buildPrompt(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
        return "You are a cybersecurity expert performing a secondary threat assessment on a suspected phishing input.\n"
                + "Input Type: " + type + "\n"
                + "Input Content: " + content + "\n"
                + "Rule-based additive score: " + ruleScore + " (Risk: " + (ruleRisk != null ? ruleRisk.name() : "UNKNOWN") + ")\n\n"
                + "Analyze the content for phishing indicators, malicious intent, domain spoofing, urgency cues, or credential harvesting.\n"
                + "Respond in EXACTLY the following format:\n"
                + "ASSESSMENT: [LOW, MEDIUM, or HIGH]\n"
                + "EXPLANATION: [One or two sentences explaining why it is safe, suspicious, or malicious.]";
    }

    String buildJsonRequestBody(String prompt) {
        return buildJsonRequestBody(getModel(), prompt);
    }

    String buildJsonRequestBody(String targetModel, String prompt) {
        String escapedModel = jsonEscape(targetModel);
        String escapedPrompt = jsonEscape(prompt);
        return "{\"model\":\"" + escapedModel + "\","
                + "\"messages\":[{\"role\":\"user\",\"content\":\"" + escapedPrompt + "\"}],"
                + "\"temperature\":0.1,\"max_completion_tokens\":2048}";
    }

    AiAssessment parseResponse(String responseJson, RiskLevel fallbackRisk) {
        String rawText = extractAssistantContent(responseJson);
        if (rawText == null || rawText.isBlank()) {
            return null;
        }

        RiskLevel risk = fallbackRisk != null ? fallbackRisk : RiskLevel.LOW;
        Matcher riskMatcher = ASSESSMENT_PATTERN.matcher(rawText);
        if (riskMatcher.find()) {
            try {
                risk = RiskLevel.valueOf(riskMatcher.group(1).toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {}
        } else if (rawText.toUpperCase(Locale.ROOT).contains("ASSESSMENT: HIGH")
                || rawText.toUpperCase(Locale.ROOT).contains("HIGH RISK")) {
            risk = RiskLevel.HIGH;
        } else if (rawText.toUpperCase(Locale.ROOT).contains("ASSESSMENT: MEDIUM")
                || rawText.toUpperCase(Locale.ROOT).contains("MEDIUM RISK")) {
            risk = RiskLevel.MEDIUM;
        } else if (rawText.toUpperCase(Locale.ROOT).contains("ASSESSMENT: LOW")
                || rawText.toUpperCase(Locale.ROOT).contains("LOW RISK")) {
            risk = RiskLevel.LOW;
        }

        String explanation;
        Matcher expMatcher = EXPLANATION_PATTERN.matcher(rawText);
        if (expMatcher.find()) {
            explanation = cleanText(expMatcher.group(1));
        } else {
            explanation = cleanText(rawText.replaceAll("(?i)ASSESSMENT\\s*:\\s*(LOW|MEDIUM|HIGH)", "")
                    .replaceAll("(?i)EXPLANATION\\s*:\\s*", ""));
        }

        if (explanation.isBlank()) {
            explanation = "AI confirmed assessment as " + risk.name() + ".";
        }

        return new AiAssessment(risk, explanation);
    }

    /**
     * Extracts {@code choices[0].message.content} from an OpenAI/Groq chat completions JSON response
     * without external JSON libraries. Safely handles escaped quotes, braces inside string values,
     * arbitrary field order inside {@code message}, and null or malformed responses.
     */
    static String extractAssistantContent(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        int choicesValueStart = findObjectFieldValueStart(json, 0, json.length(), "choices");
        if (choicesValueStart < 0 || json.charAt(choicesValueStart) != '[') {
            return null;
        }
        int firstChoiceStart = skipWhitespace(json, choicesValueStart + 1, json.length());
        if (firstChoiceStart >= json.length() || json.charAt(firstChoiceStart) != '{') {
            return null;
        }
        int firstChoiceEnd = findMatchingDelimiter(json, firstChoiceStart, '{', '}');
        if (firstChoiceEnd < 0) {
            return null;
        }

        int messageStart = findObjectFieldValueStart(json, firstChoiceStart, firstChoiceEnd + 1, "message");
        if (messageStart < 0 || json.charAt(messageStart) != '{') {
            return null;
        }
        int messageEnd = findMatchingDelimiter(json, messageStart, '{', '}');
        if (messageEnd < 0) {
            return null;
        }

        int contentStart = findObjectFieldValueStart(json, messageStart, messageEnd + 1, "content");
        if (contentStart < 0 || json.charAt(contentStart) != '"') {
            return null;
        }
        int contentEnd = findStringEnd(json, contentStart);
        if (contentEnd < 0) {
            return null;
        }
        return jsonUnescape(json.substring(contentStart + 1, contentEnd));
    }

    private static int findObjectFieldValueStart(String json, int objStart, int limit, String targetKey) {
        int pos = skipWhitespace(json, objStart, limit);
        if (pos >= limit || json.charAt(pos) != '{') {
            return -1;
        }
        pos++;
        while (pos < limit) {
            pos = skipWhitespace(json, pos, limit);
            if (pos >= limit || json.charAt(pos) == '}') {
                return -1;
            }
            if (json.charAt(pos) == ',') {
                pos++;
                continue;
            }
            if (json.charAt(pos) != '"') {
                return -1;
            }
            int keyEnd = findStringEnd(json, pos);
            if (keyEnd < 0 || keyEnd >= limit) {
                return -1;
            }
            String key = jsonUnescape(json.substring(pos + 1, keyEnd));
            pos = skipWhitespace(json, keyEnd + 1, limit);
            if (pos >= limit || json.charAt(pos) != ':') {
                return -1;
            }
            int valueStart = skipWhitespace(json, pos + 1, limit);
            if (valueStart >= limit) {
                return -1;
            }
            if (targetKey.equals(key)) {
                return valueStart;
            }
            pos = skipJsonValue(json, valueStart, limit);
            if (pos < 0) {
                return -1;
            }
        }
        return -1;
    }

    private static int skipJsonValue(String json, int start, int limit) {
        if (start >= limit) {
            return -1;
        }
        char c = json.charAt(start);
        if (c == '"') {
            int end = findStringEnd(json, start);
            return end < 0 ? -1 : end + 1;
        }
        if (c == '{') {
            int end = findMatchingDelimiter(json, start, '{', '}');
            return end < 0 ? -1 : end + 1;
        }
        if (c == '[') {
            int end = findMatchingDelimiter(json, start, '[', ']');
            return end < 0 ? -1 : end + 1;
        }
        int pos = start;
        while (pos < limit) {
            char ch = json.charAt(pos);
            if (ch == ',' || ch == '}' || ch == ']' || Character.isWhitespace(ch)) {
                return pos;
            }
            pos++;
        }
        return pos;
    }

    private static int findMatchingDelimiter(String json, int openIndex, char openChar, char closeChar) {
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (int i = openIndex; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inString = false;
                }
            } else {
                if (c == '"') {
                    inString = true;
                } else if (c == openChar) {
                    depth++;
                } else if (c == closeChar) {
                    depth--;
                    if (depth == 0) {
                        return i;
                    }
                }
            }
        }
        return -1;
    }

    private static int findStringEnd(String json, int quoteStart) {
        boolean escaped = false;
        for (int i = quoteStart + 1; i < json.length(); i++) {
            char c = json.charAt(i);
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                return i;
            }
        }
        return -1;
    }

    private static int skipWhitespace(String s, int pos, int limit) {
        while (pos < limit && Character.isWhitespace(s.charAt(pos))) {
            pos++;
        }
        return pos;
    }

    private String resolveModel() {
        String configured = System.getProperty("groq.model");
        if (isValidKey(configured)) {
            return configured.trim();
        }
        configured = System.getenv("GROQ_MODEL");
        if (isValidKey(configured)) {
            return configured.trim();
        }
        configured = readValueFromEnvFile(Path.of(".env"), "GROQ_MODEL");
        if (isValidKey(configured)) {
            return configured.trim();
        }
        configured = readValueFromEnvFile(Path.of("../.env"), "GROQ_MODEL");
        if (isValidKey(configured)) {
            return configured.trim();
        }
        return DEFAULT_MODEL;
    }

    private String resolveApiKey() {
        // 1. System property
        String key = System.getProperty("groq.api.key");
        if (isValidKey(key)) return key.trim();

        key = System.getProperty("threat.api.key");
        if (isValidKey(key)) return key.trim();

        // 2. Environment variables
        key = System.getenv("GROQ_API_KEY");
        if (isValidKey(key)) return key.trim();

        key = System.getenv("THREAT_API_KEY");
        if (isValidKey(key)) return key.trim();

        // 3. User home config file (~/.threatscan_groq_key)
        String userHome = System.getProperty("user.home");
        if (userHome != null) {
            key = readKeyFromEnvFile(Path.of(userHome, HOME_KEY_FILENAME), true);
            if (isValidKey(key)) return key;
        }

        // 4. Local .env file
        key = readKeyFromEnvFile(Path.of(".env"), false);
        if (isValidKey(key)) return key;

        key = readKeyFromEnvFile(Path.of("../.env"), false);
        if (isValidKey(key)) return key;

        return "";
    }

    private static boolean isValidKey(String k) {
        return k != null && !k.trim().isBlank();
    }

    static String readKeyFromEnvFile(Path path, boolean allowBareValue) {
        try {
            if (Files.isRegularFile(path)) {
                List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
                for (String line : lines) {
                    line = line.trim();
                    if (line.isEmpty() || line.startsWith("#")) {
                        continue;
                    }
                    String upper = line.toUpperCase(Locale.ROOT);
                    if (upper.startsWith("GROQ_API_KEY") || upper.startsWith("THREAT_API_KEY")) {
                        int eq = line.indexOf('=');
                        if (eq >= 0 && eq + 1 < line.length()) {
                            String val = line.substring(eq + 1).trim().replace("\"", "").replace("'", "");
                            if (!val.isBlank()) {
                                return val;
                            }
                        }
                    } else if (allowBareValue && !line.contains("=")) {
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

    private static String readValueFromEnvFile(Path path, String keyName) {
        try {
            if (Files.isRegularFile(path)) {
                List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
                String prefix = keyName.toUpperCase(Locale.ROOT) + "=";
                for (String line : lines) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                        continue;
                    }
                    if (trimmed.toUpperCase(Locale.ROOT).startsWith(prefix)) {
                        String val = trimmed.substring(prefix.length()).trim().replace("\"", "").replace("'", "");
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
            upsertKeyInEnvFile(Path.of(".env"), key);
            Path parentEnv = Path.of("../.env");
            if (Files.isRegularFile(parentEnv)) {
                upsertKeyInEnvFile(parentEnv, key);
            }
            try {
                String userHome = System.getProperty("user.home");
                if (userHome != null) {
                    Path homePath = Path.of(userHome, HOME_KEY_FILENAME);
                    Files.writeString(homePath, "GROQ_API_KEY=" + key + System.lineSeparator(), StandardCharsets.UTF_8);
                }
            } catch (IOException | RuntimeException ignored) {}
        }
    }

    private static void upsertKeyInEnvFile(Path envPath, String key) {
        try {
            List<String> updated = new ArrayList<>();
            boolean replaced = false;
            if (Files.isRegularFile(envPath)) {
                List<String> existing = Files.readAllLines(envPath, StandardCharsets.UTF_8);
                for (String line : existing) {
                    if (line.trim().toUpperCase(Locale.ROOT).startsWith("GROQ_API_KEY=")) {
                        if (!replaced) {
                            updated.add("GROQ_API_KEY=" + key);
                            replaced = true;
                        }
                    } else {
                        updated.add(line);
                    }
                }
            }
            if (!replaced) {
                updated.add("GROQ_API_KEY=" + key);
            }
            Files.writeString(envPath, String.join(System.lineSeparator(), updated) + System.lineSeparator(),
                    StandardCharsets.UTF_8);
        } catch (IOException | RuntimeException ignored) {}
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
