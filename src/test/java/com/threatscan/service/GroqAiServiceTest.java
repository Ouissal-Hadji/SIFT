package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class GroqAiServiceTest {

    @Test
    void testJsonEscapeAndUnescapeAndChatCompletionParsing() {
        String input = "Hello \"World\"\nLine 2\tTabbed\\Backslash";
        String escaped = GroqAiService.jsonEscape(input);
        assertTrue(escaped.contains("\\\""));
        assertTrue(escaped.contains("\\n"));
        assertTrue(escaped.contains("\\t"));
        assertEquals(input, GroqAiService.jsonUnescape(escaped));

        String json = "{\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\","
                + "\"content\":\"ASSESSMENT: HIGH\\nEXPLANATION: Suspicious URL with raw IP and {braces}.\"},"
                + "\"finish_reason\":\"stop\"}]}";
        GroqAiService service = new GroqAiService();
        GroqAiService.AiAssessment assessment = service.parseResponse(json, RiskLevel.LOW);

        assertNotNull(assessment);
        assertEquals(RiskLevel.HIGH, assessment.risk());
        assertTrue(assessment.explanation().contains("Suspicious URL with raw IP and {braces}"));
    }

    @Test
    void testParseResponseWithDifferentFormatsAndEdgeCases() {
        GroqAiService service = new GroqAiService();

        // Format 1: Standard uppercase with reversed key order inside message
        String json1 = "{\"choices\":[{\"message\":{\"content\":\"ASSESSMENT: MEDIUM\\nEXPLANATION: Unusual domain name structure.\",\"role\":\"assistant\"}}]}";
        GroqAiService.AiAssessment a1 = service.parseResponse(json1, RiskLevel.LOW);
        assertNotNull(a1);
        assertEquals(RiskLevel.MEDIUM, a1.risk());
        assertEquals("Unusual domain name structure.", a1.explanation());

        // Format 2: Fallback text containing keywords
        String json2 = "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":\"This is a Low Risk transactional message with no threat cues.\"}}]}";
        GroqAiService.AiAssessment a2 = service.parseResponse(json2, RiskLevel.LOW);
        assertNotNull(a2);
        assertEquals(RiskLevel.LOW, a2.risk());

        // Format 3: Empty, null content, or API error payloads give null
        assertNull(service.parseResponse("", RiskLevel.LOW));
        assertNull(service.parseResponse("{}", RiskLevel.LOW));
        assertNull(service.parseResponse("{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":null}}]}", RiskLevel.LOW));
        assertNull(service.parseResponse("{\"error\":{\"message\":\"Invalid API key\",\"type\":\"invalid_request_error\"}}", RiskLevel.LOW));
    }

    @Test
    void testBuildJsonRequestBodyUsesGroqChatCompletionsSchema() {
        GroqAiService service = new GroqAiService();
        String body = service.buildJsonRequestBody("Check \"url\"\nline2");

        assertTrue(body.contains("\"model\":\"" + service.getModel() + "\""));
        assertTrue(body.contains("\"messages\":[{\"role\":\"user\",\"content\":\"Check \\\"url\\\"\\nline2\"}]"));
        assertTrue(body.contains("\"max_completion_tokens\":2048"));
    }

    @Test
    void testReadKeyFromEnvFileReadsGroqKeyAndIgnoresLegacyGeminiKey(@TempDir Path tempDir) throws Exception {
        Path envFile = tempDir.resolve(".env");
        Files.writeString(envFile,
                "# comment\nGEMINI_API_KEY=old_google_key\n",
                StandardCharsets.UTF_8);
        assertNull(GroqAiService.readKeyFromEnvFile(envFile, false));

        Files.writeString(envFile,
                "GEMINI_API_KEY=old_google_key\nGROQ_API_KEY=gsk_test_12345\n",
                StandardCharsets.UTF_8);
        assertEquals("gsk_test_12345", GroqAiService.readKeyFromEnvFile(envFile, false));
    }

    @Test
    void testHybridThreatAnalyzerFailsGracefullyWhenUnconfigured() throws Exception {
        GroqAiService unconfiguredService = new GroqAiService() {
            @Override
            public boolean isConfigured() {
                return false;
            }
        };

        HybridThreatAnalyzer analyzer = new HybridThreatAnalyzer(new RuleBasedAnalyzer(), unconfiguredService);
        ThreatItem item = new ThreatItem(1, InputType.URL, "https://www.google.com");
        ScanResult result = analyzer.analyze(item);

        assertNotNull(result);
        assertEquals(RiskLevel.LOW, result.getRisk());
        assertEquals(0, result.getScore());
    }

    @Test
    void testHybridThreatAnalyzerFailsGracefullyOnAiError() throws Exception {
        GroqAiService failingService = new GroqAiService() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public AiAssessment assess(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
                throw new RuntimeException("Simulated network timeout");
            }
        };

        HybridThreatAnalyzer analyzer = new HybridThreatAnalyzer(new RuleBasedAnalyzer(), failingService);
        ThreatItem item = new ThreatItem(1, InputType.URL, "http://192.168.1.50/portal/update");
        ScanResult result = analyzer.analyze(item);

        assertNotNull(result);
        assertEquals(RiskLevel.HIGH, result.getRisk());
        assertTrue(result.getScore() > 0);
    }

    @Test
    void testHybridThreatAnalyzerEnrichesWithAiSecondaryAssessment() throws Exception {
        GroqAiService mockService = new GroqAiService() {
            @Override
            public boolean isConfigured() {
                return true;
            }

            @Override
            public AiAssessment assess(InputType type, String content, int ruleScore, RiskLevel ruleRisk) {
                return new AiAssessment(RiskLevel.HIGH, "Contains urgency indicator and credential harvesting link.");
            }
        };

        HybridThreatAnalyzer analyzer = new HybridThreatAnalyzer(new RuleBasedAnalyzer(), mockService);
        ThreatItem item = new ThreatItem(1, InputType.MESSAGE, "Urgent: your account is locked. Visit http://test.com");
        ScanResult result = analyzer.analyze(item);

        assertNotNull(result);
        assertTrue(result.getReasons().stream().anyMatch(r -> r.contains("AI Assessment (HIGH)")));
    }

    @Test
    void testAiAnalyzerThrowsWhenUnconfigured() {
        GroqAiService unconfiguredService = new GroqAiService() {
            @Override
            public boolean isConfigured() {
                return false;
            }
        };

        AiAnalyzer analyzer = new AiAnalyzer(unconfiguredService);
        ThreatItem item = new ThreatItem(1, InputType.URL, "https://example.com");

        assertThrows(AnalysisException.class, () -> analyzer.analyze(item));
    }

    @Test
    void testParseDetailedResponseExtractsProblemAndSolution() {
        GroqAiService service = new GroqAiService();
        String json = "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":"
                + "\"PROBLEM_DETAILS: The URL contains embedded credentials and uses unencrypted HTTP.\\n\\n"
                + "PROPOSED_SOLUTION: Block the domain and report the email message to your IT team.\","
                + "\"reasoning\":\"Internal chain of thought with {braces} and \\\"quotes\\\".\"}}]}";

        GroqAiService.DetailedAiResponse resp = service.parseDetailedResponse(json);

        assertNotNull(resp);
        assertTrue(resp.problemDetails().contains("embedded credentials"));
        assertTrue(resp.proposedSolution().contains("Block the domain"));
    }

    @Test
    void testParseDetailedResponseRemovesEmDash() {
        GroqAiService service = new GroqAiService();
        String json = "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"content\":"
                + "\"PROBLEM_DETAILS: Malicious link \u2014 high danger of phishing.\\n"
                + "PROPOSED_SOLUTION: Do not open \u2014 report immediately.\"}}]}";

        GroqAiService.DetailedAiResponse resp = service.parseDetailedResponse(json);

        assertNotNull(resp);
        assertFalse(resp.problemDetails().contains("\u2014"));
        assertFalse(resp.proposedSolution().contains("\u2014"));
    }
}
