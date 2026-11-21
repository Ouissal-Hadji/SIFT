package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.InputType;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import org.junit.jupiter.api.Test;

import java.net.http.HttpClient;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class GeminiAiServiceTest {

    @Test
    void testJsonEscapeAndUnescape() {
        String input = "Hello \"World\"\nLine 2\tTabbed\\Backslash";
        String escaped = GeminiAiService.jsonEscape(input);
        assertTrue(escaped.contains("\\\""));
        assertTrue(escaped.contains("\\n"));
        assertTrue(escaped.contains("\\t"));

        String json = "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ASSESSMENT: HIGH\\nEXPLANATION: Suspicious URL with raw IP.\"}]}}]}";
        GeminiAiService service = new GeminiAiService();
        GeminiAiService.AiAssessment assessment = service.parseResponse(json, RiskLevel.LOW);

        assertNotNull(assessment);
        assertEquals(RiskLevel.HIGH, assessment.risk());
        assertTrue(assessment.explanation().contains("Suspicious URL with raw IP"));
    }

    @Test
    void testParseResponseWithDifferentFormats() {
        GeminiAiService service = new GeminiAiService();

        // Format 1: Standard uppercase
        String json1 = "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ASSESSMENT: MEDIUM\\nEXPLANATION: Unusual domain name structure.\"}]}}]}";
        GeminiAiService.AiAssessment a1 = service.parseResponse(json1, RiskLevel.LOW);
        assertNotNull(a1);
        assertEquals(RiskLevel.MEDIUM, a1.risk());
        assertEquals("Unusual domain name structure.", a1.explanation());

        // Format 2: Fallback text containing keywords
        String json2 = "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"This is a Low Risk transactional message with no threat cues.\"}]}}]}";
        GeminiAiService.AiAssessment a2 = service.parseResponse(json2, RiskLevel.LOW);
        assertNotNull(a2);
        assertEquals(RiskLevel.LOW, a2.risk());

        // Format 3: Empty response gives null
        assertNull(service.parseResponse("", RiskLevel.LOW));
        assertNull(service.parseResponse("{}", RiskLevel.LOW));
    }

    @Test
    void testHybridThreatAnalyzerFailsGracefullyWhenUnconfigured() throws Exception {
        // Mock service with no key
        GeminiAiService unconfiguredService = new GeminiAiService() {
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
        // AI service that throws an exception
        GeminiAiService failingService = new GeminiAiService() {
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
        // Should fall back to rule-based result without failing
        assertEquals(RiskLevel.HIGH, result.getRisk());
        assertTrue(result.getScore() > 0);
    }

    @Test
    void testHybridThreatAnalyzerEnrichesWithAiSecondaryAssessment() throws Exception {
        GeminiAiService mockService = new GeminiAiService() {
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
        GeminiAiService unconfiguredService = new GeminiAiService() {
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
        GeminiAiService service = new GeminiAiService();
        String json = "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"PROBLEM_DETAILS: The URL contains embedded credentials and uses unencrypted HTTP.\\n\\nPROPOSED_SOLUTION: Block the domain and report the email message to your IT team.\"}]}}]}";

        GeminiAiService.DetailedAiResponse resp = service.parseDetailedResponse(json);

        assertNotNull(resp);
        assertTrue(resp.problemDetails().contains("embedded credentials"));
        assertTrue(resp.proposedSolution().contains("Block the domain"));
    }

    @Test
    void testParseDetailedResponseRemovesEmDash() {
        GeminiAiService service = new GeminiAiService();
        String json = "{\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"PROBLEM_DETAILS: Malicious link — high danger of phishing.\\nPROPOSED_SOLUTION: Do not open — report immediately.\"}]}}]}";

        GeminiAiService.DetailedAiResponse resp = service.parseDetailedResponse(json);

        assertNotNull(resp);
        assertFalse(resp.problemDetails().contains("—"));
        assertFalse(resp.proposedSolution().contains("—"));
    }
}
