package com.threatscan;

import com.threatscan.model.*;
import com.threatscan.service.CsvParserService;
import com.threatscan.service.RuleBasedAnalyzer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class TeacherDatasetTest {

    private static final String CSV_CONTENT = """
id,input_type,content,expected_risk_level,expected_category,triggered_rules_description,,
1,URL,https://www.example.edu/courses/cs302,Low,Legitimate HTTPs URL,Valid HTTPs protocol, standard domain layout, clean URL path.
2,URL,http://192.168.1.50/portal/update,High,Suspicious URL (IP Address Host),Uses unencrypted HTTP; Hostname is a raw IP address instead of a domain name.,,
3,URL,http://brand.account-security.example-portal.net/login,High,Suspicious URL (Subdomain Misdirection),Uses unencrypted HTTP; Multiple nested subdomains and misleading domain structure.,,
4,URL,http://user:token@secure-portal.net/auth,High,Suspicious URL (Authority Special Character),Uses unencrypted HTTP; Contains @ symbol in URL authority section.,,
5,URL,http://www.example-news-blog.org/articles/guide.html,Medium,Medium Risk URL (Unencrypted HTTP),Uses unencrypted HTTP protocol; standard domain structure otherwise.,,
6,MESSAGE,Your lab appointment is confirmed for tomorrow at 2:00 PM. Reply 1 to confirm.,Low,Legitimate Message,Standard transactional message; no urgency cues or threat indicators.,,
7,MESSAGE,Notice: Account verification required within 24 hours. Visit http://192.168.1.50/verify to prevent suspension.,High,Suspicious Message (Urgency + Suspension Indicator),Urgent time window (24 hours); Account suspension threat; Contains IP-based URL.,,
8,MESSAGE,Please review your weekly account digest and notification settings.,Medium,Medium Risk Message (Mild Urgency),General notification statement; no immediate suspension threats or code requests.,,
9,URL,ht!tp://invalid_url_format.com/test,Not Verified,Malformed URL Input,Invalid URL scheme syntax; triggers input validation error.,,
10,MESSAGE,,Not Verified,Empty Input Error,Empty input string; risk evaluation aborted.,,
""";

    @Test
    void testAllTenRowsEvaluatedAsExpected(@TempDir Path tempDir) throws Exception {
        Path csvFile = tempDir.resolve("teacher_dataset.csv");
        Files.writeString(csvFile, CSV_CONTENT, StandardCharsets.UTF_8);

        CsvParserService parser = new CsvParserService();
        ParseResult parsed = parser.parse(csvFile.toFile());

        List<ThreatItem> validItems = parsed.getItems();
        List<ScanResult> invalidResults = parsed.getInvalidResults();

        // 8 valid items and 2 invalid items = 10 total
        assertEquals(8, validItems.size());
        assertEquals(2, invalidResults.size());

        RuleBasedAnalyzer analyzer = new RuleBasedAnalyzer();

        // Row 1: Low
        ScanResult r1 = analyzer.analyze(validItems.get(0));
        assertEquals(RiskLevel.LOW, r1.getRisk());

        // Row 2: High
        ScanResult r2 = analyzer.analyze(validItems.get(1));
        assertEquals(RiskLevel.HIGH, r2.getRisk());

        // Row 3: High
        ScanResult r3 = analyzer.analyze(validItems.get(2));
        assertEquals(RiskLevel.HIGH, r3.getRisk());

        // Row 4: High
        ScanResult r4 = analyzer.analyze(validItems.get(3));
        assertEquals(RiskLevel.HIGH, r4.getRisk());

        // Row 5: Medium
        ScanResult r5 = analyzer.analyze(validItems.get(4));
        assertEquals(RiskLevel.MEDIUM, r5.getRisk());

        // Row 6: Low
        ScanResult r6 = analyzer.analyze(validItems.get(5));
        assertEquals(RiskLevel.LOW, r6.getRisk());

        // Row 7: High
        ScanResult r7 = analyzer.analyze(validItems.get(6));
        assertEquals(RiskLevel.HIGH, r7.getRisk());

        // Row 8: Medium
        ScanResult r8 = analyzer.analyze(validItems.get(7));
        assertEquals(RiskLevel.MEDIUM, r8.getRisk());

        // Row 9: Not Verified
        ScanResult r9 = invalidResults.get(0);
        assertEquals(RiskLevel.NOT_VERIFIED, r9.getRisk());
        assertEquals(InputType.URL, r9.getItem().getType());
        assertEquals("ht!tp://invalid_url_format.com/test", r9.getItem().getContent());
        assertFalse(r9.getMessage().isBlank());

        // Row 10: Not Verified
        ScanResult r10 = invalidResults.get(1);
        assertEquals(RiskLevel.NOT_VERIFIED, r10.getRisk());
        assertEquals(InputType.MESSAGE, r10.getItem().getType());
        assertTrue(r10.getItem().getContent().isBlank());
        assertFalse(r10.getMessage().isBlank());
    }
}
