
package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class UrlRulesTest {

    @Test
    void safeHttpsUrlShouldHaveZeroScore() throws AnalysisException {
        RuleOutcome result = UrlRules.evaluate("https://example.com");

        assertEquals(0, result.score());
    }

    @Test
    void httpUrlShouldAddTwoPoints() throws AnalysisException {
        RuleOutcome result = UrlRules.evaluate("http://example.com");

        assertEquals(2, result.score());
    }

    @Test
    void ipAddressShouldAddThreePoints() throws AnalysisException {
        RuleOutcome result = UrlRules.evaluate("https://192.168.1.1");

        assertEquals(3, result.score());
    }

    @Test
    void loginWordShouldAddTwoPoints() throws AnalysisException {
        RuleOutcome result = UrlRules.evaluate("https://example.com/login");

        assertEquals(2, result.score());
    }

    @Test
    void invalidUrlShouldThrowException() {
        assertThrows(
            AnalysisException.class,
            () -> UrlRules.evaluate("not-a-url")
        );
    }
}
