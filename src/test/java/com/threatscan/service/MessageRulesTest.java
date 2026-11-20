
package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class MessageRulesTest {

    @Test
    void urgentMessageShouldAddTwoPoints() throws AnalysisException {
        RuleOutcome result =
                MessageRules.evaluate("This is urgent");

        assertEquals(2, result.score());
    }

    @Test
    void passwordRequestShouldAddThreePoints() throws AnalysisException {
        RuleOutcome result =
                MessageRules.evaluate("Please give your password");

        assertEquals(3, result.score());
    }

    @Test
    void prizeOfferShouldAddTwoPoints() throws AnalysisException {
        RuleOutcome result =
                MessageRules.evaluate("You won a prize");

        assertEquals(2, result.score());
    }

    @Test
    void messageWithLinkShouldAddOnePoint() throws AnalysisException {
        RuleOutcome result =
                MessageRules.evaluate("Visit https://example.com");

        assertEquals(1, result.score());
    }

    @Test
    void blockedAccountShouldAddTwoPoints() throws AnalysisException {
        RuleOutcome result =
                MessageRules.evaluate("Your account blocked");

        assertEquals(2, result.score());
    }

    @Test
    void emptyMessageShouldHaveZeroScore() throws AnalysisException {
        RuleOutcome result =
                MessageRules.evaluate("");

        assertEquals(0, result.score());
    }
}
