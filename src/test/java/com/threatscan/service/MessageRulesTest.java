
package com.threatscan.service;

import com.threatscan.model.RiskLevel;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class MessageRulesTest {

    @Test
    void urgentMessageShouldAddTwoPoints() {
        RuleOutcome result =
                MessageRules.evaluate("This is urgent");

        assertEquals(2, result.score());
    }

    @Test
    void passwordRequestShouldAddThreePoints() {
        RuleOutcome result =
                MessageRules.evaluate("Please give your password");

        assertEquals(3, result.score());
    }

    @Test
    void prizeOfferShouldAddTwoPoints() {
        RuleOutcome result =
                MessageRules.evaluate("You won a prize");

        assertEquals(2, result.score());
    }

    @Test
    void messageWithLinkShouldAddOnePoint() {
        RuleOutcome result =
                MessageRules.evaluate("Visit https://example.com");

        assertEquals(1, result.score());
    }

    @Test
    void blockedAccountShouldAddTwoPoints() {
        RuleOutcome result =
                MessageRules.evaluate("Your account blocked");

        assertEquals(2, result.score());
    }

    @Test
    void emptyMessageShouldHaveZeroScore() {
        RuleOutcome result =
                MessageRules.evaluate("");

        assertEquals(0, result.score());
    }

    @Test
    void labAppointmentMessageShouldHaveZeroScore() {
        RuleOutcome result = MessageRules.evaluate(
                "Your lab appointment is confirmed for tomorrow at 2:00 PM. Reply 1 to confirm."
        );
        assertEquals(0, result.score());
        assertEquals(RiskLevel.LOW, ScoreMapper.map(result.score()));
    }

    @Test
    void accountVerificationWithIpUrlShouldBeHighRisk() {
        RuleOutcome result = MessageRules.evaluate(
                "Notice: Account verification required within 24 hours. Visit http://192.168.1.50/verify to prevent suspension."
        );
        assertEquals(8, result.score());
        assertEquals(RiskLevel.HIGH, ScoreMapper.map(result.score()));
    }

    @Test
    void weeklyAccountDigestShouldBeMediumRisk() {
        RuleOutcome result = MessageRules.evaluate(
                "Please review your weekly account digest and notification settings."
        );
        assertEquals(3, result.score());
        assertEquals(RiskLevel.MEDIUM, ScoreMapper.map(result.score()));
    }
}
