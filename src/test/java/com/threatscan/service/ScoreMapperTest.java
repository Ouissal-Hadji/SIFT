
package com.threatscan.service;

import com.threatscan.model.RiskLevel;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ScoreMapperTest {

    @Test
    void scoreZeroShouldBeLow() {
        assertEquals(RiskLevel.LOW, ScoreMapper.map(0));
    }

    @Test
    void scoreTwoShouldBeLow() {
        assertEquals(RiskLevel.LOW, ScoreMapper.map(2));
    }

    @Test
    void scoreThreeShouldBeMedium() {
        assertEquals(RiskLevel.MEDIUM, ScoreMapper.map(3));
    }

    @Test
    void scoreFiveShouldBeMedium() {
        assertEquals(RiskLevel.MEDIUM, ScoreMapper.map(5));
    }

    @Test
    void scoreSixShouldBeHigh() {
        assertEquals(RiskLevel.HIGH, ScoreMapper.map(6));
    }
}
