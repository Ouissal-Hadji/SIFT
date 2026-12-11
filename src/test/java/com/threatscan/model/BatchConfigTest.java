package com.threatscan.model;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BatchConfigTest {

    @Test
    void defaultsMatchApprovedConfiguration() {
        BatchConfig cfg = BatchConfig.defaults();
        int expectedWorkers = Math.max(2, Math.min(8, Runtime.getRuntime().availableProcessors()));
        assertEquals(expectedWorkers, cfg.workerCount());
        assertEquals(256, cfg.queueCapacity());
        assertEquals(10_000L, cfg.perItemTimeoutMs());
        assertEquals(500L, cfg.cancelGraceMs());
        assertTrue(cfg.workerCount() >= 2 && cfg.workerCount() <= 8);
    }

    @Test
    void withersProduceUpdatedImmutableCopies() {
        BatchConfig base = BatchConfig.defaults();
        BatchConfig updated = base
                .withWorkerCount(4)
                .withQueueCapacity(64)
                .withPerItemTimeoutMs(2_500L)
                .withCancelGraceMs(150L);

        assertEquals(4, updated.workerCount());
        assertEquals(64, updated.queueCapacity());
        assertEquals(2_500L, updated.perItemTimeoutMs());
        assertEquals(150L, updated.cancelGraceMs());
        assertEquals(256, base.queueCapacity());
    }

    @Test
    void invalidArgumentsThrowIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> new BatchConfig(0, 10, 1000, 100));
        assertThrows(IllegalArgumentException.class, () -> new BatchConfig(2, 0, 1000, 100));
        assertThrows(IllegalArgumentException.class, () -> new BatchConfig(2, 10, 0, 100));
        assertThrows(IllegalArgumentException.class, () -> new BatchConfig(2, 10, 1000, -1));
    }
}
