package com.threatscan.service;

import com.threatscan.exception.AnalysisException;
import com.threatscan.model.BatchConfig;
import com.threatscan.model.BatchSummary;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Concurrent analysis engine backed by a bounded {@link ThreadPoolExecutor}.
 *
 * Guarantees:
 * - Bounded-queue admission control via a shared {@link Semaphore} initialized to
 *   {@link BatchConfig#queueCapacity()}: large batches apply backpressure instead of silently
 *   dropping or rejecting items. Because {@link ThreadPoolExecutor} offers to its work queue
 *   once core threads exist, total concurrent in-flight tasks never exceed {@code queueCapacity},
 *   and effective concurrent active workers are bounded by
 *   {@code Math.min(config.workerCount(), config.queueCapacity())}.
 * - Every submitted {@link ThreatItem} is finalized strictly once as COMPLETED, FAILED,
 *   CANCELLED, or TIMED_OUT. Failed, cancelled, and timed-out items are always NOT_VERIFIED
 *   (never LOW).
 * - Permits are released only when a task never enters the executor, is physically evicted
 *   from the queue via {@link ThreadPoolExecutor#remove(Runnable)}, is drained by
 *   {@link ThreadPoolExecutor#shutdownNow()}, or finishes worker execution in
 *   {@link ThreadPoolExecutor#afterExecute(Runnable, Throwable)}.
 * - Progress and lifecycle callbacks are delivered in strict monotonic order outside any
 *   state lock via a single-drainer queue-drain trampoline. Serious JVM {@link Error}s thrown
 *   by analyzers or listeners are recorded, trigger batch cancellation, never deadlock batch
 *   completion, and propagate to the caller of {@code analyzeAll} / {@code analyzeAndSummarize}.
 */
public class AnalysisService {
    private static final Logger LOG = Logger.getLogger(AnalysisService.class.getName());
    private static final long ADMISSION_POLL_MS = 50L;

    private final ThreatAnalyzer analyzer;
    private final BatchConfig config;
    private final Semaphore inFlight;
    private final TrackedThreadPoolExecutor executor;
    private final ScheduledExecutorService watchdog;
    private final AtomicLong batchIdGenerator = new AtomicLong(0);
    private final AtomicBoolean shutdownRequested = new AtomicBoolean(false);
    private final Set<BatchExecution> activeBatches = ConcurrentHashMap.newKeySet();

    public AnalysisService(ThreatAnalyzer analyzer) {
        this(analyzer, BatchConfig.defaults());
    }

    public AnalysisService(ThreatAnalyzer analyzer, BatchConfig config) {
        this.analyzer = Objects.requireNonNull(analyzer, "analyzer");
        this.config = Objects.requireNonNull(config, "config");
        this.inFlight = new Semaphore(config.queueCapacity());
        this.executor = new TrackedThreadPoolExecutor(
                config.workerCount(),
                config.queueCapacity(),
                namedDaemonFactory("sift-worker-")
        );
        this.watchdog = Executors.newSingleThreadScheduledExecutor(namedDaemonFactory("sift-watchdog-"));
    }

    /**
     * Analyzes all items concurrently using the configured worker pool and returns only
     * after every item has been finalized and {@code onBatchFinished} has been delivered.
     */
    public void analyzeAll(List<ThreatItem> items, ProgressListener listener) {
        analyzeAndSummarize(items, listener, null);
    }

    /**
     * Analyzes all items concurrently and returns an immutable {@link BatchSummary}
     * with results preserved in the original input order.
     */
    public BatchSummary analyzeAndSummarize(List<ThreatItem> items, ProgressListener listener) {
        return analyzeAndSummarize(items, listener, null);
    }

    /**
     * Analyzes all items concurrently while observing an optional external cancellation signal.
     *
     * Setting {@code externalCancelSignal} to {@code true} actively cancels the batch at any
     * stage (before submission, during bounded-queue submission, or while awaiting in-flight
     * tasks), even if {@link #cancel()} is not called separately.
     */
    public BatchSummary analyzeAndSummarize(
            List<ThreatItem> items,
            ProgressListener listener,
            AtomicBoolean externalCancelSignal
    ) {
        Objects.requireNonNull(items, "items");
        Objects.requireNonNull(listener, "listener");

        List<ThreatItem> snapshot = List.copyOf(items);
        long batchId = batchIdGenerator.incrementAndGet();
        Instant startedAt = Instant.now();

        if (snapshot.isEmpty()) {
            boolean wasCancelled = (externalCancelSignal != null && externalCancelSignal.get())
                    || shutdownRequested.get();
            BatchSummary emptySummary = BatchSummary.fromResults(
                    batchId, startedAt, Instant.now(), config.workerCount(), wasCancelled, List.of());
            safely(() -> listener.onBatchFinished(emptySummary));
            return emptySummary;
        }

        BatchExecution batch = new BatchExecution(snapshot, listener, this::cancelBatch);
        activeBatches.add(batch);

        try {
            if (externalCancelSignal != null && externalCancelSignal.get()) {
                cancelBatch(batch);
            }

            submitBatchItems(batch, externalCancelSignal);
            awaitAllItemsFinalized(batch, externalCancelSignal);

            cancelScheduledFuture(batch.cancelWatchdogHandle);

            List<ScanResult> ordered = List.of(batch.orderedResults);
            BatchSummary summary = BatchSummary.fromResults(
                    batchId,
                    startedAt,
                    Instant.now(),
                    config.workerCount(),
                    batch.isCancelled(),
                    ordered
            );

            batch.emitBatchFinished(summary);

            Error fatal = batch.fatalError.get();
            if (fatal != null) {
                throw fatal;
            }
            return summary;
        } finally {
            cancelScheduledFuture(batch.cancelWatchdogHandle);
            activeBatches.remove(batch);
        }
    }

    /** Requests non-blocking cancellation of all currently active batches. */
    public void cancel() {
        for (BatchExecution batch : activeBatches) {
            cancelBatch(batch);
        }
    }

    public BatchConfig getConfig() {
        return config;
    }

    /**
     * Returns the effective maximum number of items that can execute concurrently on workers,
     * which is {@code Math.min(config.workerCount(), config.queueCapacity())} due to the
     * bounded-queue admission semaphore.
     */
    public int getEffectiveMaxConcurrency() {
        return Math.min(config.workerCount(), config.queueCapacity());
    }

    public boolean isShutdown() {
        return shutdownRequested.get() || executor.isShutdown();
    }

    /**
     * Cancels active batches, drains queued tasks cleanly (releasing their permits),
     * and initiates shutdown of worker and watchdog executors.
     */
    public void shutdown() {
        shutdownRequested.set(true);
        for (BatchExecution batch : activeBatches) {
            cancelBatch(batch);
        }
        List<Runnable> dropped = executor.shutdownNow();
        for (Runnable runnable : dropped) {
            if (runnable instanceof TrackedTask tracked) {
                tracked.cancel(false);
                tracked.slot.releasePermitOnce(inFlight);
                tracked.batch.completeOnce(tracked.slot, ScanResult.cancelled(tracked.slot.item));
            }
        }
        for (BatchExecution batch : activeBatches) {
            finalizeRemainingCancelled(batch);
        }
        watchdog.shutdownNow();
    }

    public boolean awaitTermination(long timeout, TimeUnit unit) throws InterruptedException {
        Objects.requireNonNull(unit, "unit");
        long deadlineNanos = System.nanoTime() + unit.toNanos(Math.max(0L, timeout));
        long remainingExec = Math.max(0L, deadlineNanos - System.nanoTime());
        boolean execDone = executor.awaitTermination(remainingExec, TimeUnit.NANOSECONDS);
        long remainingWatchdog = Math.max(0L, deadlineNanos - System.nanoTime());
        boolean watchdogDone = watchdog.awaitTermination(remainingWatchdog, TimeUnit.NANOSECONDS);
        return execDone && watchdogDone;
    }

    // Package-private visibility hooks for concurrency/permit-accounting verification tests
    int availablePermits() {
        return inFlight.availablePermits();
    }

    int physicalQueueSize() {
        return executor.getQueue().size();
    }

    // ---------------------------------------------------------------- Submission & Execution

    private void awaitAllItemsFinalized(BatchExecution batch, AtomicBoolean externalCancelSignal) {
        boolean coordinatorInterrupted = false;
        try {
            if (externalCancelSignal == null) {
                batch.remainingLatch.await();
            } else {
                while (!batch.remainingLatch.await(ADMISSION_POLL_MS, TimeUnit.MILLISECONDS)) {
                    if (externalCancelSignal.get()) {
                        cancelBatch(batch);
                    }
                }
            }
        } catch (InterruptedException e) {
            coordinatorInterrupted = true;
            cancelBatch(batch);
            finalizeRemainingCancelled(batch);
        }

        // Wait uninterruptibly until EVERY slot that already won finalized.compareAndSet(false, true)
        // finishes writing orderedResults[index], enqueueing callbacks, and counting down remainingLatch.
        // Guarantees happens-before visibility and zero null entries before BatchSummary construction.
        while (batch.remainingLatch.getCount() > 0) {
            try {
                batch.remainingLatch.await();
            } catch (InterruptedException e) {
                coordinatorInterrupted = true;
            }
        }

        if (coordinatorInterrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private void submitBatchItems(BatchExecution batch, AtomicBoolean externalCancelSignal) {
        int total = batch.slots.length;
        for (int i = 0; i < total; i++) {
            ItemSlot slot = batch.slots[i];

            if (externalCancelSignal != null && externalCancelSignal.get()) {
                cancelBatch(batch);
            }

            if (batch.isCancelled()) {
                batch.completeOnce(slot, ScanResult.cancelled(slot.item));
                continue;
            }
            if (shutdownRequested.get() || executor.isShutdown()) {
                batch.completeOnce(slot, ScanResult.failed(slot.item, "Analysis service is shut down"));
                continue;
            }

            boolean acquired = acquireAdmissionPermit(batch, externalCancelSignal);
            if (!acquired) {
                ScanResult result = batch.isCancelled()
                        ? ScanResult.cancelled(slot.item)
                        : ScanResult.failed(slot.item, "Analysis service is shut down");
                batch.completeOnce(slot, result);
                continue;
            }

            slot.markPermitAcquired();

            if (externalCancelSignal != null && externalCancelSignal.get()) {
                cancelBatch(batch);
            }

            if (batch.isCancelled()) {
                slot.releasePermitOnce(inFlight);
                batch.completeOnce(slot, ScanResult.cancelled(slot.item));
                continue;
            }
            if (shutdownRequested.get() || executor.isShutdown()) {
                slot.releasePermitOnce(inFlight);
                batch.completeOnce(slot, ScanResult.failed(slot.item, "Analysis service is shut down"));
                continue;
            }

            TrackedTask task = new TrackedTask(batch, slot, () -> runSlot(batch, slot));
            slot.task = task;

            try {
                executor.execute(task);
            } catch (RejectedExecutionException rejected) {
                slot.releasePermitOnce(inFlight);
                ScanResult result = batch.isCancelled()
                        ? ScanResult.cancelled(slot.item)
                        : ScanResult.failed(slot.item, "Execution rejected by thread pool");
                batch.completeOnce(slot, result);
                continue;
            }

            // Close race where cancelBatch() ran after slot.task publication but before execute()
            if (batch.isCancelled() || (externalCancelSignal != null && externalCancelSignal.get())) {
                cancelBatch(batch);
                cancelSubmittedSlot(batch, slot);
            }
        }
    }

    private boolean acquireAdmissionPermit(BatchExecution batch, AtomicBoolean externalCancelSignal) {
        while (!batch.isCancelled() && !shutdownRequested.get() && !executor.isShutdown()) {
            if (externalCancelSignal != null && externalCancelSignal.get()) {
                cancelBatch(batch);
                return false;
            }
            try {
                if (inFlight.tryAcquire(ADMISSION_POLL_MS, TimeUnit.MILLISECONDS)) {
                    return true;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                cancelBatch(batch);
                return false;
            }
        }
        return false;
    }

    private void runSlot(BatchExecution batch, ItemSlot slot) {
        if (batch.isCancelled() || Thread.currentThread().isInterrupted() || slot.finalized.get()) {
            batch.completeOnce(slot, ScanResult.cancelled(slot.item));
            return;
        }
        if (!slot.started.compareAndSet(false, true)) {
            return;
        }

        // Timeout starts only when worker begins processing this item (not while queued)
        try {
            slot.timeoutHandle = watchdog.schedule(
                    () -> onItemTimeout(batch, slot),
                    config.perItemTimeoutMs(),
                    TimeUnit.MILLISECONDS
            );
        } catch (RejectedExecutionException e) {
            batch.completeOnce(slot, ScanResult.cancelled(slot.item));
            return;
        }

        try {
            batch.emitStarted(slot);

            // If onItemStarted (or another callback) triggered a fatal Error or cancellation,
            // finalize this slot immediately without entering analyzer.analyze() or waiting for timeout.
            Error callbackFatal = batch.fatalError.get();
            if (callbackFatal != null) {
                batch.completeOnce(slot, ScanResult.failed(slot.item,
                        "Fatal error: " + callbackFatal.getClass().getSimpleName()));
                return;
            }
            if (batch.isCancelled() || Thread.currentThread().isInterrupted()) {
                batch.completeOnce(slot, ScanResult.cancelled(slot.item));
                return;
            }

            ScanResult raw = analyzer.analyze(slot.item);
            ScanResult terminal;
            if (slot.timedOut.get()) {
                terminal = ScanResult.timedOut(slot.item, config.perItemTimeoutMs());
            } else if (batch.isCancelled() || Thread.currentThread().isInterrupted()) {
                terminal = ScanResult.cancelled(slot.item);
            } else if (raw == null) {
                terminal = ScanResult.failed(slot.item, "Analyzer returned no result");
            } else {
                terminal = raw;
            }
            batch.completeOnce(slot, terminal);
        } catch (AnalysisException e) {
            batch.completeOnce(slot, resolveExceptionResult(batch, slot, e.getMessage()));
        } catch (RuntimeException e) {
            if (!slot.timedOut.get() && !batch.isCancelled() && !Thread.currentThread().isInterrupted()) {
                LOG.log(Level.WARNING, "Unexpected analyzer failure for " + slot.item, e);
            }
            String detail = (e.getMessage() != null && !e.getMessage().isBlank())
                    ? "Unexpected error: " + e.getMessage()
                    : "Unexpected error: " + e.getClass().getSimpleName();
            batch.completeOnce(slot, resolveExceptionResult(batch, slot, detail));
        } catch (Error err) {
            // Never silently swallow serious JVM errors as ordinary processing failures
            LOG.log(Level.SEVERE, "Serious JVM error while analyzing " + slot.item, err);
            batch.fatalError.compareAndSet(null, err);
            batch.completeOnce(slot, ScanResult.failed(slot.item, "Fatal error: " + err.getClass().getSimpleName()));
            cancelBatch(batch);
            throw err;
        } finally {
            cancelScheduledFuture(slot.timeoutHandle);
        }
    }

    private ScanResult resolveExceptionResult(BatchExecution batch, ItemSlot slot, String failureMessage) {
        if (slot.timedOut.get()) {
            return ScanResult.timedOut(slot.item, config.perItemTimeoutMs());
        }
        if (batch.isCancelled() || Thread.currentThread().isInterrupted()) {
            return ScanResult.cancelled(slot.item);
        }
        return ScanResult.failed(slot.item, failureMessage);
    }

    private void onItemTimeout(BatchExecution batch, ItemSlot slot) {
        if (batch.isCancelled() || slot.finalized.get()) {
            return;
        }
        slot.timedOut.set(true);
        TrackedTask task = slot.task;
        if (task != null) {
            task.cancel(true);
        }
        // Finalizing immediately as TIMED_OUT prevents duplicate late results and unblocks
        // batch completion. If the underlying analyzer ignores interruption, its worker thread
        // keeps holding its admission permit until it physically exits afterExecute().
        batch.completeOnce(slot, ScanResult.timedOut(slot.item, config.perItemTimeoutMs()));
    }

    private void cancelBatch(BatchExecution batch) {
        batch.cancelled.set(true);
        for (ItemSlot slot : batch.slots) {
            if (!slot.finalized.get() && slot.task != null) {
                cancelSubmittedSlot(batch, slot);
            }
        }
        if (batch.cancelWatchdogScheduled.compareAndSet(false, true)) {
            if (config.cancelGraceMs() == 0L) {
                finalizeRemainingCancelled(batch);
            } else {
                try {
                    batch.cancelWatchdogHandle = watchdog.schedule(
                            () -> finalizeRemainingCancelled(batch),
                            config.cancelGraceMs(),
                            TimeUnit.MILLISECONDS
                    );
                } catch (RejectedExecutionException e) {
                    finalizeRemainingCancelled(batch);
                }
            }
        }
    }

    private void cancelSubmittedSlot(BatchExecution batch, ItemSlot slot) {
        TrackedTask task = slot.task;
        if (task == null) {
            return;
        }
        task.cancel(true);
        if (executor.remove(task)) {
            // Physically removed from the bounded queue before any worker dequeued it.
            // Because no worker will ever call afterExecute() for this task, release permit here.
            slot.releasePermitOnce(inFlight);
            batch.completeOnce(slot, ScanResult.cancelled(slot.item));
        }
        // If remove(task) returned false, either a worker already dequeued the task
        // (and afterExecute() will release its permit) or it already completed.
    }

    private void finalizeRemainingCancelled(BatchExecution batch) {
        for (ItemSlot slot : batch.slots) {
            if (!slot.finalized.get()) {
                // Note: do NOT release permits for still-running uninterruptible tasks here;
                // their permits remain held until afterExecute() runs upon physical exit.
                batch.completeOnce(slot, ScanResult.cancelled(slot.item));
            }
        }
    }

    private static void cancelScheduledFuture(ScheduledFuture<?> handle) {
        if (handle != null) {
            handle.cancel(false);
        }
    }

    /** A runtime bug in a UI listener must never break batch execution; Errors propagate. */
    private static void safely(Runnable r) {
        try {
            r.run();
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "Listener failed", e);
        }
    }

    private static ThreadFactory namedDaemonFactory(String prefix) {
        AtomicInteger counter = new AtomicInteger(0);
        return runnable -> {
            Thread thread = new Thread(runnable, prefix + counter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
    }

    // ---------------------------------------------------------------- Internal Types

    private final class TrackedThreadPoolExecutor extends ThreadPoolExecutor {
        TrackedThreadPoolExecutor(int workerCount, int queueCapacity, ThreadFactory factory) {
            super(
                    workerCount,
                    workerCount,
                    0L,
                    TimeUnit.MILLISECONDS,
                    new LinkedBlockingQueue<>(queueCapacity),
                    factory,
                    new AbortPolicy()
            );
        }

        @Override
        protected void afterExecute(Runnable r, Throwable t) {
            super.afterExecute(r, t);
            if (r instanceof TrackedTask tracked) {
                ItemSlot slot = tracked.slot;
                BatchExecution batch = tracked.batch;
                try {
                    // Clear interrupt status before returning worker thread to pool
                    Thread.interrupted();
                    cancelScheduledFuture(slot.timeoutHandle);

                    // FutureTask.run() captures exceptions internally and passes t == null here.
                    // Extract any captured ExecutionException cause so Errors are never silently lost.
                    Throwable failure = t;
                    if (failure == null && tracked.isDone() && !tracked.isCancelled()) {
                        try {
                            tracked.get();
                        } catch (CancellationException ignored) {
                            // Task was cancelled concurrently
                        } catch (ExecutionException ee) {
                            failure = ee.getCause();
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                        }
                    }

                    if (failure instanceof Error err) {
                        batch.fatalError.compareAndSet(null, err);
                        if (!slot.finalized.get()) {
                            batch.completeOnce(slot, ScanResult.failed(
                                    slot.item, "Fatal error: " + err.getClass().getSimpleName()));
                        }
                        cancelBatch(batch);
                    } else if (!slot.finalized.get()) {
                        if (slot.timedOut.get()) {
                            batch.completeOnce(slot, ScanResult.timedOut(slot.item, config.perItemTimeoutMs()));
                        } else if (batch.isCancelled() || tracked.isCancelled()) {
                            batch.completeOnce(slot, ScanResult.cancelled(slot.item));
                        } else if (failure != null) {
                            batch.completeOnce(slot, ScanResult.failed(
                                    slot.item, "Unexpected error: " + failure.getMessage()));
                        }
                    }
                } finally {
                    slot.releasePermitOnce(inFlight);
                }
            }
        }
    }

    private static final class TrackedTask extends FutureTask<Void> {
        final BatchExecution batch;
        final ItemSlot slot;

        TrackedTask(BatchExecution batch, ItemSlot slot, Runnable runnable) {
            super(runnable, null);
            this.batch = batch;
            this.slot = slot;
        }
    }

    private static final class ItemSlot {
        final int index;
        final ThreatItem item;
        final AtomicBoolean started = new AtomicBoolean(false);
        final AtomicBoolean finalized = new AtomicBoolean(false);
        final AtomicBoolean timedOut = new AtomicBoolean(false);
        final AtomicBoolean permitAcquired = new AtomicBoolean(false);
        final AtomicBoolean permitReleased = new AtomicBoolean(false);
        volatile TrackedTask task;
        volatile ScheduledFuture<?> timeoutHandle;

        ItemSlot(int index, ThreatItem item) {
            this.index = index;
            this.item = item;
        }

        void markPermitAcquired() {
            permitAcquired.set(true);
        }

        void releasePermitOnce(Semaphore semaphore) {
            if (permitAcquired.get() && permitReleased.compareAndSet(false, true)) {
                semaphore.release();
            }
        }
    }

    private static final class BatchExecution {
        final ItemSlot[] slots;
        final ScanResult[] orderedResults;
        final ProgressListener listener;
        final java.util.function.Consumer<BatchExecution> cancelAction;
        final CountDownLatch remainingLatch;
        final AtomicBoolean cancelled = new AtomicBoolean(false);
        final AtomicBoolean cancelWatchdogScheduled = new AtomicBoolean(false);
        final AtomicReference<Error> fatalError = new AtomicReference<>();
        volatile ScheduledFuture<?> cancelWatchdogHandle;

        // Lightweight internal lock strictly for ordering monotonic counter + queue insertion.
        // External ProgressListener callbacks are NEVER invoked while holding queueLock.
        private final Object queueLock = new Object();
        private int completedCount = 0;
        private final ConcurrentLinkedQueue<Runnable> eventQueue = new ConcurrentLinkedQueue<>();
        private final AtomicInteger drainingWip = new AtomicInteger(0);
        private final CountDownLatch batchFinishedDispatched = new CountDownLatch(1);

        BatchExecution(
                List<ThreatItem> items,
                ProgressListener listener,
                java.util.function.Consumer<BatchExecution> cancelAction
        ) {
            int total = items.size();
            this.slots = new ItemSlot[total];
            for (int i = 0; i < total; i++) {
                this.slots[i] = new ItemSlot(i, items.get(i));
            }
            this.orderedResults = new ScanResult[total];
            this.listener = listener;
            this.cancelAction = cancelAction;
            this.remainingLatch = new CountDownLatch(total);
        }

        boolean isCancelled() {
            return cancelled.get();
        }

        void emitStarted(ItemSlot slot) {
            boolean queued = false;
            synchronized (queueLock) {
                if (!slot.finalized.get() && !cancelled.get()) {
                    eventQueue.add(() -> safely(() -> listener.onItemStarted(slot.item)));
                    queued = true;
                }
            }
            if (queued) {
                drainEvents();
            }
        }

        boolean completeOnce(ItemSlot slot, ScanResult result) {
            if (!slot.finalized.compareAndSet(false, true)) {
                return false;
            }
            cancelScheduledFuture(slot.timeoutHandle);
            orderedResults[slot.index] = result;
            synchronized (queueLock) {
                int done = ++completedCount;
                int total = slots.length;
                eventQueue.add(() -> {
                    safely(() -> listener.onItemCompleted(result));
                    safely(() -> listener.onProgress(done, total));
                });
            }
            remainingLatch.countDown();
            drainEvents();
            return true;
        }

        void emitBatchFinished(BatchSummary summary) {
            synchronized (queueLock) {
                eventQueue.add(() -> {
                    try {
                        safely(() -> listener.onBatchFinished(summary));
                    } finally {
                        batchFinishedDispatched.countDown();
                    }
                });
            }
            drainEvents();
            boolean interrupted = false;
            while (true) {
                try {
                    batchFinishedDispatched.await();
                    break;
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }

        /**
         * Single-drainer trampoline executing queued callbacks outside {@code queueLock}.
         *
         * If a listener throws a serious {@link Error}, the error is recorded in {@code fatalError}
         * (so {@code analyzeAndSummarize} always rethrows it to the caller) and remaining work is
         * cancelled, while draining continues cleanly to completion so {@code drainingWip} stays
         * balanced and {@code batchFinishedDispatched} can never deadlock.
         */
        private void drainEvents() {
            if (drainingWip.getAndIncrement() != 0) {
                return;
            }
            int missed = 1;
            for (;;) {
                Runnable next;
                while ((next = eventQueue.poll()) != null) {
                    try {
                        next.run();
                    } catch (Error err) {
                        LOG.log(Level.SEVERE, "Serious JVM error in ProgressListener callback", err);
                        boolean firstFatal = fatalError.compareAndSet(null, err);
                        if (firstFatal) {
                            cancelAction.accept(this);
                        }
                    }
                }
                missed = drainingWip.addAndGet(-missed);
                if (missed == 0) {
                    break;
                }
            }
        }
    }
}
