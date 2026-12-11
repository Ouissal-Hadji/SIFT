# SIFT (Smart Threat Analyzer)

**Scan. Understand. Stay Safe.**

Concurrency Programming Project (2026-2027), Universite Abdelhamid Mehri, Constantine 2.  
*(Java package root `com.threatscan` is preserved from Sprint 1 for full public contract compatibility.)*

## Overview

SIFT is a local JavaFX desktop application for inspecting website URLs, pasted messages, and CSV batches for common phishing and suspicious structural indicators.

- **Local rule-based detection:** Evaluates URLs and messages deterministically on the local machine using stateless Java rules.
- **Concurrent batch execution:** Processes CSV batches concurrently across a bounded `ThreadPoolExecutor` with semaphore admission control, per-item timeouts, and non-blocking cancellation.
- **Honest outcome reporting:** Items that fail validation, fail during analysis, time out, or are cancelled are always finalized as `NOT_VERIFIED` with their exact terminal outcome (`FAILED`, `CANCELLED`, or `TIMED_OUT`), never as `LOW`.
- **Optional on-demand Gemini AI explanations:** When a Gemini API key is configured, users can request a plain-language explanation and practical next steps for any completed result. AI output never overrides the local rule-based risk level, and SIFT operates completely offline without it.

## Technology Stack & Prerequisites

| Component | Version / Details |
|---|---|
| Java Compiler Target | Java 17 (`<maven.compiler.release>17</maven.compiler.release>`) |
| JavaFX | 21.0.5 (`javafx-controls`, downloaded automatically by Maven) |
| Build Tool | Maven 3.9+ |
| Concurrency | `java.util.concurrent` (`ThreadPoolExecutor`, `Semaphore`, `ScheduledExecutorService`, `CountDownLatch`, `ReentrantReadWriteLock`, `ConcurrentLinkedQueue`) |
| Testing | JUnit 5 (`5.10.2`) with Maven Surefire (`3.2.5`) |

**Prerequisites:** JDK 17 or newer (verified on OpenJDK 21 targeting Java 17 bytecode) and Maven 3.9+.

## Running the Application

From the project root directory:

```bash
mvn compile
mvn javafx:run
```

### Main Application Workflows

The desktop interface provides seven screens connected directly to `AnalysisController` and `ScanHistoryService`:

1. **Home:** Welcoming entry screen with quick shortcuts to URL, Message, and CSV workflows, a Risk Levels legend, real session status, and recent session scans.
2. **Analyze:** Primary workflow with three input modes (`URL`, `Message` with 5,000-character limit indicator, and `CSV File` drag-and-drop or file picker), inline rule-based result card (`Risk Level`, `Outcome`, `Rule Score`, and matched indicators), right-column `Risk Levels`, optional on-demand `AI Analysis (Gemini)`, and `Recent Scans`.
3. **CSV Scan:** Dedicated batch workflow with drag-and-drop upload, CSV format guide, live batch summary counters, and the shared live results table and details inspector.
4. **Live Results:** Full-height live monitoring table with clickable O(1) filter tiles (`Total Items`, `Low Risk`, `Medium Risk`, `High Risk`, `Not Verified`, `Processing`), search, type/risk/outcome filters, non-blocking `Cancel Scan`, and side-by-side `Scan Details`.
5. **History:** Session batch browser backed by `ScanHistoryService` showing newest-first immutable `BatchSummary` snapshots, aggregate session totals, per-batch item inspection, and a confirmed `Clear History` action.
6. **Settings:** Masked `PasswordField` controls to save or clear an optional Gemini API key (stored keys are never displayed in plain text) and read-only display of the active `BatchConfig` concurrency settings and session history capacity.
7. **About:** Application summary, evaluation overview, technology stack, and P1-P4 architecture responsibilities.

### Expected CSV Format

`CsvParserService` reads UTF-8 CSV files (stripping any UTF-8 BOM) delimited by `,` or `;` (auto-detected from the header row):

- Required header columns: `type` (or `input_type`, `inputtype`) and `content` (or `text`, `url`, `message`, `data`, `input`).
- Supported types: `URL`, `MESSAGE` (aliases `TEXT`, `MSG`).
- Valid rows are queued for concurrent analysis. Malformed or invalid rows (for example invalid URLs or empty message content) are preserved in the batch as `FAILED` / `NOT_VERIFIED` with warning notices, while rows with unknown types or missing columns generate parse warnings.

Example:

```csv
type,content
URL,https://example.edu/courses
MESSAGE,"Notice: verify your account within 24 hours"
```

## Optional Gemini AI Configuration

Gemini AI integration is optional and disabled by default when no key is configured. SIFT never embeds or commits real API credentials.

`GeminiAiService` resolves an API key in this order:
1. JVM system property: `-Dgemini.api.key=...` or `-Dthreat.api.key=...`
2. Environment variable: `GEMINI_API_KEY` or `THREAT_API_KEY`
3. User home file: `~/.threatscan_gemini_key`
4. Local `.env` file (or `../.env`), following the template in `.env.example`

To configure locally via `.env` (already ignored by `.gitignore`):

```bash
cp .env.example .env
# Edit .env and replace your_gemini_api_key_here with your own key
```

You can also enter or clear a key inside the **Settings** screen. Stored keys are never displayed in plain text in the UI.

## Detection Engine: Capabilities, Scoring, and Limitations

SIFT uses **Option A: Local Rule-Based Detection** (`RuleBasedAnalyzer`, `UrlRules`, `MessageRules`, `ScoreMapper`). Detection logic is stateless and thread-safe for concurrent execution.

### Actual Scoring Scale (Not a Percentage out of 100)

Scores are **raw additive integer weights** summed from matched heuristic rules, NOT a score out of 100:

- **Score mapping (`ScoreMapper`):**
  - `0 to 2` -> `LOW` ("Low Risk", "No significant threats detected by local rules")
  - `3 to 5` -> `MEDIUM` ("Medium Risk", "Suspicious Activity")
  - `6 and above` -> `HIGH` ("High Risk", "Potential Threat Detected")
  - Unverified / non-completed items (`FAILED`, `CANCELLED`, `TIMED_OUT`) -> `NOT_VERIFIED`

- **URL rules (`UrlRules`, maximum additive score = 18):**
  - Uses `http://` instead of `https://` (`+2`)
  - Host is an IPv4 or IPv6 literal (`+3`)
  - Contains `@` symbol (`+3`)
  - Multiple subdomains (4 or more dot-separated labels on non-IP host) (`+2`)
  - Hyphen in host domain (`+1`)
  - Contains suspicious keyword (`login`, `verify`, `secure`, `update`, `account`) (`+2`, counted once)
  - Uses known URL shortener host (`bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly`, `is.gd`, `buff.ly`) (`+2`)
  - URL length greater than 75 characters (`+1`)
  - Punycode domain containing `xn--` (`+3`)

- **Message rules (`MessageRules`, maximum additive score = 16):**
  - Urgency language (`urgent`, `immediately`, `last chance`, `expires`, `within 24 hours`, `within 24 hour`, `24 hours`) (`+2`, counted once)
  - Requests sensitive information (`password`, `otp`, `pin`, `card number`) (`+3`, counted once)
  - Prize, money, or gift offer (`prize`, `money`, `gift`) (`+2`, counted once)
  - Contains a link (`http://`, `https://`, `www.`) (`+1`)
  - Mentions blocked or suspended account (`+2`)
  - Contains an IP-based HTTP/HTTPS URL (`+3`)
  - Mild urgency account notification phrasing (`weekly account digest` or `notification settings` + `review`) (`+3`)

### Honest Detection Limitations

- **Heuristic indicators, not confirmed malice:** A `HIGH` score means multiple suspicious textual or structural patterns matched; it is not proof that a site is actively malicious. Conversely, `LOW` means no significant local rules matched; it never guarantees a URL or message is completely safe.
- **No external threat-intelligence feeds:** SIFT does not query Safe Browsing, VirusTotal, WHOIS, DNS records, TLS certificates, or live web pages.
- **False positives and false negatives:** Legitimate internal `http://` links or genuine IT emails containing words like `"password"` and `"urgent"` can trigger elevated scores (false positives). Newly registered HTTPS phishing domains without suspicious URL keywords can score `LOW` (false negatives).
- **Optional Gemini AI:** When invoked on demand via `explainWithAi(...)`, Gemini summarizes the submitted text and matched local rule indicators. It does not independently browse the URL or verify external reputation, and it never alters the rule-based risk level. (The standalone `HybridThreatAnalyzer` and `AiAnalyzer` classes exist in the service layer for programmatic use and tests, while the desktop UI uses `RuleBasedAnalyzer` plus optional on-demand explanations.)

## Concurrency Architecture

- **Default `BatchConfig`:**
  - `workerCount = Math.max(2, Math.min(8, Runtime.getRuntime().availableProcessors()))`
  - `queueCapacity = 256`
  - `perItemTimeoutMs = 10000` (10 seconds)
  - `cancelGraceMs = 500` (500 ms)
- **Bounded-queue backpressure (`AnalysisService`):** Uses a fixed `ThreadPoolExecutor` (`core = max = workerCount`, `LinkedBlockingQueue(queueCapacity)`, `AbortPolicy`) guarded by a shared `Semaphore(queueCapacity)`. Large batches block cleanly on admission instead of silently dropping or rejecting items. Effective max concurrency is `Math.min(workerCount, queueCapacity)`.
- **Strict permit accounting:** Each admitted slot acquires one permit and releases it strictly once upon non-submission, `RejectedExecutionException`, physical queue eviction (`executor.remove(task)`), `shutdownNow()` drain, or worker exit in `afterExecute()`. Calling `Future.cancel(true)` alone never releases a permit while a worker may still be running.
- **Timeout and cancellation semantics:** Per-item timeouts are armed inside `runSlot()` when worker execution begins (not while queued). On timeout, the watchdog calls `Future.cancel(true)` and finalizes the slot strictly once as `TIMED_OUT` / `NOT_VERIFIED` via atomic CAS (`slot.finalized`). Late worker completions cannot overwrite a finalized result. Uninterruptible tasks cannot be forcibly killed by Java; their terminal batch result is finalized after timeout or the cancellation grace window while their worker holds its admission permit until it exits `afterExecute()`.
- **Ordered callbacks without holding locks:** `BatchExecution.drainEvents()` uses a single-drainer trampoline over a `ConcurrentLinkedQueue` so `ProgressListener` callbacks always execute in monotonic order outside `queueLock`, preventing callback deadlocks and re-entrancy hazards. `RuntimeException` in listeners is logged safely; serious JVM `Error`s are recorded, trigger batch cancellation, never deadlock batch completion, and propagate to callers.
- **Controller and UI thread safety (`AnalysisController`, `MainView`):** Validation, CSV parsing, and batch coordination run on a dedicated daemon coordinator thread (`analysis-coordinator-1`), never on the JavaFX Application Thread. On-demand Gemini requests run on a separate bounded executor (`2` threads, queue capacity `32`, `AbortPolicy`). All UI callbacks are dispatched via `Platform::runLater`, and `MainView` uses O(1) incremental counters plus a 60 ms `Timeline` coalescer for batches larger than 20 items.

## In-Memory Session History

`ScanHistoryService` stores immutable `BatchSummary` snapshots in memory using a `ReentrantReadWriteLock` and a bounded `ArrayDeque` (default maximum: **50 batches**; oldest batch is evicted when full).

- History is **strictly in-memory and non-persistent**. All recorded batches and session counters clear automatically when SIFT closes.
- Cancellation before any batch items start does not record a zero-item ghost batch.

## Running Tests and Benchmarks

### Ordinary Test Suite

Benchmarks are tagged with `@Tag("benchmark")` and excluded from default Maven runs in `pom.xml`.

```bash
mvn clean test
```

Runs the full ordinary JUnit 5 test suite (**103 tests** covering input validation, CSV parsing, rule scoring, thread safety, concurrent `AnalysisService` edge cases, cancellation/timeout races, `ScanHistoryService`, `AnalysisController`, and `GeminiAiService`).

### Performance Benchmark Profile

```bash
mvn clean test -Pbenchmark
```

Runs the **6 benchmark tests** across two strictly separated suites and writes Markdown reports under `target/benchmark-reports/`:

1. **`target/benchmark-reports/rule-engine-benchmark.md`** (`RuleEngineBenchmarkTest`): Measures actual deterministic `RuleBasedAnalyzer` performance (no network, no AI, no disk I/O during timed trials) across required dataset sizes (`50`, `250`, `1,000`, `5,000`) and worker counts (`DirectSeq`, `1`, `2`, `4`, `8`), a bounded queue-capacity sweep (`16`, `64`, `256` at `N = 5,000`, `4` workers), and a separately labeled optional stress test (`N = 20,000`).
2. **`target/benchmark-reports/simulated-latency-benchmark.md`** (`SimulatedLatencyBenchmarkTest`): Explicitly labeled synthetic `Thread.sleep` experiments evaluating blocking-workload scaling (`N = 64`, `160`), per-item timeout latency (`100 ms`), and batch cancellation latency (interruptible eviction, uninterruptible `grace = 150 ms`, and `grace = 0 ms`). These measurements must never be presented as actual rule-engine performance.

Optional system properties:
- Rule-engine suite: `-Dbenchmark.rule.warmup=3 -Dbenchmark.rule.trials=7`
- Simulated suite: `-Dbenchmark.sim.warmup=1 -Dbenchmark.sim.trials=3 -Dbenchmark.sim.delayMs=2 -Dbenchmark.sim.timeoutMs=100 -Dbenchmark.sim.cancelGraceMs=150`
- Output directory: `-Dbenchmark.outputDir=target/benchmark-reports`

### Benchmark Methodology & Limitations

- Every compared mode receives equal unmeasured warm-up trials before timed execution, and measured trials run in rotated round-robin order so later modes do not systematically benefit from prior JIT compilation.
- Every benchmark trial verifies exact item-by-item result parity against the sequential baseline and asserts zero unexpected timeouts or cancellations.
- **Limitations:** No fixed warm-up count guarantees full HotSpot C1/C2 compilation; small batches (`N = 50`, `250`) run in low-millisecond ranges dominated by JIT and scheduling noise. On CPU-bound `RuleBasedAnalyzer` workloads, pool orchestration adds overhead at `1` worker compared to `DirectSeq`, and oversubscribing workers above host CPU cores (`8` workers on a `4`-core machine) degrades parallel efficiency due to context switching and contention. Simulated `Thread.sleep` waits depend on OS timer granularity and scheduler wake-up latency.

## Known Limitations

- **Runtime concurrency configuration is read-only in Settings:** `BatchConfig` parameters are displayed read-only while the application runs to keep worker pools, semaphore permits, and in-memory history snapshots lifecycle-safe without re-instantiating controllers mid-session.
- **In-memory history only:** Session history holds at most 50 batches and does not persist to disk or a database.
- **Uninterruptible blocking tasks:** Java cannot forcibly kill a worker thread that ignores interruption; SIFT safely finalizes the item's terminal result (`TIMED_OUT` or `CANCELLED`) while retaining the thread's admission permit until physical exit.
- **Local rule heuristics only:** No online reputation checks or live webpage inspection are performed.
- **Key persistence I/O:** Saving or clearing a Gemini API key in Settings writes `.env`, `../.env`, and `~/.threatscan_gemini_key` locally via `GeminiAiService.setApiKey(...)`.
- **Internal Gemini prompt wording:** `GeminiAiService.explainProblemAndSolution(...)` formats the prompt sent to Gemini with `ruleScore + "/10"`, whereas SIFT's actual additive score scale can exceed 10 (up to 18 for URLs and 16 for messages); this does not affect rule scoring, risk mapping, or UI score display.

## Project Responsibility Model (P1-P4)

The original four-role course architecture is preserved for academic traceability. All Sprint 2 engineering, concurrency, benchmarking, UI refinement, and verification work was completed by a single developer across these four module areas:

| Role | Responsibility Scope | Primary Packages / Files |
|---|---|---|
| **P1** | User Interface | `MainApp`, `com.threatscan.ui.*`, `src/main/resources/styles.css`, `src/main/resources/images/*` |
| **P2** | Core Architecture, Concurrency, Benchmarks & Optional AI | `com.threatscan.model.*`, `AnalysisService`, `ScanHistoryService`, `ProgressListener`, `AnalysisController`, `GeminiAiService`, `HybridThreatAnalyzer`, `AiAnalyzer`, `com.threatscan.benchmark.*`, `pom.xml` |
| **P3** | Input Validation, CSV Parsing & Error Handling | `InputValidator`, `CsvParserService`, `com.threatscan.exception.*` |
| **P4** | Detection Engine | `RuleBasedAnalyzer`, `UrlRules`, `MessageRules`, `ScoreMapper` |
