# ThreatScan – Sprint N°01

Concurrency Programming mini-project 2026-2027 – Université Abdelhamid Mehri – Constantine 2

## Team information

| Member | Student group | Role |
|---|---|---|
| Lina Amier | Group 1 | **P1 – User interface.** Builds the JavaFX screens: main window, input panel (text area, type selector, Analyze / Import CSV / Clear / Cancel buttons), results table with colored risk badges and status, progress bar and details panel (`MainApp`, `ui/*`, `styles.css`). |
| Ouissal Hadji | Group 5 | **P2 – Core architecture, integration and AI bonus.** Defines the shared model and interfaces, writes the sequential analysis engine (`AnalysisService`) and the `AnalysisController` that connects the interface to the backend, sets up the project (`pom.xml`, repository) and integrates the work of the team. Also implemented the optional Gemini AI explanation (`GeminiAiService`, `HybridThreatAnalyzer`, `AiAnalyzer`). |
| Chelihi Serine Soundous | Group 5 | **P3 – Input validation, CSV parsing and error handling.** Validates typed input (empty, too long, malformed URL) and reads CSV files (headers, delimiters, invalid rows) so that bad data never crashes the application (`InputValidator`, `CsvParserService`, exceptions). |
| Redjaimi Cheima | Group 5 | **P4 – Detection engine.** Writes the rule-based detection: URL rules, message rules and the score-to-risk mapping (`RuleBasedAnalyzer`, `UrlRules`, `MessageRules`, `ScoreMapper`) with their tests. |

## GUI framework used

JavaFX 21

## Detection option selected

**Option A – Rule-Based Detection** (local Java rules for URLs and messages; the cumulative score is mapped to Low, Medium or High; anything that cannot be verified is reported as Not Verified).

**Bonus (optional) – AI integration.** A secondary Gemini AI explanation can be requested on demand for a result. It never changes the rule-based risk level, and it fails gracefully (no API key, no network, timeout, invalid response): the application works completely without it.

## How to run

Requirements: JDK 21 and Maven 3.9+ (JavaFX is downloaded automatically by Maven).

```
mvn compile
mvn javafx:run
```