# SIFT — Smart Threat Analyzer

![SIFT Analyze screen](sift-app.png)

A JavaFX desktop application for analyzing suspicious URLs and text messages using rule-based detection, optional AI explanations, and concurrent batch processing.

## Team Contributions — Sprint 2

| Member | Role | Contributions |
|---|---|---|
| **Lina Amier** | P1 | Developed the JavaFX interface, seven application screens, navigation, visual components, SIFT branding, and UI integration. |
| **Ouissal Hadji** | P2 | Developed batch processing, concurrency, analysis orchestration, progress tracking, cancellation, and scan history. Also handled AI integration and performance benchmarking. |
| **Seine Soundous Chelihi** | P3 | Implemented input validation and CSV parsing, including malformed-input handling and related automated and integration tests. |
| **Cheima Redjaimi** | P4 | Developed the threat-detection engine, URL and message detection rules, risk-score mapping, and rule-based analysis. Also contributed to AI analysis and detection-engine testing. |

All team members contributed to Sprint 2 through their assigned responsibilities, testing, and integration work.

## Overview

SIFT helps users identify potentially suspicious URLs and messages. It supports individual analysis and CSV batch scanning, with progress tracking, cancellation, and result history.

## Main Features

- URL and message analysis using local detection rules.
- Risk classification: LOW, MEDIUM, and HIGH.
- Optional Groq AI explanations.
- CSV batch scanning.
- Concurrent processing and progress tracking.
- Scan cancellation.
- Live results, filtering, and search.
- In-memory scan history.
- JavaFX desktop interface.

## Technology Stack

- Java 17
- JavaFX 21.0.5
- Maven
- JUnit 5
- Groq API (optional)

## Application Screens

The application includes seven screens:

1. Home
2. Analyze
3. CSV Scan
4. Live Results
5. History
6. Settings
7. About

## Getting Started

### Requirements

- Java JDK 17
- Maven 3.9 or later

### Run the Application

Clone the repository:

```bash
git clone <repository-url>
cd SIFT-Sprint2
```

Compile the project:

```bash
mvn compile
```

Run the application:

```bash
mvn javafx:run
```

## CSV Input Format

SIFT supports CSV files containing an input type and its content.

Example:

```csv
type,input
URL,https://example.com
MESSAGE,Your account has been suspended. Click here.
```

The parser supports recognized column aliases and comma- or semicolon-separated files.

## Detection and AI

SIFT uses a local rule-based engine to analyze URLs and messages and calculate risk scores.

Risk levels:

- **LOW:** Score 0–2
- **MEDIUM:** Score 3–5
- **HIGH:** Score 6 or above

Groq AI is optional and provides additional explanations. It does not replace or override the local detection result.

## Testing

Run the automated test suite:

```bash
mvn clean test
```

**Latest verification:** 119 tests passed, with 0 failures, 0 errors, and 0 skipped.

Run the performance benchmarks:

```bash
mvn clean test -Pbenchmark
```

**Latest benchmark verification:** 6 tests passed.

## Limitations

- Detection relies on local heuristic rules, not a live external threat-intelligence database.
- A LOW-risk result does not guarantee that an input is safe.
- AI explanations require a valid Groq API key and an internet connection.
- Scan history is stored in memory and is cleared when the application closes.

## Project

**SIFT — Smart Threat Analyzer**

Developed as a collaborative university software engineering project.