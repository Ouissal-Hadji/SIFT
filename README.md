# threatscan
Multi-threaded desktop app (Java/JavaFX) that scans URLs and text messages for phishing and security threats, with real-time progress and risk levels.

Concurrency Programming mini-project, Université Constantine 2 (2026-2027) - **Sprint N°01**.

## Requirements (everyone installs the SAME versions)
- **JDK 21** (Temurin), **Maven 3.9+**, **Git**
- IDE: VS Code (Extension Pack for Java + Maven for Java) or IntelliJ IDEA

## Quick start
```bash
git clone https://github.com/Ouissal-Hadji/threatscan.git
cd threatscan
mvn compile
mvn javafx:run      # a small window "ThreatScan - environment OK" must appear
```

## Who owns what (ONE owner per file - only the owner edits it)
| Person | Role | Branch | Files |
|---|---|---|---|
| **P1** | UI | `feature/ui` | `MainApp`, `ui/*`, `resources/styles.css` |
| **P2** (leader) | Core, threads, integration | `feature/core` | `controller/AnalysisController`, `service/AnalysisService`, `model/*` (except ParseResult), `service/ThreatAnalyzer`, `service/ProgressListener`, `pom.xml`, `README.md` |
| **P3** | Input, CSV, errors | `feature/input` | `exception/InvalidInputException`, `exception/CsvFormatException`, `exception/AnalysisException` (already created, may extend), `model/ParseResult`, `service/InputValidator`, `service/CsvParserService`, optional `ApiAnalyzer`, `AiAnalyzer`, test CSV files |
| **P4** | Detection (rule-based) | `feature/detection` | `service/RuleBasedAnalyzer`, `UrlRules`, `MessageRules`, `ScoreMapper`, `RuleOutcome`, `UrlRulesTest`, `MessageRulesTest` |

## Frozen contracts (already in `main`, do NOT change without asking P2)
`InputType`, `RiskLevel`, `Status`, `ThreatItem`, `ScanResult`, `AnalysisException`, `ThreatAnalyzer`, `ProgressListener`.

Coming from P2 (code against these signatures from day 1):
```java
public class AnalysisController {                       // P1 calls it
    public AnalysisController(ProgressListener listener)
    public void analyzeSingle(String text, InputType type)
    public void analyzeCsv(File file)
    public void cancel()
    public void shutdown()
}
// P3
public class InputValidator   { public static void validate(String text, InputType type) throws InvalidInputException }
public class CsvParserService { public ParseResult parse(File file) throws CsvFormatException }
public class ParseResult      { public List<ThreatItem> getItems(); public List<String> getErrors() }
// P4
public class RuleBasedAnalyzer implements ThreatAnalyzer { public RuleBasedAnalyzer() }
public class UrlRules     { public static RuleOutcome evaluate(String url) throws AnalysisException }
public class MessageRules { public static RuleOutcome evaluate(String message) }
public class ScoreMapper  { public static RiskLevel map(int score) }
public record RuleOutcome(int score, List<String> reasons) {}
```
- All `ProgressListener` callbacks arrive on the **JavaFX thread** (P1 can update controls directly).
- `ThreatAnalyzer` implementations are called from several threads: keep them **stateless**.
- If a check fails, throw `AnalysisException` -> shown as **Not Verified**. Never show "Safe" when unsure.

## Golden rules
1. If an item cannot be verified (timeout, bad format, API error) -> **Not Verified**, never "Safe".
2. The app must **never crash** on bad input.
3. UI and detection logic stay in **separate classes**.

## Git workflow
1. **Never commit directly to `main`.** Work on your own branch:
   ```bash
   git checkout -b feature/ui        # (your branch name from the table)
   git push -u origin feature/ui
   ```
2. Small commits, clear messages: `ui: add results table`, `input: csv skips bad rows`.
3. Before pushing: `git pull --rebase origin main`, check that `mvn compile` passes, then `git push`.
4. Open a **Pull Request** to `main`; another teammate reviews. P2 merges in this order: P4 -> P3 -> P2 -> P1.
5. Only edit files you own. Do not reformat other people's files. Never commit API keys (use the `THREAT_API_KEY` environment variable).

## CSV format
```
type,content
URL,http://192.168.1.5/paypal-login
MESSAGE,"URGENT: your account is blocked, send your password now"
```