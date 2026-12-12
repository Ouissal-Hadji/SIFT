package com.threatscan.ui;

import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.GroqAiService;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Reusable details and evidence inspector showing rule-based classification, real score,
 * final outcome, matched indicators, and an optional on-demand Groq AI explanation section
 * with batch-scoped caching.
 */
public class ScanDetailsPane extends VBox {

    @FunctionalInterface
    public interface AiExplanationRequester {
        void requestExplanation(
                ThreatItem item,
                ScanResult result,
                Consumer<GroqAiService.DetailedAiResponse> callback
        );
    }

    private final VBox body = new VBox(11);
    private final BooleanSupplier aiConfiguredSupplier;
    private final AiExplanationRequester aiRequester;
    private final Runnable openSettingsAction;

    // Batch-scoped AI state: reset whenever a new batch begins so stale responses never leak
    private long batchGeneration = 0;
    private final Map<String, GroqAiService.DetailedAiResponse> aiCache = new HashMap<>();
    private final Set<String> aiPending = new HashSet<>();
    private final Set<String> aiUnavailable = new HashSet<>();

    private ThreatItem currentItem;
    private ScanResult currentResult;

    public ScanDetailsPane(
            BooleanSupplier aiConfiguredSupplier,
            AiExplanationRequester aiRequester,
            Runnable openSettingsAction
    ) {
        this.aiConfiguredSupplier = aiConfiguredSupplier;
        this.aiRequester = aiRequester;
        this.openSettingsAction = openSettingsAction;

        getStyleClass().add("surface-card");
        setSpacing(10);
        setPadding(new Insets(16, 20, 16, 20));
        setMaxHeight(Double.MAX_VALUE);

        Label heading = new Label("Scan Details");
        heading.getStyleClass().add("details-title");

        Label sub = new Label("Evidence and optional AI explanation");
        sub.getStyleClass().add("muted-text");

        VBox header = new VBox(3, heading, sub);

        body.setFillWidth(true);
        body.setMinWidth(0);
        ScrollPane scroll = new ScrollPane(body);
        scroll.setFitToWidth(true);
        scroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        scroll.setMaxHeight(Double.MAX_VALUE);
        scroll.getStyleClass().add("content-scroll");
        VBox.setVgrow(scroll, Priority.ALWAYS);

        getChildren().addAll(header, scroll);
        showEmptyState();
    }

    /** Clears batch-scoped AI caches when a new scan batch begins. */
    public void beginNewBatch() {
        batchGeneration++;
        aiCache.clear();
        aiPending.clear();
        aiUnavailable.clear();
    }

    /** Refreshes the currently displayed item (for example after Groq API key changes in Settings). */
    public void refresh() {
        if (currentItem == null) {
            showEmptyState();
        } else {
            showItem(currentItem, currentResult);
        }
    }

    public void showEmptyState() {
        currentItem = null;
        currentResult = null;
        body.getChildren().clear();

        VBox empty = new VBox(8);
        empty.setAlignment(Pos.CENTER_LEFT);
        empty.setPadding(new Insets(12, 0, 8, 0));

        Label msg = new Label("Select a result row to inspect its risk level, rule findings, and optional Groq AI explanation.");
        msg.getStyleClass().add("body-text");
        msg.setWrapText(true);

        empty.getChildren().add(msg);
        body.getChildren().add(empty);
    }

    public void showItem(ThreatItem item, ScanResult result) {
        if (item == null) {
            showEmptyState();
            return;
        }
        currentItem = item;
        currentResult = result;
        body.getChildren().clear();

        // 1. Input content header
        HBox metaRow = new HBox(8);
        metaRow.setAlignment(Pos.CENTER_LEFT);
        Label typePill = new Label(item.getType().name());
        typePill.getStyleClass().add("type-pill");
        Label idLabel = new Label("Item #" + item.getId());
        idLabel.getStyleClass().add("muted-text");
        metaRow.getChildren().addAll(typePill, idLabel);

        Label contentBox = new Label(item.getContent() == null || item.getContent().isBlank()
                ? "(empty input)"
                : item.getContent());
        contentBox.getStyleClass().add("detail-input-box");
        contentBox.setWrapText(true);
        contentBox.setMaxWidth(Double.MAX_VALUE);

        body.getChildren().addAll(metaRow, contentBox);

        // 2. Waiting / running state (never show completed result while running)
        if (result == null) {
            VBox loadingBox = new VBox(8);
            loadingBox.getStyleClass().addAll("result-card", "result-card-neutral");
            HBox row = new HBox(10);
            row.setAlignment(Pos.CENTER_LEFT);
            ProgressIndicator spinner = new ProgressIndicator();
            spinner.setPrefSize(18, 18);
            Label status = new Label("Analysis in progress...");
            status.getStyleClass().add("section-heading");
            row.getChildren().addAll(spinner, status);

            Label note = new Label("Wait for SIFT to finish checking this item before trusting it.");
            note.getStyleClass().add("body-text");
            note.setWrapText(true);
            loadingBox.getChildren().addAll(row, note);
            body.getChildren().add(loadingBox);
            return;
        }

        // 3. Summary risk banner
        RiskLevel risk = result.getRisk() == null ? RiskLevel.NOT_VERIFIED : result.getRisk();
        ScanOutcome outcome = result.getOutcome() == null ? ScanOutcome.FAILED : result.getOutcome();

        VBox summaryCard = new VBox(6);
        summaryCard.getStyleClass().addAll("result-card", SiftBadges.riskCardClass(risk));
        summaryCard.setPadding(new Insets(14, 18, 14, 18));

        HBox badgeRow = new HBox(8, SiftBadges.createRiskBadge(risk), SiftBadges.createOutcomeBadge(outcome));
        badgeRow.setAlignment(Pos.CENTER_LEFT);

        Label headline = new Label(SiftBadges.riskHeadline(result));
        headline.getStyleClass().add(headlineStyle(risk));
        headline.setWrapText(true);

        Label explanation = new Label(SiftBadges.riskSubheadline(result));
        explanation.getStyleClass().add("body-text");
        explanation.setWrapText(true);

        String scoreText = (risk == RiskLevel.NOT_VERIFIED)
                ? "Rule Score: Not applicable (unverified)"
                : "Rule Score: " + result.getScore() + "  (0-2 Low, 3-5 Medium, 6+ High)";
        Label scoreLabel = new Label(scoreText);
        scoreLabel.getStyleClass().add("muted-text");
        scoreLabel.setWrapText(true);

        summaryCard.getChildren().addAll(badgeRow, headline, explanation, scoreLabel);
        body.getChildren().add(summaryCard);

        // 4. Rule-based findings
        Label findingsHeading = new Label(
                outcome == ScanOutcome.COMPLETED
                        ? "Rule-Based Findings"
                        : "Status Details"
        );
        findingsHeading.getStyleClass().add("section-heading");
        body.getChildren().add(findingsHeading);

        List<String> ruleReasons = extractRuleReasons(result);
        if (!ruleReasons.isEmpty()) {
            VBox list = new VBox(6);
            for (String reason : ruleReasons) {
                Label r = new Label(reason);
                r.getStyleClass().add("reason-row");
                r.setWrapText(true);
                r.setMaxWidth(Double.MAX_VALUE);
                list.getChildren().add(r);
            }
            body.getChildren().add(list);
        } else if (result.getMessage() != null && !result.getMessage().isBlank()) {
            Label msg = new Label(result.getMessage());
            msg.getStyleClass().add("reason-row");
            msg.setWrapText(true);
            msg.setMaxWidth(Double.MAX_VALUE);
            body.getChildren().add(msg);
        } else {
            Label none = new Label("No suspicious rule indicators were triggered for this input.");
            none.getStyleClass().add("body-text");
            none.setWrapText(true);
            body.getChildren().add(none);
        }

        // 5. Optional Groq AI explanation section (restrained violet identity)
        body.getChildren().add(buildAiSection(item, result));
    }

    private VBox buildAiSection(ThreatItem item, ScanResult result) {
        VBox aiCard = new VBox(10);
        aiCard.getStyleClass().add("ai-card");

        HBox header = new HBox(8);
        header.setAlignment(Pos.CENTER_LEFT);
        Node aiIcon = SiftIcons.ai(16);
        aiIcon.getStyleClass().add("icon-ai");
        Label title = new Label("AI Analysis");
        title.getStyleClass().add("ai-title");
        title.setMinWidth(Region.USE_PREF_SIZE);
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Label providerPill = new Label("Groq");
        providerPill.getStyleClass().add("ai-badge");
        providerPill.setMinWidth(Region.USE_PREF_SIZE);
        header.getChildren().addAll(aiIcon, title, spacer, providerPill);

        aiCard.getChildren().add(header);

        if (result.getOutcome() != ScanOutcome.COMPLETED) {
            Label skip = new Label("AI explanation is available for completed rule-based results.");
            skip.getStyleClass().add("muted-text");
            skip.setWrapText(true);
            aiCard.getChildren().add(skip);
            return aiCard;
        }

        if (!aiConfiguredSupplier.getAsBoolean()) {
            Label info = new Label(
                    "Groq AI is optional and currently not configured. Add a Groq API key in Settings to request on-demand explanations."
            );
            info.getStyleClass().add("body-text");
            info.setWrapText(true);

            Button openSettings = new Button("Configure in Settings");
            openSettings.getStyleClass().addAll("btn-ai", "btn-compact");
            openSettings.setOnAction(e -> {
                if (openSettingsAction != null) {
                    openSettingsAction.run();
                }
            });
            aiCard.getChildren().addAll(info, openSettings);
            return aiCard;
        }

        String key = cacheKey(batchGeneration, item);
        if (aiCache.containsKey(key)) {
            GroqAiService.DetailedAiResponse resp = aiCache.get(key);
            Label detailHeading = new Label("AI EXPLANATION");
            detailHeading.getStyleClass().add("ai-subheading");
            Label detailBody = new Label(resp.problemDetails());
            detailBody.getStyleClass().add("ai-body");
            detailBody.setWrapText(true);

            Label solHeading = new Label("RECOMMENDED NEXT STEPS");
            solHeading.getStyleClass().add("ai-subheading");
            Label solBody = new Label(resp.proposedSolution());
            solBody.getStyleClass().add("ai-body");
            solBody.setWrapText(true);

            Label disclaimer = new Label(
                    "Generated on demand by Groq AI from local rule findings. Does not change the rule-based risk level or query external threat feeds."
            );
            disclaimer.getStyleClass().add("muted-text");
            disclaimer.setWrapText(true);

            aiCard.getChildren().addAll(detailHeading, detailBody, solHeading, solBody, disclaimer);
        } else if (aiPending.contains(key)) {
            HBox loading = new HBox(10);
            loading.setAlignment(Pos.CENTER_LEFT);
            ProgressIndicator spinner = new ProgressIndicator();
            spinner.setPrefSize(18, 18);
            Label waiting = new Label("Requesting explanation from Groq AI...");
            waiting.getStyleClass().add("ai-body");
            loading.getChildren().addAll(spinner, waiting);
            aiCard.getChildren().add(loading);
        } else {
            if (aiUnavailable.contains(key)) {
                Label error = new Label(
                        "Groq AI could not return an explanation right now. Check your network connection or API key in Settings."
                );
                error.getStyleClass().add("notice-warning");
                error.setWrapText(true);
                aiCard.getChildren().add(error);
            } else {
                Label prompt = new Label(
                        "Request an optional plain-language explanation and remediation tips based on these rule findings."
                );
                prompt.getStyleClass().add("body-text");
                prompt.setWrapText(true);
                aiCard.getChildren().add(prompt);
            }

            Button requestBtn = new Button(
                    aiUnavailable.contains(key) ? "Retry Groq AI Explanation" : "Explain with Groq AI"
            );
            requestBtn.setGraphic(SiftIcons.ai(15));
            requestBtn.getStyleClass().addAll("btn-ai", "btn-compact");
            requestBtn.setOnAction(e -> triggerAiRequest(item, result));
            aiCard.getChildren().add(requestBtn);
        }

        return aiCard;
    }

    private void triggerAiRequest(ThreatItem item, ScanResult result) {
        final long requestGen = this.batchGeneration;
        final String key = cacheKey(requestGen, item);
        aiUnavailable.remove(key);
        aiPending.add(key);
        showItem(item, result);

        aiRequester.requestExplanation(item, result, resp -> {
            if (requestGen != this.batchGeneration) {
                return; // Discard late callback from a previous batch
            }
            aiPending.remove(key);
            if (resp != null) {
                aiCache.put(key, resp);
            } else {
                aiUnavailable.add(key);
            }
            if (currentItem != null && cacheKey(requestGen, currentItem).equals(key)) {
                showItem(currentItem, currentResult);
            }
        });
    }

    private static String cacheKey(long generation, ThreatItem item) {
        String content = item.getContent() == null ? "" : item.getContent();
        return generation + ":" + item.getId() + ":" + item.getType().name() + ":" + content.hashCode();
    }

    public static List<String> extractRuleReasons(ScanResult result) {
        List<String> out = new ArrayList<>();
        if (result != null && result.getReasons() != null) {
            for (String r : result.getReasons()) {
                if (r != null && !r.isBlank() && !r.startsWith("AI Assessment")) {
                    out.add(r);
                }
            }
        }
        return out;
    }

    private static String headlineStyle(RiskLevel risk) {
        return switch (risk) {
            case LOW -> "result-headline-low";
            case MEDIUM -> "result-headline-medium";
            case HIGH -> "result-headline-high";
            case NOT_VERIFIED -> "result-headline-neutral";
        };
    }
}
