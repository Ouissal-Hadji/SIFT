package com.threatscan.ui;

import com.threatscan.model.BatchSummary;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.GeminiAiService;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ContentDisplay;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.ScrollPane;
import javafx.scene.image.ImageView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * Primary SIFT analysis screen modeled directly on the approved visual reference:
 * open hero header with SIFT mascot, multi-mode input card, luminous rule-based Analysis Result
 * card on the left, and Risk Levels + optional Gemini AI Analysis + real Recent Scans on the right.
 */
public class AnalyzeView extends ScrollPane {

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final InputPanel inputPanel;
    private final BooleanSupplier aiConfiguredSupplier;
    private final ScanDetailsPane.AiExplanationRequester aiRequester;
    private final Runnable onOpenLiveResults;
    private final Runnable onOpenHistory;
    private final Consumer<BatchSummary> onInspectBatch;
    private final Runnable onOpenSettings;

    private final VBox resultArea = new VBox(12);
    private final VBox aiSlot = new VBox();
    private final VBox recentList = new VBox(8);

    // Inline result & batch-scoped AI state
    private long batchGeneration = 0;
    private boolean currentBatchIsMultiItem;
    private int currentBatchTotal;
    private ThreatItem currentSingleItem;
    private ScanResult currentSingleResult;
    private BatchSummary currentMultiSummary;

    private final Map<String, GeminiAiService.DetailedAiResponse> aiCache = new HashMap<>();
    private final Set<String> aiPending = new HashSet<>();
    private final Set<String> aiUnavailable = new HashSet<>();

    public AnalyzeView(
            InputPanel inputPanel,
            BooleanSupplier aiConfiguredSupplier,
            ScanDetailsPane.AiExplanationRequester aiRequester,
            Runnable onOpenLiveResults,
            Runnable onOpenHistory,
            Consumer<BatchSummary> onInspectBatch,
            Runnable onOpenSettings
    ) {
        this.inputPanel = inputPanel;
        this.aiConfiguredSupplier = aiConfiguredSupplier;
        this.aiRequester = aiRequester;
        this.onOpenLiveResults = onOpenLiveResults;
        this.onOpenHistory = onOpenHistory;
        this.onInspectBatch = onInspectBatch;
        this.onOpenSettings = onOpenSettings;

        getStyleClass().add("main-scroll");
        setFitToWidth(true);

        VBox container = new VBox(14);
        container.getStyleClass().add("page-container");
        container.setMaxWidth(1160);

        container.getChildren().addAll(
                buildHeroHeader(),
                buildTwoColumnBody()
        );

        VBox wrapper = new VBox(container);
        wrapper.setAlignment(Pos.TOP_CENTER);
        wrapper.setStyle("-fx-background-color: transparent;");
        setContent(wrapper);

        showInitialHintCard();
        renderRightAiCard();
        refreshRecentScans(List.of());
    }

    private HBox buildHeroHeader() {
        HBox row = new HBox(16);
        row.setAlignment(Pos.CENTER_LEFT);

        VBox titles = new VBox(4);
        HBox.setHgrow(titles, Priority.ALWAYS);

        HBox headlineRow = new HBox(0);
        headlineRow.setAlignment(Pos.BASELINE_LEFT);

        Label part1 = new Label("Analyze ");
        part1.getStyleClass().add("hero-title");

        Label part2 = new Label("Anything");
        part2.getStyleClass().add("hero-accent");

        headlineRow.getChildren().addAll(part1, part2);

        Label subtitle = new Label("Check a URL, paste a message, or upload a CSV file.");
        subtitle.getStyleClass().add("page-subtitle");

        titles.getChildren().addAll(headlineRow, subtitle);

        // Compact mascot cluster perched naturally above the right column like the reference
        ImageView mascot = SiftAssets.createMascotView(96);
        Label bubble = new Label("Let's keep you safe!");
        bubble.getStyleClass().add("mascot-bubble");
        bubble.setMinWidth(Region.USE_PREF_SIZE);

        HBox mascotCluster = new HBox(8, mascot, bubble);
        mascotCluster.setAlignment(Pos.CENTER_RIGHT);

        row.getChildren().addAll(titles, mascotCluster);
        return row;
    }

    private HBox buildTwoColumnBody() {
        HBox body = new HBox(18);
        body.setAlignment(Pos.TOP_LEFT);

        VBox leftCol = new VBox(14);
        leftCol.setMinWidth(0);
        HBox.setHgrow(leftCol, Priority.ALWAYS);
        leftCol.getChildren().addAll(inputPanel, resultArea);

        VBox rightCol = new VBox(14);
        rightCol.setMinWidth(264);
        rightCol.setPrefWidth(318);
        rightCol.setMaxWidth(342);
        rightCol.getChildren().addAll(
                createRiskLegendCard(),
                aiSlot,
                buildRecentScansCard()
        );

        body.getChildren().addAll(leftCol, rightCol);
        return body;
    }

    static VBox createRiskLegendCard() {
        VBox card = new VBox(8);
        card.getStyleClass().add("surface-card");

        Label title = new Label("Risk Levels");
        title.getStyleClass().add("card-title");

        card.getChildren().addAll(
                title,
                buildLegendRow(RiskLevel.LOW, "Low Risk", "No threats found", "legend-low", "legend-title-low"),
                buildLegendRow(RiskLevel.MEDIUM, "Medium Risk", "Proceed with caution", "legend-medium", "legend-title-medium"),
                buildLegendRow(RiskLevel.HIGH, "High Risk", "Potential threat", "legend-high", "legend-title-high"),
                buildLegendRow(RiskLevel.NOT_VERIFIED, "Not Verified", "Failed or stopped", "legend-neutral", "legend-title-neutral")
        );
        return card;
    }

    private static HBox buildLegendRow(
            RiskLevel risk, String title, String caption, String rowClass, String titleClass
    ) {
        HBox row = new HBox(10);
        row.getStyleClass().addAll("legend-row", rowClass);
        row.setAlignment(Pos.CENTER_LEFT);

        Node icon = SiftBadges.createRiskIcon(risk, 17);

        Label t = new Label(title);
        t.getStyleClass().add(titleClass);
        t.setMinWidth(Region.USE_PREF_SIZE);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        Label c = new Label(caption);
        c.getStyleClass().add("muted-text");
        c.setMinWidth(Region.USE_PREF_SIZE);

        row.getChildren().addAll(icon, t, spacer, c);
        return row;
    }

    private VBox buildRecentScansCard() {
        VBox card = new VBox(10);
        card.getStyleClass().add("surface-card");

        HBox header = new HBox(8);
        header.setAlignment(Pos.CENTER_LEFT);

        Node clock = SiftIcons.clock(16);
        clock.getStyleClass().add("icon-cyan");

        Label title = new Label("Recent Scans");
        title.getStyleClass().add("card-title");
        title.setMinWidth(Region.USE_PREF_SIZE);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        Button viewAll = new Button("View All");
        viewAll.setGraphic(SiftIcons.arrowRight(13));
        viewAll.setContentDisplay(ContentDisplay.RIGHT);
        viewAll.getStyleClass().add("btn-link");
        viewAll.setMinWidth(Region.USE_PREF_SIZE);
        viewAll.setOnAction(e -> {
            if (onOpenHistory != null) {
                onOpenHistory.run();
            }
        });

        header.getChildren().addAll(clock, title, spacer, viewAll);
        card.getChildren().addAll(header, recentList);
        return card;
    }

    // ---------------------------------------------------------------- Lifecycle updates

    public void setMode(InputPanel.Mode mode) {
        inputPanel.setMode(mode);
    }

    public void onBatchStarted(List<ThreatItem> items) {
        batchGeneration++;
        aiCache.clear();
        aiPending.clear();
        aiUnavailable.clear();

        currentBatchTotal = items == null ? 0 : items.size();
        currentBatchIsMultiItem = currentBatchTotal > 1;
        currentSingleItem = (items != null && items.size() == 1) ? items.get(0) : null;
        currentSingleResult = null;
        currentMultiSummary = null;

        if (currentBatchIsMultiItem) {
            showBatchProgressCard(0, currentBatchTotal);
        } else {
            showSingleLoadingCard(currentSingleItem);
        }
        renderRightAiCard();
    }

    public void onItemCompleted(ScanResult result) {
        if (!currentBatchIsMultiItem && result != null && result.getItem() != null) {
            currentSingleItem = result.getItem();
            currentSingleResult = result;
            renderSingleResult(currentSingleItem, currentSingleResult);
            renderRightAiCard();
        }
    }

    public void onProgress(int done, int total) {
        if (currentBatchIsMultiItem) {
            showBatchProgressCard(done, total);
        }
    }

    public void onBatchFinished(BatchSummary summary) {
        if (summary == null || summary.totalItems() == 0) {
            if (summary != null && summary.batchCancelled()) {
                showCancelledBeforeStartCard();
                renderRightAiCard();
            }
            return;
        }
        if (summary.totalItems() == 1 && !summary.results().isEmpty()) {
            ScanResult only = summary.results().get(0);
            currentBatchIsMultiItem = false;
            currentSingleItem = only.getItem();
            currentSingleResult = only;
            renderSingleResult(currentSingleItem, currentSingleResult);
            renderRightAiCard();
        } else {
            currentBatchIsMultiItem = true;
            currentMultiSummary = summary;
            renderMultiBatchSummaryCard(summary);
            renderRightAiCard();
        }
    }

    public void onError(String message) {
        if (currentSingleResult == null && currentMultiSummary == null) {
            showInitialHintCard();
            renderRightAiCard();
        }
    }

    public void refreshAiState() {
        renderRightAiCard();
    }

    public void refreshRecentScans(List<BatchSummary> chronologicalHistory) {
        recentList.getChildren().clear();
        if (chronologicalHistory == null || chronologicalHistory.isEmpty()) {
            Label empty = new Label("No scans recorded in this session yet. Completed checks will appear here.");
            empty.getStyleClass().add("muted-text");
            empty.setWrapText(true);
            recentList.getChildren().add(empty);
            return;
        }

        int shown = 0;
        for (int i = chronologicalHistory.size() - 1; i >= 0 && shown < 4; i--, shown++) {
            BatchSummary summary = chronologicalHistory.get(i);
            recentList.getChildren().add(buildRecentMiniRow(summary));
        }
    }

    private Button buildRecentMiniRow(BatchSummary summary) {
        HBox content = new HBox(8);
        content.setAlignment(Pos.CENTER_LEFT);
        content.setMaxWidth(Double.MAX_VALUE);

        RiskLevel leadRisk = HomeView.summarizeLeadRisk(summary);
        Node icon = SiftBadges.createRiskIcon(leadRisk, 15);

        VBox text = new VBox(2);
        text.setMinWidth(0);
        HBox.setHgrow(text, Priority.ALWAYS);

        Label title = new Label(HomeView.describeBatchTitle(summary));
        title.getStyleClass().add("section-heading");
        title.setMinWidth(0);
        title.setMaxWidth(Double.MAX_VALUE);

        Label time = new Label(TIME_FMT.format(summary.finishedAt()));
        time.getStyleClass().add("muted-text");

        text.getChildren().addAll(title, time);

        Label pill = new Label(compactRiskLabel(leadRisk, summary.batchCancelled()));
        pill.getStyleClass().addAll("outcome-badge", compactRiskPillClass(leadRisk, summary.batchCancelled()));
        pill.setMinWidth(Region.USE_PREF_SIZE);

        content.getChildren().addAll(icon, text, pill);

        Button btn = new Button();
        btn.setGraphic(content);
        btn.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        btn.setMaxWidth(Double.MAX_VALUE);
        btn.getStyleClass().add("recent-item-row");
        btn.setOnAction(e -> {
            if (onInspectBatch != null) {
                onInspectBatch.accept(summary);
            }
        });
        return btn;
    }

    static String compactRiskLabel(RiskLevel risk, boolean cancelled) {
        if (cancelled) {
            return "Cancelled";
        }
        return switch (risk) {
            case LOW -> "Low";
            case MEDIUM -> "Medium";
            case HIGH -> "High";
            case NOT_VERIFIED -> "Unverified";
        };
    }

    static String compactRiskPillClass(RiskLevel risk, boolean cancelled) {
        if (cancelled) {
            return "outcome-cancelled";
        }
        return switch (risk) {
            case LOW -> "outcome-completed";
            case MEDIUM -> "outcome-medium";
            case HIGH -> "outcome-failed";
            case NOT_VERIFIED -> "outcome-neutral";
        };
    }

    // ---------------------------------------------------------------- Left column: Result Card

    private void showInitialHintCard() {
        resultArea.getChildren().clear();

        VBox card = new VBox(8);
        card.getStyleClass().add("surface-card");

        HBox titleRow = new HBox(8);
        titleRow.setAlignment(Pos.CENTER_LEFT);
        Node shield = SiftIcons.shieldCheck(17);
        shield.getStyleClass().add("icon-cyan");
        Label title = new Label("Analysis Result");
        title.getStyleClass().add("card-title");
        titleRow.getChildren().addAll(shield, title);

        Label copy = new Label(
                "Submit a URL, paste a message, or upload a CSV file above to start. "
                        + "SIFT displays the local rule classification, exact score, outcome, and every matched indicator here."
        );
        copy.getStyleClass().add("body-text");
        copy.setWrapText(true);

        card.getChildren().addAll(titleRow, copy);
        resultArea.getChildren().add(card);
    }

    private void showSingleLoadingCard(ThreatItem item) {
        resultArea.getChildren().clear();

        VBox card = new VBox(10);
        card.getStyleClass().addAll("result-card", "result-card-neutral");

        HBox row = new HBox(10);
        row.setAlignment(Pos.CENTER_LEFT);
        ProgressIndicator spinner = new ProgressIndicator();
        spinner.setPrefSize(20, 20);
        Label heading = new Label("Analyzing input...");
        heading.getStyleClass().add("card-title");
        row.getChildren().addAll(spinner, heading);

        String preview = item == null ? "Checking submitted input." : item.getContent();
        Label previewLbl = new Label(preview);
        previewLbl.getStyleClass().add("detail-input-box");
        previewLbl.setWrapText(true);
        previewLbl.setMaxWidth(Double.MAX_VALUE);

        Label note = new Label("Wait for SIFT to finish rule-based verification.");
        note.getStyleClass().add("muted-text");

        card.getChildren().addAll(row, previewLbl, note);
        resultArea.getChildren().add(card);
    }

    private void showCancelledBeforeStartCard() {
        resultArea.getChildren().clear();

        VBox card = new VBox(8);
        card.getStyleClass().addAll("result-card", "result-card-neutral");

        HBox header = new HBox(8, SiftBadges.createOutcomeBadge(ScanOutcome.CANCELLED));
        header.setAlignment(Pos.CENTER_LEFT);

        Label title = new Label("Scan Cancelled");
        title.getStyleClass().add("result-headline-neutral");

        Label copy = new Label("The scan was cancelled before processing started.");
        copy.getStyleClass().add("body-text");

        card.getChildren().addAll(header, title, copy);
        resultArea.getChildren().add(card);
    }

    private void renderSingleResult(ThreatItem item, ScanResult result) {
        resultArea.getChildren().clear();

        RiskLevel risk = result.getRisk() == null ? RiskLevel.NOT_VERIFIED : result.getRisk();
        ScanOutcome outcome = result.getOutcome() == null ? ScanOutcome.FAILED : result.getOutcome();

        VBox card = new VBox(14);
        card.getStyleClass().addAll("result-card", SiftBadges.riskCardClass(risk));

        // Top row matching reference header
        HBox topRow = new HBox(8);
        topRow.setAlignment(Pos.CENTER_LEFT);
        Node smallIcon = SiftBadges.createRiskIcon(risk, 17);
        Label sectionLabel = new Label("Analysis Result");
        sectionLabel.getStyleClass().add("card-title");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Label engineBadge = new Label("Local Rule Engine");
        engineBadge.getStyleClass().add("type-pill");
        engineBadge.setMinWidth(Region.USE_PREF_SIZE);
        topRow.getChildren().addAll(smallIcon, sectionLabel, spacer, engineBadge);

        // Split body with vertical hairline divider matching reference composition
        HBox splitRow = new HBox(18);
        splitRow.setAlignment(Pos.CENTER_LEFT);

        HBox leftHeadline = new HBox(14);
        leftHeadline.setAlignment(Pos.CENTER_LEFT);
        leftHeadline.setMinWidth(0);
        HBox.setHgrow(leftHeadline, Priority.ALWAYS);

        Node heroIcon = SiftBadges.createRiskIcon(risk, 42);

        VBox headlineStack = new VBox(4);
        headlineStack.setMinWidth(0);
        HBox.setHgrow(headlineStack, Priority.ALWAYS);

        Label headline = new Label(SiftBadges.riskHeadline(result));
        headline.getStyleClass().add(headlineStyle(risk));
        headline.setWrapText(true);

        Label sub = new Label(SiftBadges.riskSubheadline(result));
        sub.getStyleClass().add("body-text");
        sub.setWrapText(true);

        Button viewDetails = new Button("View Details");
        viewDetails.setGraphic(SiftIcons.arrowRight(13));
        viewDetails.setContentDisplay(ContentDisplay.RIGHT);
        viewDetails.getStyleClass().add("btn-link");
        viewDetails.setPadding(new Insets(4, 0, 0, 0));
        viewDetails.setMinWidth(Region.USE_PREF_SIZE);
        viewDetails.setOnAction(e -> {
            if (onOpenLiveResults != null) {
                onOpenLiveResults.run();
            }
        });

        headlineStack.getChildren().addAll(headline, sub, viewDetails);
        leftHeadline.getChildren().addAll(heroIcon, headlineStack);

        Region vDivider = new Region();
        vDivider.getStyleClass().add("result-divider-vertical");
        vDivider.setMinHeight(78);

        VBox metaCol = new VBox(8);
        metaCol.setMinWidth(196);
        metaCol.setAlignment(Pos.CENTER_LEFT);
        metaCol.getChildren().addAll(
                createMetaRow("Risk Level", SiftBadges.createRiskBadge(risk)),
                createMetaRow("Outcome", createOutcomeValueLabel(outcome)),
                createMetaRow("Rule Score", createScoreLabel(risk, result.getScore()))
        );

        splitRow.getChildren().addAll(leftHeadline, vDivider, metaCol);
        card.getChildren().addAll(topRow, splitRow);

        // Matched rule indicators right underneath when present
        List<String> reasons = ScanDetailsPane.extractRuleReasons(result);
        if (!reasons.isEmpty()) {
            VBox findingsBox = new VBox(6);
            Label findingsTitle = new Label("Matched Rule Indicators (" + reasons.size() + ")");
            findingsTitle.getStyleClass().add("section-heading");
            findingsBox.getChildren().add(findingsTitle);

            int maxShown = Math.min(4, reasons.size());
            for (int i = 0; i < maxShown; i++) {
                Label row = new Label(reasons.get(i));
                row.getStyleClass().add("reason-row");
                row.setWrapText(true);
                row.setMaxWidth(Double.MAX_VALUE);
                findingsBox.getChildren().add(row);
            }
            if (reasons.size() > maxShown) {
                Label more = new Label("+" + (reasons.size() - maxShown) + " additional indicators in Live Results.");
                more.getStyleClass().add("muted-text");
                findingsBox.getChildren().add(more);
            }
            card.getChildren().add(findingsBox);
        } else if (result.getMessage() != null && !result.getMessage().isBlank()) {
            Label msg = new Label(result.getMessage());
            msg.getStyleClass().add("reason-row");
            msg.setWrapText(true);
            msg.setMaxWidth(Double.MAX_VALUE);
            card.getChildren().add(msg);
        }

        resultArea.getChildren().add(card);
    }

    private HBox createMetaRow(String label, Node valueNode) {
        HBox row = new HBox(10);
        row.setAlignment(Pos.CENTER_LEFT);
        Label k = new Label(label);
        k.getStyleClass().add("muted-text");
        k.setMinWidth(74);
        row.getChildren().addAll(k, valueNode);
        return row;
    }

    private Label createOutcomeValueLabel(ScanOutcome outcome) {
        Label lbl = new Label(outcome == null ? "UNKNOWN" : outcome.name().replace('_', ' '));
        lbl.getStyleClass().add("section-heading");
        lbl.setMinWidth(Region.USE_PREF_SIZE);
        return lbl;
    }

    private Label createScoreLabel(RiskLevel risk, int score) {
        Label lbl = new Label(risk == RiskLevel.NOT_VERIFIED ? "N/A" : String.valueOf(score));
        lbl.getStyleClass().add("section-heading");
        lbl.setMinWidth(Region.USE_PREF_SIZE);
        return lbl;
    }

    // ---------------------------------------------------------------- Right column: AI Analysis Card

    private void renderRightAiCard() {
        aiSlot.getChildren().clear();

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
        Label pill = new Label("Gemini");
        pill.getStyleClass().add("ai-badge");
        pill.setMinWidth(Region.USE_PREF_SIZE);
        header.getChildren().addAll(aiIcon, title, spacer, pill);
        aiCard.getChildren().add(header);

        boolean configured = aiConfiguredSupplier.getAsBoolean();

        if (!configured) {
            Label info = new Label(
                    "Gemini AI is optional and not configured yet. Add an API key in Settings for on-demand threat explanations."
            );
            info.getStyleClass().add("body-text");
            info.setWrapText(true);

            HBox footer = new HBox();
            footer.setAlignment(Pos.CENTER_RIGHT);
            Button settingsBtn = new Button("Configure in Settings");
            settingsBtn.getStyleClass().addAll("btn-ai", "btn-compact");
            settingsBtn.setMinWidth(Region.USE_PREF_SIZE);
            settingsBtn.setOnAction(e -> {
                if (onOpenSettings != null) {
                    onOpenSettings.run();
                }
            });
            footer.getChildren().add(settingsBtn);

            aiCard.getChildren().addAll(info, footer);
            aiSlot.getChildren().add(aiCard);
            return;
        }

        if (currentBatchIsMultiItem) {
            Label info = new Label(
                    "Select any row in Live Results or CSV Scan to request an on-demand Gemini AI explanation for that item."
            );
            info.getStyleClass().add("body-text");
            info.setWrapText(true);

            HBox footer = new HBox();
            footer.setAlignment(Pos.CENTER_RIGHT);
            Button liveBtn = new Button("Open Live Results");
            liveBtn.setGraphic(SiftIcons.arrowRight(13));
            liveBtn.setContentDisplay(ContentDisplay.RIGHT);
            liveBtn.getStyleClass().addAll("btn-ai", "btn-compact");
            liveBtn.setMinWidth(Region.USE_PREF_SIZE);
            liveBtn.setOnAction(e -> {
                if (onOpenLiveResults != null) {
                    onOpenLiveResults.run();
                }
            });
            footer.getChildren().add(liveBtn);

            aiCard.getChildren().addAll(info, footer);
            aiSlot.getChildren().add(aiCard);
            return;
        }

        if (currentSingleItem == null || currentSingleResult == null) {
            Label idle = new Label(
                    "Gemini AI is ready for on-demand explanations. Run a URL or message check to explain matched local findings."
            );
            idle.getStyleClass().add("body-text");
            idle.setWrapText(true);
            aiCard.getChildren().add(idle);
            aiSlot.getChildren().add(aiCard);
            return;
        }

        if (currentSingleResult.getOutcome() != ScanOutcome.COMPLETED) {
            Label skip = new Label("AI explanation is available only for completed rule-based results.");
            skip.getStyleClass().add("muted-text");
            skip.setWrapText(true);
            aiCard.getChildren().add(skip);
            aiSlot.getChildren().add(aiCard);
            return;
        }

        String key = cacheKey(batchGeneration, currentSingleItem);
        if (aiCache.containsKey(key)) {
            GeminiAiService.DetailedAiResponse resp = aiCache.get(key);

            Label pHeading = new Label("AI EXPLANATION");
            pHeading.getStyleClass().add("ai-subheading");
            Label pBody = new Label(resp.problemDetails());
            pBody.getStyleClass().add("ai-body");
            pBody.setWrapText(true);

            Label sHeading = new Label("RECOMMENDED NEXT STEPS");
            sHeading.getStyleClass().add("ai-subheading");
            Label sBody = new Label(resp.proposedSolution());
            sBody.getStyleClass().add("ai-body");
            sBody.setWrapText(true);

            Label disclaimer = new Label(
                    "Generated on demand by Gemini from local rule findings. Does not change the rule risk level."
            );
            disclaimer.getStyleClass().add("muted-text");
            disclaimer.setWrapText(true);

            aiCard.getChildren().addAll(pHeading, pBody, sHeading, sBody, disclaimer);
        } else if (aiPending.contains(key)) {
            HBox loading = new HBox(10);
            loading.setAlignment(Pos.CENTER_LEFT);
            ProgressIndicator spinner = new ProgressIndicator();
            spinner.setPrefSize(18, 18);
            Label waiting = new Label("Requesting Gemini AI explanation...");
            waiting.getStyleClass().add("ai-body");
            waiting.setWrapText(true);
            loading.getChildren().addAll(spinner, waiting);
            aiCard.getChildren().add(loading);
        } else {
            if (aiUnavailable.contains(key)) {
                Label err = new Label(
                        "Gemini AI could not respond right now. Check your network connection or API key in Settings."
                );
                err.getStyleClass().add("notice-warning");
                err.setWrapText(true);
                aiCard.getChildren().add(err);
            } else {
                Label prompt = new Label(
                        "Request a plain-language breakdown and next steps based on these local rule findings."
                );
                prompt.getStyleClass().add("body-text");
                prompt.setWrapText(true);
                aiCard.getChildren().add(prompt);
            }

            HBox footer = new HBox();
            footer.setAlignment(Pos.CENTER_RIGHT);
            Button explainBtn = new Button(
                    aiUnavailable.contains(key) ? "Retry Gemini AI" : "Explain with Gemini AI"
            );
            explainBtn.setGraphic(SiftIcons.arrowRight(13));
            explainBtn.setContentDisplay(ContentDisplay.RIGHT);
            explainBtn.getStyleClass().addAll("btn-ai", "btn-compact");
            explainBtn.setMinWidth(Region.USE_PREF_SIZE);
            explainBtn.setOnAction(e -> triggerInlineAi(currentSingleItem, currentSingleResult));
            footer.getChildren().add(explainBtn);

            aiCard.getChildren().add(footer);
        }

        aiSlot.getChildren().add(aiCard);
    }

    private void triggerInlineAi(ThreatItem item, ScanResult result) {
        final long gen = this.batchGeneration;
        final String key = cacheKey(gen, item);
        aiUnavailable.remove(key);
        aiPending.add(key);
        renderRightAiCard();

        aiRequester.requestExplanation(item, result, resp -> {
            if (gen != this.batchGeneration) {
                return;
            }
            aiPending.remove(key);
            if (resp != null) {
                aiCache.put(key, resp);
            } else {
                aiUnavailable.add(key);
            }
            if (currentSingleItem != null && cacheKey(gen, currentSingleItem).equals(key)) {
                renderRightAiCard();
            }
        });
    }

    private void showBatchProgressCard(int done, int total) {
        resultArea.getChildren().clear();

        VBox card = new VBox(10);
        card.getStyleClass().add("surface-card");

        HBox top = new HBox(10);
        top.setAlignment(Pos.CENTER_LEFT);
        ProgressIndicator spinner = new ProgressIndicator();
        spinner.setPrefSize(18, 18);
        Label title = new Label("CSV Batch Scan in Progress");
        title.getStyleClass().add("card-title");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Button openLive = new Button("View Live Table");
        openLive.setGraphic(SiftIcons.arrowRight(14));
        openLive.setContentDisplay(ContentDisplay.RIGHT);
        openLive.getStyleClass().addAll("btn-secondary", "btn-compact");
        openLive.setMinWidth(Region.USE_PREF_SIZE);
        openLive.setOnAction(e -> {
            if (onOpenLiveResults != null) {
                onOpenLiveResults.run();
            }
        });
        top.getChildren().addAll(spinner, title, spacer, openLive);

        int remaining = Math.max(0, total - done);
        Label status = new Label("Processed " + done + " of " + total + " items (" + remaining + " remaining).");
        status.getStyleClass().add("body-text");

        card.getChildren().addAll(top, status);
        resultArea.getChildren().add(card);
    }

    private void renderMultiBatchSummaryCard(BatchSummary summary) {
        resultArea.getChildren().clear();

        VBox card = new VBox(12);
        card.getStyleClass().add("surface-card");

        HBox top = new HBox(10);
        top.setAlignment(Pos.CENTER_LEFT);
        Label title = new Label(
                summary.batchCancelled()
                        ? "CSV Batch Cancelled (Batch #" + summary.batchId() + ")"
                        : "CSV Batch Complete (Batch #" + summary.batchId() + ")"
        );
        title.getStyleClass().add("card-title");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Button openLive = new Button("Inspect Full Results");
        openLive.setGraphic(SiftIcons.arrowRight(14));
        openLive.setContentDisplay(ContentDisplay.RIGHT);
        openLive.getStyleClass().addAll("btn-primary", "btn-compact");
        openLive.setMinWidth(Region.USE_PREF_SIZE);
        openLive.setOnAction(e -> {
            if (onOpenLiveResults != null) {
                onOpenLiveResults.run();
            }
        });
        top.getChildren().addAll(title, spacer, openLive);

        HBox stats = new HBox(10,
                miniStat("Total", summary.totalItems(), null),
                miniStat("Low Risk", summary.lowCount(), "stat-value-low"),
                miniStat("Medium", summary.mediumCount(), "stat-value-medium"),
                miniStat("High", summary.highCount(), "stat-value-high"),
                miniStat("Not Verified", summary.notVerifiedCount(), null)
        );

        String detail = "Completed: " + summary.completedCount()
                + "  |  Failed: " + summary.failedCount()
                + "  |  Cancelled: " + summary.cancelledCount()
                + "  |  Timed Out: " + summary.timedOutCount()
                + "  |  Duration: " + summary.durationMs() + " ms";
        Label meta = new Label(detail);
        meta.getStyleClass().add("muted-text");
        meta.setWrapText(true);

        card.getChildren().addAll(top, stats, meta);
        resultArea.getChildren().add(card);
    }

    private VBox miniStat(String label, int value, String accentClass) {
        VBox box = new VBox(2);
        box.getStyleClass().add("settings-row");
        box.setPadding(new Insets(8, 12, 8, 12));
        HBox.setHgrow(box, Priority.ALWAYS);

        Label l = new Label(label);
        l.getStyleClass().add("muted-text");

        Label v = new Label(String.valueOf(value));
        v.getStyleClass().add("card-title");
        if (accentClass != null) {
            v.getStyleClass().add(accentClass);
        }

        box.getChildren().addAll(l, v);
        return box;
    }

    private static String cacheKey(long gen, ThreatItem item) {
        String content = item.getContent() == null ? "" : item.getContent();
        return gen + ":" + item.getId() + ":" + item.getType().name() + ":" + content.hashCode();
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
