package com.threatscan.ui;

import com.threatscan.model.BatchSummary;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.service.ScanHistoryService;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ContentDisplay;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.image.ImageView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.function.Consumer;

/**
 * Welcoming SIFT home screen modeled on the reference hero composition:
 * prominent SIFT logo, mascot with friendly greeting, clear starting workflows,
 * Risk Levels guide, and real session recent activity without generic dashboard stat walls.
 */
public class HomeView extends ScrollPane {

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final Label sessionSummaryLabel = new Label("Local rule engine active.");
    private final Label aiStatusChip = new Label("Groq AI: Optional");
    private final VBox recentList = new VBox(8);

    private final Runnable onStartAnalyze;
    private final Runnable onStartUrl;
    private final Runnable onStartMessage;
    private final Runnable onStartCsv;
    private final Runnable onOpenLiveResults;
    private final Runnable onOpenHistory;
    private final Consumer<BatchSummary> onInspectBatch;

    public HomeView(
            Runnable onStartAnalyze,
            Runnable onStartUrl,
            Runnable onStartMessage,
            Runnable onStartCsv,
            Runnable onOpenLiveResults,
            Runnable onOpenHistory,
            Consumer<BatchSummary> onInspectBatch
    ) {
        this.onStartAnalyze = onStartAnalyze;
        this.onStartUrl = onStartUrl;
        this.onStartMessage = onStartMessage;
        this.onStartCsv = onStartCsv;
        this.onOpenLiveResults = onOpenLiveResults;
        this.onOpenHistory = onOpenHistory;
        this.onInspectBatch = onInspectBatch;

        getStyleClass().add("main-scroll");
        setFitToWidth(true);

        VBox container = new VBox(18);
        container.getStyleClass().add("page-container");
        container.setMaxWidth(1220);

        container.getChildren().addAll(
                buildHeroStage(),
                buildMainColumns()
        );

        VBox wrapper = new VBox(container);
        wrapper.setAlignment(Pos.TOP_CENTER);
        wrapper.setStyle("-fx-background-color: transparent;");
        setContent(wrapper);
    }

    private HBox buildHeroStage() {
        HBox hero = new HBox(24);
        hero.getStyleClass().add("hero-stage");
        hero.setAlignment(Pos.CENTER_LEFT);

        VBox left = new VBox(8);
        HBox.setHgrow(left, Priority.ALWAYS);

        ImageView logo = SiftAssets.createLogoView(46);
        HBox logoWrap = new HBox(logo);
        logoWrap.getStyleClass().add("brand-logo-wrap");
        logoWrap.setAlignment(Pos.CENTER_LEFT);
        logoWrap.setMaxWidth(Region.USE_PREF_SIZE);

        Label tagline = new Label("Scan. Understand. Stay Safe.");
        tagline.getStyleClass().add("hero-tagline");

        HBox headlineRow = new HBox(0);
        headlineRow.setAlignment(Pos.BASELINE_LEFT);
        Label h1 = new Label("Analyze ");
        h1.getStyleClass().add("hero-title");
        Label h2 = new Label("Anything");
        h2.getStyleClass().add("hero-accent");
        headlineRow.getChildren().addAll(h1, h2);
        VBox.setMargin(headlineRow, new Insets(4, 0, 0, 0));

        Label desc = new Label(
                "Check a URL, paste a suspicious message, or upload a CSV batch to scan concurrently on your device. "
                        + "Local rules explain every warning clearly, with optional Groq AI explanations on demand."
        );
        desc.getStyleClass().add("body-text");
        desc.setWrapText(true);
        desc.setMaxWidth(580);

        Button startBtn = new Button("Start an Analysis");
        startBtn.setGraphic(SiftIcons.play(14));
        startBtn.getStyleClass().add("btn-primary");
        startBtn.setMinWidth(Region.USE_PREF_SIZE);
        startBtn.setOnAction(e -> {
            if (onStartAnalyze != null) {
                onStartAnalyze.run();
            }
        });

        Button csvBtn = new Button("Scan a CSV File");
        csvBtn.setGraphic(SiftIcons.csv(15));
        csvBtn.getStyleClass().add("btn-secondary");
        csvBtn.setMinWidth(Region.USE_PREF_SIZE);
        csvBtn.setOnAction(e -> {
            if (onStartCsv != null) {
                onStartCsv.run();
            }
        });

        HBox actions = new HBox(12, startBtn, csvBtn);
        actions.setAlignment(Pos.CENTER_LEFT);
        VBox.setMargin(actions, new Insets(8, 0, 0, 0));

        left.getChildren().addAll(logoWrap, tagline, headlineRow, desc, actions);

        // Mascot perched naturally with friendly speech bubble
        ImageView mascot = SiftAssets.createMascotView(156);
        Label bubble = new Label("Let's keep\nyou safe!");
        bubble.getStyleClass().add("mascot-bubble");
        bubble.setMinWidth(Region.USE_PREF_SIZE);

        VBox bubbleWrap = new VBox(bubble);
        bubbleWrap.setAlignment(Pos.TOP_LEFT);
        bubbleWrap.setPadding(new Insets(10, 0, 0, 0));

        HBox mascotCluster = new HBox(8, mascot, bubbleWrap);
        mascotCluster.setAlignment(Pos.CENTER_RIGHT);

        hero.getChildren().addAll(left, mascotCluster);
        return hero;
    }

    private HBox buildMainColumns() {
        HBox columns = new HBox(18);
        columns.setAlignment(Pos.TOP_LEFT);

        // Left column: focused task entry points + concise real session status line
        VBox leftCol = new VBox(14);
        leftCol.setMinWidth(0);
        HBox.setHgrow(leftCol, Priority.ALWAYS);

        VBox workflowsCard = new VBox(10);
        workflowsCard.getStyleClass().add("surface-card");

        Label workflowsTitle = new Label("Choose How to Scan");
        workflowsTitle.getStyleClass().add("card-title");

        Label workflowsSub = new Label("Every mode runs the local rule-based engine without blocking the interface.");
        workflowsSub.getStyleClass().add("muted-text");
        workflowsSub.setWrapText(true);

        HBox urlCard = createWorkflowCard(
                SiftIcons.globe(20),
                "Check a URL",
                "Inspect links for IP hosts, HTTP downgrade, shorteners, punycode, and suspicious terms.",
                "Open",
                onStartUrl
        );
        HBox msgCard = createWorkflowCard(
                SiftIcons.message(20),
                "Inspect a Message",
                "Paste an email, SMS, or chat message to flag urgency cues, credential requests, and risky links.",
                "Open",
                onStartMessage
        );
        HBox csvCard = createWorkflowCard(
                SiftIcons.csv(20),
                "Scan a CSV Batch",
                "Upload a UTF-8 CSV file of URLs and messages for multi-threaded analysis with live cancellation.",
                "Open",
                onStartCsv
        );

        workflowsCard.getChildren().addAll(workflowsTitle, workflowsSub, urlCard, msgCard, csvCard);

        // Compact single-line real session status bar
        HBox sessionBar = new HBox(10);
        sessionBar.getStyleClass().add("surface-card-compact");
        sessionBar.setAlignment(Pos.CENTER_LEFT);

        Node liveIcon = SiftIcons.live(16);
        liveIcon.getStyleClass().add("icon-cyan");

        sessionSummaryLabel.getStyleClass().add("body-text");
        sessionSummaryLabel.setWrapText(true);
        sessionSummaryLabel.setMinWidth(0);
        HBox.setHgrow(sessionSummaryLabel, Priority.ALWAYS);

        aiStatusChip.getStyleClass().add("type-pill");
        aiStatusChip.setMinWidth(Region.USE_PREF_SIZE);

        Button openLiveBtn = new Button("Live Results");
        openLiveBtn.setGraphic(SiftIcons.arrowRight(13));
        openLiveBtn.setContentDisplay(ContentDisplay.RIGHT);
        openLiveBtn.getStyleClass().add("btn-link");
        openLiveBtn.setMinWidth(Region.USE_PREF_SIZE);
        openLiveBtn.setOnAction(e -> {
            if (onOpenLiveResults != null) {
                onOpenLiveResults.run();
            }
        });

        sessionBar.getChildren().addAll(liveIcon, sessionSummaryLabel, aiStatusChip, openLiveBtn);

        leftCol.getChildren().addAll(workflowsCard, sessionBar);

        // Right column: Risk Levels guide + Real Recent Scans
        VBox rightCol = new VBox(16);
        rightCol.setMinWidth(310);
        rightCol.setPrefWidth(356);
        rightCol.setMaxWidth(388);

        rightCol.getChildren().addAll(
                AnalyzeView.createRiskLegendCard(),
                buildRecentCard()
        );

        columns.getChildren().addAll(leftCol, rightCol);
        return columns;
    }

    private HBox createWorkflowCard(Node icon, String title, String description, String actionLabel, Runnable action) {
        icon.getStyleClass().add("icon-cyan");

        VBox text = new VBox(2);
        text.setMinWidth(0);
        HBox.setHgrow(text, Priority.ALWAYS);

        Label t = new Label(title);
        t.getStyleClass().add("section-heading");

        Label d = new Label(description);
        d.getStyleClass().add("muted-text");
        d.setWrapText(true);

        text.getChildren().addAll(t, d);

        Button openBtn = new Button(actionLabel);
        openBtn.setGraphic(SiftIcons.arrowRight(13));
        openBtn.setContentDisplay(ContentDisplay.RIGHT);
        openBtn.getStyleClass().addAll("btn-secondary", "btn-compact");
        openBtn.setMinWidth(Region.USE_PREF_SIZE);
        openBtn.setOnAction(e -> {
            if (action != null) {
                action.run();
            }
        });

        HBox card = new HBox(14, icon, text, openBtn);
        card.setAlignment(Pos.CENTER_LEFT);
        card.setMaxWidth(Double.MAX_VALUE);
        card.getStyleClass().add("workflow-card");
        card.setOnMouseClicked(e -> {
            if (action != null) {
                action.run();
            }
        });
        return card;
    }

    private VBox buildRecentCard() {
        VBox card = new VBox(10);
        card.getStyleClass().add("surface-card");

        HBox header = new HBox(8);
        header.setAlignment(Pos.CENTER_LEFT);
        Node clockIcon = SiftIcons.clock(16);
        clockIcon.getStyleClass().add("icon-cyan");
        Label title = new Label("Recent Scans");
        title.getStyleClass().add("card-title");
        title.setMinWidth(Region.USE_PREF_SIZE);
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        Button viewAllBtn = new Button("View All");
        viewAllBtn.setGraphic(SiftIcons.arrowRight(13));
        viewAllBtn.setContentDisplay(ContentDisplay.RIGHT);
        viewAllBtn.getStyleClass().add("btn-link");
        viewAllBtn.setMinWidth(Region.USE_PREF_SIZE);
        viewAllBtn.setOnAction(e -> {
            if (onOpenHistory != null) {
                onOpenHistory.run();
            }
        });
        header.getChildren().addAll(clockIcon, title, spacer, viewAllBtn);

        card.getChildren().addAll(header, recentList);
        return card;
    }

    public void refresh(
            ScanHistoryService.HistoryStats stats,
            List<BatchSummary> chronologicalHistory,
            boolean aiConfigured,
            int workerCount
    ) {
        aiStatusChip.setText(aiConfigured ? "Groq AI: Ready" : "Groq AI: Optional");

        if (stats == null || stats.totalBatchesRecorded() == 0) {
            sessionSummaryLabel.setText(
                    "Engine ready (" + workerCount + " worker threads). No scans run in this session yet."
            );
        } else {
            long attention = stats.totalMedium() + stats.totalHigh() + stats.totalNotVerified();
            sessionSummaryLabel.setText(
                    "This session: " + stats.totalItemsProcessed()
                            + (stats.totalItemsProcessed() == 1 ? " item" : " items")
                            + " across " + stats.totalBatchesRecorded()
                            + (stats.totalBatchesRecorded() == 1 ? " batch" : " batches")
                            + " (" + stats.totalLow() + " low risk, " + attention + " need attention)."
            );
        }

        recentList.getChildren().clear();
        if (chronologicalHistory == null || chronologicalHistory.isEmpty()) {
            Label empty = new Label("No scans recorded in this session yet. Results from your checks will appear here.");
            empty.getStyleClass().add("muted-text");
            empty.setWrapText(true);
            recentList.getChildren().add(empty);
            return;
        }

        int shown = 0;
        for (int i = chronologicalHistory.size() - 1; i >= 0 && shown < 4; i--, shown++) {
            BatchSummary summary = chronologicalHistory.get(i);
            recentList.getChildren().add(buildRecentRow(summary));
        }
    }

    private Button buildRecentRow(BatchSummary summary) {
        HBox content = new HBox(9);
        content.setAlignment(Pos.CENTER_LEFT);
        content.setMaxWidth(Double.MAX_VALUE);

        RiskLevel leadRisk = summarizeLeadRisk(summary);
        Node icon = SiftBadges.createRiskIcon(leadRisk, 15);

        VBox text = new VBox(2);
        text.setMinWidth(0);
        HBox.setHgrow(text, Priority.ALWAYS);

        Label primary = new Label(describeBatchTitle(summary));
        primary.getStyleClass().add("section-heading");
        primary.setMinWidth(0);
        primary.setMaxWidth(Double.MAX_VALUE);

        Label secondary = new Label(
                TIME_FMT.format(summary.finishedAt())
                        + "  |  " + summary.totalItems() + (summary.totalItems() == 1 ? " item" : " items")
        );
        secondary.getStyleClass().add("muted-text");

        text.getChildren().addAll(primary, secondary);

        Label badge = new Label(AnalyzeView.compactRiskLabel(leadRisk, summary.batchCancelled()));
        badge.getStyleClass().addAll("outcome-badge", AnalyzeView.compactRiskPillClass(leadRisk, summary.batchCancelled()));
        badge.setMinWidth(Region.USE_PREF_SIZE);

        content.getChildren().addAll(icon, text, badge);

        Button rowBtn = new Button();
        rowBtn.setGraphic(content);
        rowBtn.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        rowBtn.setMaxWidth(Double.MAX_VALUE);
        rowBtn.getStyleClass().add("recent-item-row");
        rowBtn.setOnAction(e -> {
            if (onInspectBatch != null) {
                onInspectBatch.accept(summary);
            }
        });
        return rowBtn;
    }

    static RiskLevel summarizeLeadRisk(BatchSummary summary) {
        if (summary == null || summary.results().isEmpty()) {
            return RiskLevel.NOT_VERIFIED;
        }
        if (summary.highCount() > 0) {
            return RiskLevel.HIGH;
        }
        if (summary.mediumCount() > 0) {
            return RiskLevel.MEDIUM;
        }
        if (summary.notVerifiedCount() > 0) {
            return RiskLevel.NOT_VERIFIED;
        }
        return RiskLevel.LOW;
    }

    static String describeBatchTitle(BatchSummary summary) {
        if (summary == null || summary.results().isEmpty()) {
            return "Batch #" + (summary == null ? 0 : summary.batchId());
        }
        if (summary.totalItems() == 1) {
            ScanResult only = summary.results().get(0);
            String text = only.getItem().getContent();
            if (text == null || text.isBlank()) {
                return only.getItem().getType().name() + " scan";
            }
            return text.length() > 50 ? text.substring(0, 47) + "..." : text;
        }
        return "CSV Batch #" + summary.batchId() + " (" + summary.totalItems() + " items)";
    }
}
