package com.threatscan.ui;

import com.threatscan.controller.AnalysisController;

import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;

import com.threatscan.service.GeminiAiService;
import com.threatscan.service.ProgressListener;

import java.util.ArrayList;
import java.util.List;

import javafx.application.Platform;

import javafx.geometry.Insets;
import javafx.geometry.Pos;

import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextInputDialog;

import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.io.File;

public class MainView extends BorderPane
        implements ProgressListener {

    private final InputPanel inputPanel;

    private final ResultsTableView resultsTable;

    private final ProgressPanel progressPanel;

    private final AnalysisController controller;

    private final Label totalValue = new Label("0");

    private final Label lowValue = new Label("0");

    private final Label attentionValue = new Label("0");

    private final Label processingValue = new Label("0");

    private final VBox detailContent = new VBox(10);

    public MainView() {

        getStyleClass().add("app-background");

        inputPanel = new InputPanel();

        resultsTable = new ResultsTableView();

        progressPanel = new ProgressPanel();

        controller = new AnalysisController(this);

        setTop(createHeader());

        setCenter(createMainContent());

        setBottom(progressPanel);

        connectActions();

        resultsTable.setOnItemSelected(
                this::showDetails
        );

        updateStats();

        showEmptyDetails();
    }

    

    private VBox createHeader() {

        VBox header = new VBox(4);

        header.getStyleClass().add("header");

        header.setPadding(
                new Insets(22, 28, 18, 28)
        );

        HBox titleLine = new HBox(12);

        titleLine.setAlignment(
                Pos.CENTER_LEFT
        );

        Label logo = new Label("✓");

        logo.getStyleClass().add("logo-mark");

        VBox brandText = new VBox(3);

        Label title = new Label("ThreatScan");

        title.getStyleClass().add("app-title");

        Label tagline = new Label(
                "Simple, clear protection against suspicious links and messages"
        );

        tagline.getStyleClass().add("tagline");

        brandText.getChildren().addAll(
                title,
                tagline
        );

        HBox spacer = new HBox();

        HBox.setHgrow(
                spacer,
                Priority.ALWAYS
        );

        HBox rightSection = new HBox(12);
        rightSection.setAlignment(Pos.CENTER_RIGHT);

        Button aiButton = new Button();
        updateAiButton(aiButton);
        aiButton.getStyleClass().add("btn-quiet");
        aiButton.setOnAction(e -> promptForApiKey(aiButton));

        Label live = new Label(
                "●  Security scanner"
        );

        live.getStyleClass().add("header-status");

        rightSection.getChildren().addAll(aiButton, live);

        titleLine.getChildren().addAll(
                logo,
                brandText,
                spacer,
                rightSection
        );

        header.getChildren().add(titleLine);

        return header;
    }

    private void updateAiButton(Button btn) {
        if (GeminiAiService.getInstance().isConfigured()) {
            btn.setText("AI: Active");
        } else {
            btn.setText("AI: Set Key");
        }
    }

    private void promptForApiKey(Button btn) {
        TextInputDialog dialog = new TextInputDialog(GeminiAiService.getInstance().getApiKey());
        dialog.setTitle("Gemini AI Configuration");
        dialog.setHeaderText("Gemini AI Secondary Assessment");
        if (GeminiAiService.getInstance().isConfigured()) {
            dialog.setContentText("API key is active. Update or clear to disable:");
        } else {
            dialog.setContentText("Enter Gemini API key (or leave empty to disable AI):");
        }

        dialog.showAndWait().ifPresent(key -> {
            GeminiAiService.getInstance().setApiKey(key.trim());
            updateAiButton(btn);
        });
    }

    

    private ScrollPane createMainContent() {

        VBox content = new VBox(17);

        content.setPadding(
                new Insets(20, 28, 20, 28)
        );

        Label pageTitle = new Label(
                "Security overview"
        );

        pageTitle.getStyleClass().add("page-title");

        Label intro = new Label(
                "Review scan results and understand why an item may be risky."
        );

        intro.getStyleClass().add("intro");

        HBox stats = createStats();

        HBox resultsArea = new HBox(16);

        resultsArea.getStyleClass().add("results-layout");

        resultsArea.getChildren().addAll(
                resultsTable,
                createDetailsPanel()
        );

        HBox.setHgrow(
                resultsTable,
                Priority.ALWAYS
        );

        resultsTable.setMinWidth(540);

        resultsTable.setPrefHeight(340);

        content.getChildren().addAll(
                pageTitle,
                intro,
                stats,
                inputPanel,
                resultsArea
        );

        ScrollPane scroll = new ScrollPane(content);

        scroll.setFitToWidth(true);

        scroll.getStyleClass().add("main-scroll");

        return scroll;
    }

    

    private HBox createStats() {

        HBox stats = new HBox(12);

        VBox totalCard = createStatCard(
                "Items scanned",
                totalValue,
                "⌕",
                "stat-blue"
        );
        totalCard.setOnMouseClicked(e -> resultsTable.setFilter("All items"));

        VBox lowCard = createStatCard(
                "Low risk",
                lowValue,
                "✓",
                "stat-green"
        );
        lowCard.setOnMouseClicked(e -> resultsTable.setFilter("Low risk"));

        VBox attentionCard = createStatCard(
                "Need attention",
                attentionValue,
                "!",
                "stat-amber"
        );
        attentionCard.setOnMouseClicked(e -> resultsTable.setFilter("Need attention"));

        VBox processingCard = createStatCard(
                "Still processing",
                processingValue,
                "◷",
                "stat-blue"
        );
        processingCard.setOnMouseClicked(e -> resultsTable.setFilter("All items"));

        stats.getChildren().addAll(
                totalCard,
                lowCard,
                attentionCard,
                processingCard
        );

        return stats;
    }

    private VBox createStatCard(
            String title,
            Label value,
            String symbol,
            String colorClass
    ) {

        VBox card = new VBox(5);

        card.getStyleClass().addAll(
                "stat-card",
                colorClass
        );

        HBox row = new HBox(10);

        row.setAlignment(
                Pos.CENTER_LEFT
        );

        Label icon = new Label(symbol);

        icon.getStyleClass().add("stat-icon");

        VBox text = new VBox(3);

        Label caption = new Label(title);

        caption.getStyleClass().add("stat-label");

        value.getStyleClass().add("stat-value");

        text.getChildren().addAll(
                caption,
                value
        );

        row.getChildren().addAll(
                icon,
                text
        );

        card.getChildren().add(row);

        HBox.setHgrow(
                card,
                Priority.ALWAYS
        );

        card.setMaxWidth(Double.MAX_VALUE);

        return card;
    }

    

    private VBox createDetailsPanel() {

        VBox panel = new VBox(12);

        panel.getStyleClass().add("panel");

        panel.setPadding(new Insets(18));

        panel.setMinWidth(265);

        panel.setPrefWidth(300);

        panel.setMaxWidth(340);

        HBox heading = new HBox();

        Label title = new Label("Scan details");

        title.getStyleClass().add("panel-title");

        Label selected = new Label("Selected result");

        selected.getStyleClass().add("hint");

        HBox.setHgrow(
                title,
                Priority.ALWAYS
        );

        heading.getChildren().addAll(
                title,
                selected
        );

        detailContent.getStyleClass().add("detail-content");

        panel.getChildren().addAll(
                heading,
                detailContent
        );

        return panel;
    }

    

    private void connectActions() {

        inputPanel.setOnAnalyze((text, type) -> {

            progressPanel.setStatusText(
                    "Preparing analysis..."
            );

            controller.analyzeSingle(
                    text,
                    type
            );
        });

        inputPanel.setOnBrowseCsv((File file) -> {

            progressPanel.setStatusText(
                    "Reading CSV file..."
            );

            controller.analyzeCsv(file);
        });

        inputPanel.setOnClear(() -> {

            progressPanel.setStatusText(
                    "Input cleared."
            );
        });

        inputPanel.setOnCancel(() -> {

            controller.cancel();

            progressPanel.setStatusText(
                    "Cancellation requested..."
            );
        });
    }

    

    @Override
    public void onBatchStarted(List<ThreatItem> items) {

        runOnUi(() -> {

            resultsTable.clear();

            for (ThreatItem item : items) {

                resultsTable.addPending(item);
            }

            progressPanel.setProgress(
                    0,
                    items.size()
            );

            progressPanel.setStatusText(
                    "Analysis started..."
            );

            updateStats();

            if (items.isEmpty()) {
                showEmptyDetails();
            }
        });
    }

    

    @Override
    public void onItemStarted(ThreatItem item) {

        runOnUi(() -> {

            resultsTable.markRunning(item);

            progressPanel.setStatusText(
                    "Analyzing item #" + item.getId() + "..."
            );

            updateStats();

            showDetails(item);
        });
    }

    

    @Override
    public void onItemCompleted(ScanResult result) {

        runOnUi(() -> {

            resultsTable.showResult(result);

            updateStats();

            if (result != null
                    && result.getItem() != null) {

                showDetails(result.getItem());
            }
        });
    }

    

    @Override
    public void onProgress(int done, int total) {

        runOnUi(() -> {

            progressPanel.setProgress(
                    done,
                    total
            );

            progressPanel.setStatusText(
                    "Processed " + done + " of " + total + " items."
            );

            updateStats();
        });
    }

    

    @Override
    public void onBatchFinished() {

        runOnUi(() -> {

            progressPanel.setStatusText(
                    "Analysis completed."
            );

            inputPanel.setBusy(false);

            inputPanel.showMessage(
                    "Scan finished. Review the results below."
            );

            updateStats();
        });
    }

    

    @Override
    public void onWarning(String message) {

        runOnUi(() -> {

            inputPanel.showMessage(message);

            progressPanel.setStatusText(
                    "Warning: " + message
            );
        });
    }

    

    @Override
    public void onError(String message) {

        runOnUi(() -> {

            inputPanel.setBusy(false);

            inputPanel.showMessage(
                    "Error: " + message
            );

            progressPanel.setStatusText(
                    "An error occurred."
            );
        });
    }

    

    private void showDetails(ThreatItem item) {

        if (item == null) {

            showEmptyDetails();

            return;
        }

        ScanResult result =
                resultsTable.getResultFor(item);

        detailContent.getChildren().clear();

        Label input = new Label(
                item.getContent()
        );

        input.getStyleClass().add("detail-input");

        input.setWrapText(true);

        Label type = new Label(
                "Type: " + item.getType().name()
        );

        type.getStyleClass().add("detail-copy");

        detailContent.getChildren().addAll(
                input,
                type
        );

        if (result == null) {

            Label waiting = new Label(
                    "◌  Analysis in progress"
            );

            waiting.getStyleClass().add("detail-status");

            Label message = new Label(
                    "Please wait for the scan to finish before deciding whether this item is safe."
            );

            message.getStyleClass().add("detail-copy");

            detailContent.getChildren().addAll(
                    waiting,
                    message
            );

            addSafetyTip();

            return;
        }

        RiskLevel risk = result.getRisk();

        Label riskBadge = new Label(
                risk == null
                        ? "NOT VERIFIED"
                        : risk.name().replace('_', ' ')
        );

        riskBadge.getStyleClass().add("risk-badge");

        riskBadge.getStyleClass().add(
                riskStyle(risk)
        );

        Label score = new Label(
                risk == RiskLevel.NOT_VERIFIED
                        ? "Risk score: N/A"
                        : "Risk score: " + result.getScore()
        );

        score.getStyleClass().add("detail-copy");

        Label reasonsTitle = new Label(
                risk == RiskLevel.LOW
                        ? "Analysis summary"
                        : "Why was this result flagged?"
        );

        reasonsTitle.getStyleClass().add("detail-heading");

        detailContent.getChildren().addAll(
                riskBadge,
                score,
                reasonsTitle
        );

        List<String> reasons = result.getReasons();
        List<String> ruleReasons = new ArrayList<>();
        String aiReason = null;

        if (reasons != null) {
            for (String r : reasons) {
                if (r != null && r.startsWith("AI Assessment")) {
                    aiReason = r;
                } else if (r != null && !r.isBlank()) {
                    ruleReasons.add(r);
                }
            }
        }

        if (!ruleReasons.isEmpty()) {
            for (String reason : ruleReasons) {
                Label reasonLabel = new Label(
                        "•  " + reason
                );
                reasonLabel.getStyleClass().add("reason-item");
                reasonLabel.setWrapText(true);
                detailContent.getChildren().add(reasonLabel);
            }
        } else if (result.getMessage() != null
                && !result.getMessage().isBlank()) {
            Label message = new Label(
                    result.getMessage()
            );
            message.getStyleClass().add("detail-copy");
            message.setWrapText(true);
            detailContent.getChildren().add(message);
        } else {
            Label noReasons = new Label(
                    "No suspicious indicators were reported."
            );
            noReasons.getStyleClass().add("detail-copy");
            detailContent.getChildren().add(noReasons);
        }

        if (aiReason != null) {
            Label aiTitle = new Label("AI secondary assessment");
            aiTitle.getStyleClass().add("detail-heading");
            VBox.setMargin(aiTitle, new Insets(12, 0, 0, 0));

            Label aiLabel = new Label(aiReason);
            aiLabel.getStyleClass().add("detail-copy");
            aiLabel.setWrapText(true);

            detailContent.getChildren().addAll(aiTitle, aiLabel);
        }

        addSafetyTip();
    }

    

    private void showEmptyDetails() {

        detailContent.getChildren().clear();

        Label empty = new Label(
                "Select a result from the table to see its details."
        );

        empty.getStyleClass().add("detail-copy");

        empty.setWrapText(true);

        detailContent.getChildren().add(empty);

        addSafetyTip();
    }

    

    private void addSafetyTip() {

        Label tip = new Label(
                "STAY SAFE\n" +
                "When in doubt, avoid clicking links or sharing " +
                "personal information. Visit official websites " +
                "by typing their address yourself."
        );

        tip.getStyleClass().add("safety-tip");

        tip.setWrapText(true);

        detailContent.getChildren().add(tip);
    }

    

    private String riskStyle(RiskLevel risk) {

        if (risk == null) {
            return "risk-notverified";
        }

        return switch (risk) {

            case LOW -> "risk-low";

            case MEDIUM -> "risk-medium";

            case HIGH -> "risk-high";

            case NOT_VERIFIED -> "risk-notverified";
        };
    }

    

    private void updateStats() {

        totalValue.setText(
                String.valueOf(
                        resultsTable.getTotalCount()
                )
        );

        lowValue.setText(
                String.valueOf(
                        resultsTable.getLowRiskCount()
                )
        );

        attentionValue.setText(
                String.valueOf(
                        resultsTable.getAttentionCount()
                )
        );

        processingValue.setText(
                String.valueOf(
                        resultsTable.getProcessingCount()
                )
        );
    }

    

    private void runOnUi(Runnable action) {

        if (Platform.isFxApplicationThread()) {

            action.run();

        } else {

            Platform.runLater(action);
        }
    }



    public void shutdown() {

        controller.shutdown();
    }
}