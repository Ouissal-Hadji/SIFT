package com.threatscan.ui;

import com.threatscan.model.BatchSummary;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.ScanHistoryService;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.ListCell;
import javafx.scene.control.ListView;
import javafx.scene.image.ImageView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.net.URL;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.function.BooleanSupplier;

/**
 * Session scan history browser connected directly to {@link ScanHistoryService}.
 * Organized as a clear full-height master-detail workspace:
 * - Left: cleanly formatted scan/batch list (plus a filterable item table whenever
 *   a multi-item CSV batch is selected).
 * - Right: full-height, wide {@link ScanDetailsPane} displaying risk classification,
 *   rule findings, and optional on-demand Groq AI explanations.
 */
public class HistoryView extends VBox {

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final ScanHistoryService historyService;
    private final Runnable onStartScan;

    private final Button clearHistoryBtn = new Button("Clear History");
    private final Label retentionLabel = new Label();
    private final Label batchCountPill = new Label("0 scans");

    private final Label totalBatchesVal = new Label("0");
    private final Label totalItemsVal = new Label("0");
    private final Label lowVal = new Label("0");
    private final Label mediumVal = new Label("0");
    private final Label highVal = new Label("0");
    private final Label unverifiedVal = new Label("0");

    private final VBox emptyStateBox = new VBox(12);
    private final HBox populatedBox = new HBox(16);

    private final ObservableList<BatchSummary> batches = FXCollections.observableArrayList();
    private final ListView<BatchSummary> batchListView = new ListView<>(batches);
    private final ResultsTableView inspectorTable = new ResultsTableView();
    private final ScanDetailsPane inspectorDetails;

    public HistoryView(
            ScanHistoryService historyService,
            BooleanSupplier aiConfiguredSupplier,
            ScanDetailsPane.AiExplanationRequester aiRequester,
            Runnable onStartScan,
            Runnable onOpenSettings
    ) {
        this.historyService = historyService;
        this.onStartScan = onStartScan;
        this.inspectorDetails = new ScanDetailsPane(aiConfiguredSupplier, aiRequester, onOpenSettings);

        getStyleClass().add("page-container");
        setSpacing(12);
        setFillWidth(true);

        HBox header = buildHeader();
        HBox statsBar = buildStatsBar();
        buildEmptyState();
        buildPopulatedWorkspace();

        VBox.setVgrow(emptyStateBox, Priority.ALWAYS);
        VBox.setVgrow(populatedBox, Priority.ALWAYS);

        getChildren().addAll(header, statsBar, emptyStateBox, populatedBox);
        refresh();
    }

    private HBox buildHeader() {
        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);

        VBox titleBox = new VBox(2);
        HBox.setHgrow(titleBox, Priority.ALWAYS);

        Label title = new Label("Scan History");
        title.getStyleClass().add("page-title");

        retentionLabel.setText(
                "Stored in memory for this session (retains up to "
                        + historyService.getMaxBatches()
                        + " batches). History clears when SIFT closes."
        );
        retentionLabel.getStyleClass().add("page-subtitle");
        retentionLabel.setWrapText(true);

        titleBox.getChildren().addAll(title, retentionLabel);

        clearHistoryBtn.setGraphic(SiftIcons.trash(15));
        clearHistoryBtn.getStyleClass().addAll("btn-danger", "btn-compact");
        clearHistoryBtn.setMinWidth(Region.USE_PREF_SIZE);
        clearHistoryBtn.setOnAction(e -> confirmAndClear());

        header.getChildren().addAll(titleBox, clearHistoryBtn);
        return header;
    }

    private HBox buildStatsBar() {
        return new HBox(10,
                statChip("Batches", totalBatchesVal, null),
                statChip("Total Items", totalItemsVal, "stat-value-cyan"),
                statChip("Low Risk", lowVal, "stat-value-low"),
                statChip("Medium", mediumVal, "stat-value-medium"),
                statChip("High Risk", highVal, "stat-value-high"),
                statChip("Not Verified", unverifiedVal, null)
        );
    }

    private HBox statChip(String title, Label value, String accentClass) {
        HBox card = new HBox(8);
        card.getStyleClass().add("stat-tile");
        card.setPadding(new Insets(9, 14, 9, 14));
        card.setAlignment(Pos.CENTER_LEFT);
        HBox.setHgrow(card, Priority.ALWAYS);
        card.setMaxWidth(Double.MAX_VALUE);

        Label l = new Label(title);
        l.getStyleClass().add("stat-label");
        l.setMinWidth(Region.USE_PREF_SIZE);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        value.getStyleClass().add("card-title");
        value.setMinWidth(Region.USE_PREF_SIZE);
        if (accentClass != null) {
            value.getStyleClass().add(accentClass);
        }

        card.getChildren().addAll(l, spacer, value);
        return card;
    }

    private void buildEmptyState() {
        emptyStateBox.getStyleClass().add("surface-card");
        emptyStateBox.setAlignment(Pos.CENTER);
        emptyStateBox.setPadding(new Insets(36));

        ImageView mascot = SiftAssets.createMascotView(118);

        Label heading = new Label("No scan history in this session yet");
        heading.getStyleClass().add("page-title");

        Label copy = new Label(
                "Completed and cancelled scans are recorded automatically in memory while SIFT is running. "
                        + "Start a URL, message, or CSV scan to inspect results here."
        );
        copy.getStyleClass().add("body-text");
        copy.setWrapText(true);
        copy.setMaxWidth(540);
        copy.setAlignment(Pos.CENTER);

        Button startBtn = new Button("Start an Analysis");
        startBtn.setGraphic(SiftIcons.play(15));
        startBtn.getStyleClass().add("btn-primary");
        startBtn.setOnAction(e -> {
            if (onStartScan != null) {
                onStartScan.run();
            }
        });

        emptyStateBox.getChildren().addAll(mascot, heading, copy, startBtn);
    }

    private void buildPopulatedWorkspace() {
        populatedBox.setFillHeight(true);

        // Left column: Clean recorded scans list (+ batch item table only for multi-item CSV batches)
        VBox leftColumn = new VBox(14);
        leftColumn.setMinWidth(0);
        HBox.setHgrow(leftColumn, Priority.ALWAYS);

        VBox batchCard = new VBox(0);
        batchCard.getStyleClass().add("table-card");
        VBox.setVgrow(batchCard, Priority.ALWAYS);

        HBox batchHeader = new HBox(10);
        batchHeader.setAlignment(Pos.CENTER_LEFT);
        batchHeader.setPadding(new Insets(14, 16, 12, 16));

        Node clockIcon = SiftIcons.clock(18);
        clockIcon.getStyleClass().add("icon-cyan");

        VBox headerText = new VBox(2);
        HBox.setHgrow(headerText, Priority.ALWAYS);
        Label listTitle = new Label("Recorded Scans (Newest First)");
        listTitle.getStyleClass().add("card-title");
        Label listHint = new Label("Click any scan to inspect its details and AI explanation.");
        listHint.getStyleClass().add("muted-text");
        listHint.setWrapText(true);
        headerText.getChildren().addAll(listTitle, listHint);

        batchCountPill.getStyleClass().add("type-pill");
        batchCountPill.setMinWidth(Region.USE_PREF_SIZE);

        batchHeader.getChildren().addAll(clockIcon, headerText, batchCountPill);

        configureBatchList();
        VBox.setVgrow(batchListView, Priority.ALWAYS);
        batchCard.getChildren().addAll(batchHeader, batchListView);

        // Multi-item batch items table (shown cleanly below the list when inspecting CSV batches)
        inspectorTable.setHeaderTitle("Items in Selected Batch");
        inspectorTable.setMinWidth(0);
        inspectorTable.setMinHeight(220);
        inspectorTable.setPrefHeight(270);
        inspectorTable.setVisible(false);
        inspectorTable.setManaged(false);
        VBox.setVgrow(inspectorTable, Priority.ALWAYS);

        inspectorTable.setOnItemSelected(item -> {
            ScanResult res = inspectorTable.getResultFor(item);
            inspectorDetails.showItem(item, res);
        });

        leftColumn.getChildren().addAll(batchCard, inspectorTable);

        // Right column: Large, full-height Scan Details pane
        inspectorDetails.setMinWidth(440);
        inspectorDetails.setPrefWidth(510);
        inspectorDetails.setMaxWidth(600);
        inspectorDetails.setMaxHeight(Double.MAX_VALUE);

        populatedBox.getChildren().addAll(leftColumn, inspectorDetails);
    }

    private void configureBatchList() {
        batchListView.getStyleClass().add("history-batch-list");
        batchListView.setCellFactory(lv -> new BatchSummaryCell(lv));
        batchListView.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, selected) -> {
            inspectSelectedBatch(selected);
        });
    }

    private void inspectSelectedBatch(BatchSummary selected) {
        inspectorDetails.beginNewBatch();
        if (selected == null) {
            inspectorTable.clear();
            setBatchItemsTableVisible(false);
            inspectorDetails.showEmptyState();
            return;
        }

        boolean multiItem = selected.totalItems() > 1;
        setBatchItemsTableVisible(multiItem);

        inspectorTable.setHeaderTitle(
                "Batch #" + selected.batchId()
                        + " (" + selected.totalItems() + (selected.totalItems() == 1 ? " item" : " items")
                        + ", " + selected.workerPoolSize() + " workers)"
        );
        inspectorTable.loadBatchSummary(selected);

        ThreatItem first = inspectorTable.getSelectedItem();
        if (first != null) {
            inspectorDetails.showItem(first, inspectorTable.getResultFor(first));
        } else {
            inspectorDetails.showEmptyState();
        }
    }

    private void setBatchItemsTableVisible(boolean visible) {
        inspectorTable.setVisible(visible);
        inspectorTable.setManaged(visible);
    }

    public void refresh() {
        ScanHistoryService.HistoryStats stats = historyService.getStats();
        totalBatchesVal.setText(String.valueOf(stats.totalBatchesRecorded()));
        totalItemsVal.setText(String.valueOf(stats.totalItemsProcessed()));
        lowVal.setText(String.valueOf(stats.totalLow()));
        mediumVal.setText(String.valueOf(stats.totalMedium()));
        highVal.setText(String.valueOf(stats.totalHigh()));
        unverifiedVal.setText(String.valueOf(stats.totalNotVerified()));

        List<BatchSummary> newestFirst = new ArrayList<>(historyService.getHistory());
        Collections.reverse(newestFirst);

        int count = newestFirst.size();
        batchCountPill.setText(count + (count == 1 ? " scan" : " scans"));

        BatchSummary prevSelected = batchListView.getSelectionModel().getSelectedItem();
        long prevId = prevSelected == null ? -1L : prevSelected.batchId();

        batches.setAll(newestFirst);

        boolean hasBatches = !newestFirst.isEmpty();
        clearHistoryBtn.setDisable(!hasBatches);
        emptyStateBox.setVisible(!hasBatches);
        emptyStateBox.setManaged(!hasBatches);
        populatedBox.setVisible(hasBatches);
        populatedBox.setManaged(hasBatches);

        if (!hasBatches) {
            inspectorTable.clear();
            setBatchItemsTableVisible(false);
            inspectorDetails.showEmptyState();
            return;
        }

        BatchSummary toSelect = newestFirst.get(0);
        if (prevId >= 0) {
            for (BatchSummary b : newestFirst) {
                if (b.batchId() == prevId) {
                    toSelect = b;
                    break;
                }
            }
        }
        batchListView.getSelectionModel().select(toSelect);
        inspectSelectedBatch(toSelect);
    }

    public void selectBatch(BatchSummary target) {
        refresh();
        if (target == null) {
            return;
        }
        for (BatchSummary b : batches) {
            if (b.batchId() == target.batchId()) {
                batchListView.getSelectionModel().select(b);
                batchListView.scrollTo(b);
                inspectSelectedBatch(b);
                return;
            }
        }
    }

    public void refreshAiState() {
        inspectorDetails.refresh();
    }

    private void confirmAndClear() {
        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION);
        confirm.setTitle("Clear Session History");
        confirm.setHeaderText("Clear all in-memory scan history?");
        confirm.setContentText("This removes all recorded batch summaries and resets session counters to zero.");
        applySiftDialogStyle(confirm);

        Optional<ButtonType> choice = confirm.showAndWait();
        if (choice.isPresent() && choice.get() == ButtonType.OK) {
            historyService.clear();
            refresh();
        }
    }

    static void applySiftDialogStyle(Alert alert) {
        URL css = HistoryView.class.getResource("/styles.css");
        if (css != null) {
            alert.getDialogPane().getStylesheets().add(css.toExternalForm());
        }
        if (MainView.isLightThemeActive()) {
            if (!alert.getDialogPane().getStyleClass().contains("light-theme")) {
                alert.getDialogPane().getStyleClass().add("light-theme");
            }
        } else {
            alert.getDialogPane().getStyleClass().remove("light-theme");
        }
    }

    private static final class BatchSummaryCell extends ListCell<BatchSummary> {
        private final ListView<BatchSummary> owner;

        BatchSummaryCell(ListView<BatchSummary> owner) {
            this.owner = owner;
            setContentDisplay(javafx.scene.control.ContentDisplay.GRAPHIC_ONLY);
            prefWidthProperty().bind(owner.widthProperty().subtract(32));
            maxWidthProperty().bind(owner.widthProperty().subtract(32));
        }

        @Override
        protected void updateItem(BatchSummary summary, boolean empty) {
            super.updateItem(summary, empty);
            if (empty || summary == null) {
                setText(null);
                setGraphic(null);
                return;
            }

            setText(null);

            RiskLevel leadRisk = HomeView.summarizeLeadRisk(summary);
            Node icon = SiftBadges.createRiskIcon(leadRisk, 20);

            VBox textCol = new VBox(4);
            textCol.setMinWidth(0);
            HBox.setHgrow(textCol, Priority.ALWAYS);

            Label title = new Label(describeBatchHeading(summary));
            title.getStyleClass().add("section-heading");
            title.setMinWidth(0);
            title.setMaxWidth(Double.MAX_VALUE);

            String metaText = "Batch #" + summary.batchId()
                    + "  |  " + TIME_FMT.format(summary.finishedAt())
                    + "  |  " + summary.totalItems() + (summary.totalItems() == 1 ? " item" : " items")
                    + "  |  " + summary.durationMs() + " ms";
            if (summary.totalItems() > 1) {
                metaText += "  |  " + formatBreakdown(summary);
            }
            Label meta = new Label(metaText);
            meta.getStyleClass().add("muted-text");
            meta.setMinWidth(0);
            meta.setMaxWidth(Double.MAX_VALUE);

            textCol.getChildren().addAll(title, meta);

            HBox badges = new HBox(8);
            badges.setAlignment(Pos.CENTER_RIGHT);
            badges.setMinWidth(Region.USE_PREF_SIZE);

            if (summary.totalItems() == 1 && !summary.results().isEmpty()) {
                ScanResult only = summary.results().get(0);
                RiskLevel risk = only.getRisk() == null ? RiskLevel.NOT_VERIFIED : only.getRisk();
                ScanOutcome outcome = only.getOutcome() == null ? ScanOutcome.FAILED : only.getOutcome();
                badges.getChildren().add(SiftBadges.createRiskBadge(risk));
                if (outcome != ScanOutcome.COMPLETED) {
                    badges.getChildren().add(SiftBadges.createOutcomeBadge(outcome));
                }
            } else {
                Label countBadge = new Label(summary.totalItems() + " rows");
                countBadge.getStyleClass().add("type-pill");
                ScanOutcome batchOut = summary.batchCancelled() ? ScanOutcome.CANCELLED : ScanOutcome.COMPLETED;
                badges.getChildren().addAll(countBadge, SiftBadges.createOutcomeBadge(batchOut));
            }

            HBox card = new HBox(12, icon, textCol, badges);
            card.setAlignment(Pos.CENTER_LEFT);
            card.getStyleClass().add("history-batch-card");
            card.setMinWidth(0);
            card.prefWidthProperty().bind(owner.widthProperty().subtract(34));
            card.maxWidthProperty().bind(owner.widthProperty().subtract(34));

            setGraphic(card);
        }
    }

    private static String describeBatchHeading(BatchSummary summary) {
        if (summary.results().isEmpty()) {
            return "Empty batch";
        }
        if (summary.totalItems() == 1) {
            ScanResult only = summary.results().get(0);
            String type = only.getItem().getType().name();
            String text = only.getItem().getContent();
            if (text == null || text.isBlank()) {
                return type + " scan";
            }
            String oneLine = text.replaceAll("\\s+", " ").trim();
            if (oneLine.length() > 54) {
                oneLine = oneLine.substring(0, 51) + "...";
            }
            return type + ": " + oneLine;
        }
        return "CSV Batch Scan (" + summary.totalItems() + " items)";
    }

    private static String formatBreakdown(BatchSummary s) {
        StringBuilder sb = new StringBuilder();
        sb.append(s.lowCount()).append(" Low, ")
                .append(s.mediumCount()).append(" Med, ")
                .append(s.highCount()).append(" High");
        if (s.notVerifiedCount() > 0) {
            sb.append(", ").append(s.notVerifiedCount()).append(" Unverified");
        }
        return sb.toString();
    }
}
