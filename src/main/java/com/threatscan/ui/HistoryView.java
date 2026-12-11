package com.threatscan.ui;

import com.threatscan.model.BatchSummary;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.ScanHistoryService;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleLongProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.image.ImageView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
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
 * Clearly communicates bounded in-memory retention and provides read-only inspection of
 * recorded immutable {@link BatchSummary} snapshots.
 */
public class HistoryView extends VBox {

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final ScanHistoryService historyService;
    private final Runnable onStartScan;

    private final Button clearHistoryBtn = new Button("Clear History");
    private final Label retentionLabel = new Label();

    private final Label totalBatchesVal = new Label("0");
    private final Label totalItemsVal = new Label("0");
    private final Label lowVal = new Label("0");
    private final Label mediumVal = new Label("0");
    private final Label highVal = new Label("0");
    private final Label unverifiedVal = new Label("0");

    private final VBox emptyStateBox = new VBox(12);
    private final VBox populatedBox = new VBox(12);

    private final ObservableList<BatchSummary> batches = FXCollections.observableArrayList();
    private final TableView<BatchSummary> batchTable = new TableView<>(batches);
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
        setSpacing(14);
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

        clearHistoryBtn.setGraphic(SiftIcons.trash(14));
        clearHistoryBtn.getStyleClass().addAll("btn-danger", "btn-compact");
        clearHistoryBtn.setOnAction(e -> confirmAndClear());

        header.getChildren().addAll(titleBox, clearHistoryBtn);
        return header;
    }

    private HBox buildStatsBar() {
        return new HBox(10,
                statChip("Batches", totalBatchesVal, null),
                statChip("Total Items", totalItemsVal, "stat-value-cyan"),
                statChip("Low Risk", lowVal, "stat-value-low"),
                statChip("Medium Risk", mediumVal, "stat-value-medium"),
                statChip("High Risk", highVal, "stat-value-high"),
                statChip("Not Verified", unverifiedVal, null)
        );
    }

    private VBox statChip(String title, Label value, String accentClass) {
        VBox card = new VBox(2);
        card.getStyleClass().add("stat-tile");
        card.setPadding(new Insets(10, 14, 10, 14));
        HBox.setHgrow(card, Priority.ALWAYS);
        card.setMaxWidth(Double.MAX_VALUE);

        Label l = new Label(title);
        l.getStyleClass().add("stat-label");

        value.getStyleClass().add("card-title");
        if (accentClass != null) {
            value.getStyleClass().add(accentClass);
        }

        card.getChildren().addAll(l, value);
        return card;
    }

    private void buildEmptyState() {
        emptyStateBox.getStyleClass().add("surface-card");
        emptyStateBox.setAlignment(Pos.CENTER);
        emptyStateBox.setPadding(new Insets(36));

        ImageView mascot = SiftAssets.createMascotView(112);

        Label heading = new Label("No scan history in this session yet");
        heading.getStyleClass().add("page-title");

        Label copy = new Label(
                "Completed and cancelled batches are recorded automatically in memory while SIFT is running. "
                        + "Start a URL, message, or CSV scan to inspect results here."
        );
        copy.getStyleClass().add("body-text");
        copy.setWrapText(true);
        copy.setMaxWidth(520);
        copy.setAlignment(Pos.CENTER);

        Button startBtn = new Button("Start an Analysis");
        startBtn.setGraphic(SiftIcons.play(14));
        startBtn.getStyleClass().add("btn-primary");
        startBtn.setOnAction(e -> {
            if (onStartScan != null) {
                onStartScan.run();
            }
        });

        emptyStateBox.getChildren().addAll(mascot, heading, copy, startBtn);
    }

    private void buildPopulatedWorkspace() {
        populatedBox.setFillWidth(true);

        // Top card: Recorded batches list
        VBox batchCard = new VBox(0);
        batchCard.getStyleClass().add("table-card");

        HBox batchHeader = new HBox(8);
        batchHeader.setAlignment(Pos.CENTER_LEFT);
        batchHeader.setPadding(new Insets(12, 16, 10, 16));
        Label listTitle = new Label("Recorded Batches (Newest First)");
        listTitle.getStyleClass().add("card-title");
        batchHeader.getChildren().add(listTitle);

        configureBatchTable();
        batchTable.setMinHeight(130);
        batchTable.setPrefHeight(175);
        batchTable.setMaxHeight(210);

        batchCard.getChildren().addAll(batchHeader, batchTable);

        // Bottom split: Selected batch items table + details pane
        inspectorTable.setHeaderTitle("Selected Batch Results");
        inspectorTable.setMinWidth(0);
        HBox.setHgrow(inspectorTable, Priority.ALWAYS);

        inspectorDetails.setMinWidth(248);
        inspectorDetails.setPrefWidth(310);
        inspectorDetails.setMaxWidth(360);

        inspectorTable.setOnItemSelected(item -> {
            ScanResult res = inspectorTable.getResultFor(item);
            inspectorDetails.showItem(item, res);
        });

        HBox inspectorSplit = new HBox(14, inspectorTable, inspectorDetails);
        VBox.setVgrow(inspectorSplit, Priority.ALWAYS);

        populatedBox.getChildren().addAll(batchCard, inspectorSplit);
    }

    private void configureBatchTable() {
        batchTable.getStyleClass().add("sift-table");
        batchTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        TableColumn<BatchSummary, Number> idCol = new TableColumn<>("Batch");
        idCol.setCellValueFactory(d -> new SimpleLongProperty(d.getValue().batchId()));
        idCol.setMinWidth(60);
        idCol.setPrefWidth(68);
        idCol.setMaxWidth(82);

        TableColumn<BatchSummary, String> timeCol = new TableColumn<>("Time");
        timeCol.setCellValueFactory(d -> new SimpleStringProperty(TIME_FMT.format(d.getValue().finishedAt())));
        timeCol.setMinWidth(82);
        timeCol.setPrefWidth(90);
        timeCol.setMaxWidth(104);

        TableColumn<BatchSummary, String> typeCol = new TableColumn<>("Input");
        typeCol.setCellValueFactory(d -> new SimpleStringProperty(describeInputType(d.getValue())));
        typeCol.setMinWidth(130);
        typeCol.setPrefWidth(210);

        TableColumn<BatchSummary, Number> countCol = new TableColumn<>("Items");
        countCol.setCellValueFactory(d -> new SimpleIntegerProperty(d.getValue().totalItems()));
        countCol.setMinWidth(60);
        countCol.setPrefWidth(68);
        countCol.setMaxWidth(82);

        TableColumn<BatchSummary, String> outcomeCol = new TableColumn<>("Outcome");
        outcomeCol.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().batchCancelled() ? "Cancelled" : "Complete"
        ));
        outcomeCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    setText(null);
                    return;
                }
                setText(null);
                ScanOutcome out = "Cancelled".equals(item) ? ScanOutcome.CANCELLED : ScanOutcome.COMPLETED;
                setGraphic(SiftBadges.createOutcomeBadge(out));
            }
        });
        outcomeCol.setMinWidth(104);
        outcomeCol.setPrefWidth(112);
        outcomeCol.setMaxWidth(128);

        TableColumn<BatchSummary, String> riskCol = new TableColumn<>("Risk Breakdown");
        riskCol.setCellValueFactory(d -> new SimpleStringProperty(formatBreakdown(d.getValue())));
        riskCol.setMinWidth(180);

        TableColumn<BatchSummary, String> durCol = new TableColumn<>("Duration");
        durCol.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().durationMs() + " ms"));
        durCol.setMinWidth(78);
        durCol.setPrefWidth(88);
        durCol.setMaxWidth(104);

        batchTable.getColumns().addAll(List.of(idCol, timeCol, typeCol, countCol, outcomeCol, riskCol, durCol));

        batchTable.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, selected) -> {
            inspectSelectedBatch(selected);
        });
    }

    private void inspectSelectedBatch(BatchSummary selected) {
        inspectorDetails.beginNewBatch();
        if (selected == null) {
            inspectorTable.clear();
            inspectorDetails.showEmptyState();
            return;
        }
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

        BatchSummary prevSelected = batchTable.getSelectionModel().getSelectedItem();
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
        batchTable.getSelectionModel().select(toSelect);
        inspectSelectedBatch(toSelect);
    }

    public void selectBatch(BatchSummary target) {
        refresh();
        if (target == null) {
            return;
        }
        for (BatchSummary b : batches) {
            if (b.batchId() == target.batchId()) {
                batchTable.getSelectionModel().select(b);
                batchTable.scrollTo(b);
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
    }

    private static String describeInputType(BatchSummary summary) {
        if (summary.results().isEmpty()) {
            return "Empty batch";
        }
        if (summary.totalItems() == 1) {
            ScanResult only = summary.results().get(0);
            String type = only.getItem().getType().name();
            String text = only.getItem().getContent();
            if (text == null || text.isBlank()) {
                return type;
            }
            String trimmed = text.length() > 36 ? text.substring(0, 33) + "..." : text;
            return type + ": " + trimmed;
        }
        return "CSV Batch (" + summary.totalItems() + " rows)";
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
