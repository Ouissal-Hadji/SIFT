package com.threatscan.ui;

import com.threatscan.model.BatchSummary;
import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/**
 * High-throughput live results table with O(1) incremental counters, bulk
 * pending insertion,
 * distinct Sprint 2 terminal outcomes (Complete, Failed, Cancelled, Timed Out),
 * icon+label risk
 * badges, and non-intrusive row selection.
 */
public class ResultsTableView extends VBox {

    private final TableView<ResultRow> table = new TableView<>();

    private final ObservableList<ResultRow> rows = FXCollections.observableArrayList();

    private final FilteredList<ResultRow> filteredRows = new FilteredList<>(rows, r -> true);
    private final Map<Integer, ResultRow> rowsById = new HashMap<>();

    private boolean batchUpdating;
    private boolean filterDirty;
    private boolean countPillDirty;

    private final TextField searchField = new TextField();
    private final ComboBox<String> typeFilterBox = new ComboBox<>();
    private final ComboBox<String> riskFilterBox = new ComboBox<>();
    private final Label titleLabel = new Label("Scan results");
    private final Label countPill = new Label("0 items");
    private final Label placeholderLabel = new Label("No scan results yet. Start a URL, message, or CSV analysis.");

    private Consumer<ThreatItem> selectionAction;

    // O(1) incremental counters (no per-update stream scans)
    private int lowCount;
    private int mediumCount;
    private int highCount;
    private int notVerifiedCount;
    private int processingCount;
    private int completedCount;
    private int failedCount;
    private int cancelledCount;
    private int timedOutCount;

    public ResultsTableView() {
        getStyleClass().add("table-card");
        setPadding(Insets.EMPTY);
        setSpacing(0);

        VBox header = buildHeader();
        configureTable();

        VBox.setVgrow(table, Priority.ALWAYS);
        getChildren().addAll(header, table);
    }

    private VBox buildHeader() {
        VBox header = new VBox(8);
        header.setPadding(new Insets(12, 14, 10, 14));

        titleLabel.getStyleClass().add("card-title");
        countPill.getStyleClass().add("muted-text");
        countPill.setMinWidth(Region.USE_PREF_SIZE);

        Region topSpacer = new Region();
        HBox.setHgrow(topSpacer, Priority.ALWAYS);

        HBox titleRow = new HBox(8, titleLabel, topSpacer, countPill);
        titleRow.setAlignment(Pos.CENTER_LEFT);

        searchField.setPromptText("Search results...");
        searchField.setMinWidth(110);
        searchField.setPrefWidth(160);
        HBox.setHgrow(searchField, Priority.ALWAYS);
        searchField.textProperty().addListener((obs, o, n) -> applyFilter());

        typeFilterBox.getItems().addAll("All types", "URLs", "Messages");
        typeFilterBox.setValue("All types");
        typeFilterBox.setMinWidth(114);
        typeFilterBox.setPrefWidth(128);
        typeFilterBox.valueProperty().addListener((obs, o, n) -> applyFilter());

        riskFilterBox.getItems().addAll(
                "All results",
                "Low risk",
                "Medium risk",
                "High risk",
                "Need attention",
                "Not verified",
                "Failed",
                "Cancelled",
                "Timed out");
        riskFilterBox.setValue("All results");
        riskFilterBox.setMinWidth(128);
        riskFilterBox.setPrefWidth(148);
        riskFilterBox.valueProperty().addListener((obs, o, n) -> applyFilter());

        HBox controlsRow = new HBox(8, searchField, typeFilterBox, riskFilterBox);
        controlsRow.setAlignment(Pos.CENTER_LEFT);

        header.getChildren().addAll(titleRow, controlsRow);
        return header;
    }

    private void configureTable() {
        table.setItems(filteredRows);
        table.getStyleClass().add("sift-table");
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        placeholderLabel.getStyleClass().add("muted-text");
        table.setPlaceholder(placeholderLabel);

        TableColumn<ResultRow, Number> idCol = new TableColumn<>("#");
        idCol.setCellValueFactory(d -> d.getValue().idProperty());
        idCol.setMinWidth(38);
        idCol.setPrefWidth(42);
        idCol.setMaxWidth(50);

        TableColumn<ResultRow, String> inputCol = new TableColumn<>("Input");
        inputCol.setCellValueFactory(d -> d.getValue().inputProperty());
        inputCol.setMinWidth(115);
        inputCol.setPrefWidth(195);

        TableColumn<ResultRow, String> typeCol = new TableColumn<>("Type");
        typeCol.setCellValueFactory(d -> d.getValue().typeProperty());
        typeCol.setMinWidth(68);
        typeCol.setPrefWidth(74);
        typeCol.setMaxWidth(84);

        TableColumn<ResultRow, RiskLevel> riskCol = new TableColumn<>("Risk Level");
        riskCol.setCellValueFactory(d -> d.getValue().riskProperty());
        riskCol.setCellFactory(col -> new RiskBadgeCell());
        riskCol.setMinWidth(134);
        riskCol.setPrefWidth(142);
        riskCol.setMaxWidth(158);

        TableColumn<ResultRow, String> outcomeCol = new TableColumn<>("Outcome");
        outcomeCol.setCellValueFactory(d -> d.getValue().outcomeProperty());
        outcomeCol.setCellFactory(col -> new OutcomeTextCell());
        outcomeCol.setMinWidth(108);
        outcomeCol.setPrefWidth(116);
        outcomeCol.setMaxWidth(130);

        TableColumn<ResultRow, String> scoreCol = new TableColumn<>("Score");
        scoreCol.setCellValueFactory(d -> d.getValue().scoreProperty());
        scoreCol.setMinWidth(52);
        scoreCol.setPrefWidth(58);
        scoreCol.setMaxWidth(68);

        table.getColumns().addAll(List.of(idCol, inputCol, typeCol, riskCol, outcomeCol, scoreCol));

        table.getSelectionModel().selectedItemProperty().addListener((obs, oldRow, newRow) -> {
            if (selectionAction != null) {
                selectionAction.accept(newRow == null ? null : newRow.item);
            }
        });
    }

    public void setHeaderTitle(String title) {
        titleLabel.setText(title == null ? "Scan results" : title);
    }

    public void setOnItemSelected(Consumer<ThreatItem> action) {
        this.selectionAction = action;
    }

    /**
     * Bulk-loads all pending rows for a batch in one ObservableList mutation
     * (avoids N event fires).
     */
    public void setPendingItems(List<ThreatItem> items) {
        clear();
        if (items == null || items.isEmpty()) {
            return;
        }
        List<ResultRow> batch = new ArrayList<>(items.size());
        for (ThreatItem item : items) {
            if (item == null) {
                continue;
            }
            ResultRow row = new ResultRow(item);
            rowsById.put(item.getId(), row);
            batch.add(row);
            processingCount++;
        }
        rows.setAll(batch);
        updateCountPill();
        if (!filteredRows.isEmpty()) {
            table.getSelectionModel().select(0);
        }
    }

    /** Loads a completed historical BatchSummary for read-only inspection. */
    public void loadBatchSummary(BatchSummary summary) {
        clear();
        if (summary == null || summary.results().isEmpty()) {
            return;
        }
        List<ResultRow> batch = new ArrayList<>(summary.results().size());
        for (ScanResult result : summary.results()) {
            ResultRow row = new ResultRow(result.getItem());
            applyResultToRow(row, result, false);
            rowsById.put(result.getItem().getId(), row);
            batch.add(row);
        }
        rows.setAll(batch);
        updateCountPill();
        if (!filteredRows.isEmpty()) {
            table.getSelectionModel().select(0);
        }
    }

    public void addPending(ThreatItem item) {
        if (item == null) {
            return;
        }
        ResultRow row = new ResultRow(item);
        rowsById.put(item.getId(), row);
        processingCount++;
        rows.add(row);
        updateCountPill();
        if (table.getSelectionModel().getSelectedItem() == null && filteredRows.contains(row)) {
            table.getSelectionModel().select(row);
        }
    }

    public void markRunning(ThreatItem item) {
        ResultRow row = findRow(item);
        if (row == null) {
            addPending(item);
            row = findRow(item);
        }
        if (row == null || row.finalized) {
            return;
        }
        row.outcome.set("Analyzing");
        row.details.set("Analyzing...");
    }

    public void setBatchUpdating(boolean batchUpdating) {
        this.batchUpdating = batchUpdating;
    }

    /**
     * Flushes any deferred filter re-evaluation, count-pill text update, and empty-selection
     * recovery accumulated while {@code batchUpdating} is enabled.
     */
    public void flushPendingUpdates() {
        boolean needFilter = filterDirty && isFilterActive();
        boolean needCount = countPillDirty;
        filterDirty = false;
        countPillDirty = false;

        if (needFilter) {
            applyFilter();
        } else if (needCount) {
            updateCountPill();
        }

        if (table.getSelectionModel().getSelectedItem() == null && !filteredRows.isEmpty()) {
            table.getSelectionModel().select(0);
        }
    }

    private boolean isFilterActive() {
        String typeFilter = typeFilterBox.getValue();
        String riskFilter = riskFilterBox.getValue();
        String query = searchField.getText();
        return (typeFilter != null && !"All types".equalsIgnoreCase(typeFilter))
                || (riskFilter != null && !"All results".equalsIgnoreCase(riskFilter))
                || (query != null && !query.isBlank());
    }

    public void showResult(ScanResult result) {
        if (result == null || result.getItem() == null) {
            return;
        }
        ThreatItem item = result.getItem();
        ResultRow row = findRow(item);
        if (row == null) {
            addPending(item);
            row = findRow(item);
        }
        if (row == null) {
            return;
        }

        applyResultToRow(row, result, true);

        if (batchUpdating) {
            filterDirty = true;
            countPillDirty = true;
            ResultRow selected = table.getSelectionModel().getSelectedItem();
            if (selected == row && selectionAction != null) {
                selectionAction.accept(item);
            }
            return;
        }

        if (isFilterActive()) {
            applyFilter();
        } else {
            updateCountPill();
        }

        // Preserve user row selection; only auto-select if nothing is currently
        // selected
        ResultRow selected = table.getSelectionModel().getSelectedItem();
        if (selected == null && filteredRows.contains(row)) {
            table.getSelectionModel().select(row);
        } else if (selected == row && selectionAction != null) {
            // Refresh details pane ONLY if the user is currently viewing this exact row
            selectionAction.accept(item);
        }
    }

    private void applyResultToRow(ResultRow row, ScanResult result, boolean decrementProcessing) {
        if (row.finalized) {
            decrementOldFinalizedCounts(row);
        } else if (decrementProcessing && processingCount > 0) {
            processingCount--;
        }

        RiskLevel risk = result.getRisk() == null ? RiskLevel.NOT_VERIFIED : result.getRisk();
        ScanOutcome outcome = result.getOutcome() == null ? ScanOutcome.FAILED : result.getOutcome();

        row.finalized = true;
        row.result = result;
        row.countedRisk = risk;
        row.countedOutcome = outcome;

        row.risk.set(risk);
        row.outcome.set(SiftBadges.outcomeLabel(outcome));
        row.score.set(risk == RiskLevel.NOT_VERIFIED ? "-" : String.valueOf(result.getScore()));

        String message = result.getMessage();
        String reasons = result.getReasons() == null
                ? ""
                : result.getReasons().stream()
                        .filter(r -> r != null && !r.isBlank() && !r.startsWith("AI Assessment"))
                        .collect(Collectors.joining("; "));
        if (message != null && !message.isBlank()) {
            row.details.set(message);
        } else if (!reasons.isBlank()) {
            row.details.set(reasons);
        } else {
            row.details.set("No suspicious indicators reported.");
        }

        incrementFinalizedCounts(risk, outcome);
    }

    private void incrementFinalizedCounts(RiskLevel risk, ScanOutcome outcome) {
        switch (risk) {
            case LOW -> lowCount++;
            case MEDIUM -> mediumCount++;
            case HIGH -> highCount++;
            case NOT_VERIFIED -> notVerifiedCount++;
        }
        switch (outcome) {
            case COMPLETED -> completedCount++;
            case FAILED -> failedCount++;
            case CANCELLED -> cancelledCount++;
            case TIMED_OUT -> timedOutCount++;
        }
    }

    private void decrementOldFinalizedCounts(ResultRow row) {
        if (row.countedRisk != null) {
            switch (row.countedRisk) {
                case LOW -> lowCount = Math.max(0, lowCount - 1);
                case MEDIUM -> mediumCount = Math.max(0, mediumCount - 1);
                case HIGH -> highCount = Math.max(0, highCount - 1);
                case NOT_VERIFIED -> notVerifiedCount = Math.max(0, notVerifiedCount - 1);
            }
        }
        if (row.countedOutcome != null) {
            switch (row.countedOutcome) {
                case COMPLETED -> completedCount = Math.max(0, completedCount - 1);
                case FAILED -> failedCount = Math.max(0, failedCount - 1);
                case CANCELLED -> cancelledCount = Math.max(0, cancelledCount - 1);
                case TIMED_OUT -> timedOutCount = Math.max(0, timedOutCount - 1);
            }
        }
    }

    public void clear() {
        rows.clear();
        rowsById.clear();
        lowCount = 0;
        mediumCount = 0;
        highCount = 0;
        notVerifiedCount = 0;
        processingCount = 0;
        completedCount = 0;
        failedCount = 0;
        cancelledCount = 0;
        timedOutCount = 0;
        filterDirty = false;
        countPillDirty = false;
        table.getSelectionModel().clearSelection();
        placeholderLabel.setText("No scan results yet. Start a URL, message, or CSV analysis.");
        updateCountPill();
    }

    public void setFilter(String filter) {
        if (filter == null) {
            return;
        }
        if ("URLs".equalsIgnoreCase(filter) || "URL".equalsIgnoreCase(filter)) {
            typeFilterBox.setValue("URLs");
        } else if ("Messages".equalsIgnoreCase(filter) || "Message".equalsIgnoreCase(filter)) {
            typeFilterBox.setValue("Messages");
        } else if ("All types".equalsIgnoreCase(filter)) {
            typeFilterBox.setValue("All types");
        } else if ("All items".equalsIgnoreCase(filter) || "All".equalsIgnoreCase(filter)
                || "All results".equalsIgnoreCase(filter) || "All risks".equalsIgnoreCase(filter)) {
            typeFilterBox.setValue("All types");
            riskFilterBox.setValue("All results");
            searchField.clear();
        } else {
            riskFilterBox.setValue(filter);
        }
    }

    public void selectItem(ThreatItem item) {
        ResultRow row = findRow(item);
        if (row != null && filteredRows.contains(row)) {
            table.getSelectionModel().select(row);
            table.scrollTo(row);
        }
    }

    public void applyFilter() {
        String typeFilter = typeFilterBox.getValue() == null ? "All types" : typeFilterBox.getValue();
        String riskFilter = riskFilterBox.getValue() == null ? "All results" : riskFilterBox.getValue();
        String query = searchField.getText() == null ? "" : searchField.getText().trim().toLowerCase(Locale.ROOT);

        filterDirty = false;
        countPillDirty = false;

        // Distinct Predicate instance forces FilteredList to re-evaluate rows whose risk/outcome updated in place.
        filteredRows.setPredicate(new Predicate<ResultRow>() {
            @Override
            public boolean test(ResultRow row) {
                if ("URLs".equalsIgnoreCase(typeFilter) && !"URL".equalsIgnoreCase(row.typeProperty().get())) {
                    return false;
                }
                if ("Messages".equalsIgnoreCase(typeFilter) && !"MESSAGE".equalsIgnoreCase(row.typeProperty().get())) {
                    return false;
                }
                if (!query.isEmpty()) {
                    String haystack = (row.inputProperty().get() + " " + row.detailsProperty().get())
                            .toLowerCase(Locale.ROOT);
                    if (!haystack.contains(query)) {
                        return false;
                    }
                }

                RiskLevel r = row.riskProperty().get();
                String outcome = row.outcomeProperty().get();
                return switch (riskFilter) {
                    case "Low risk" -> r == RiskLevel.LOW;
                    case "Medium risk" -> r == RiskLevel.MEDIUM;
                    case "High risk" -> r == RiskLevel.HIGH;
                    case "Need attention" -> r == RiskLevel.MEDIUM || r == RiskLevel.HIGH || r == RiskLevel.NOT_VERIFIED;
                    case "Not verified" -> r == RiskLevel.NOT_VERIFIED;
                    case "Failed" -> "Failed".equalsIgnoreCase(outcome);
                    case "Cancelled" -> "Cancelled".equalsIgnoreCase(outcome);
                    case "Timed out" -> "Timed Out".equalsIgnoreCase(outcome);
                    default -> true;
                };
            }
        });

        if (rows.isEmpty()) {
            placeholderLabel.setText("No scan results yet. Start a URL, message, or CSV analysis.");
        } else {
            placeholderLabel.setText("No results match the current filter.");
        }
        updateCountPill();

        ResultRow selected = table.getSelectionModel().getSelectedItem();
        if (selected != null && !filteredRows.contains(selected)) {
            if (!filteredRows.isEmpty()) {
                table.getSelectionModel().select(0);
            } else {
                table.getSelectionModel().clearSelection();
            }
        }
    }

    private void updateCountPill() {
        int shown = filteredRows.size();
        int total = rows.size();
        if (shown == total) {
            countPill.setText(total + (total == 1 ? " item" : " items"));
        } else {
            countPill.setText("Showing " + shown + " of " + total + " items");
        }
    }

    public ScanResult getResultFor(ThreatItem item) {
        ResultRow row = findRow(item);
        return row == null ? null : row.result;
    }

    public ThreatItem getSelectedItem() {
        ResultRow row = table.getSelectionModel().getSelectedItem();
        return row == null ? null : row.item;
    }

    // O(1) incremental counter getters
    public int getTotalCount() {
        return rows.size();
    }

    public int getLowRiskCount() {
        return lowCount;
    }

    public int getMediumRiskCount() {
        return mediumCount;
    }

    public int getHighRiskCount() {
        return highCount;
    }

    public int getNotVerifiedCount() {
        return notVerifiedCount;
    }

    public int getAttentionCount() {
        return mediumCount + highCount + notVerifiedCount;
    }

    public int getProcessingCount() {
        return processingCount;
    }

    public int getCompletedCount() {
        return completedCount;
    }

    public int getFailedCount() {
        return failedCount;
    }

    public int getCancelledCount() {
        return cancelledCount;
    }

    public int getTimedOutCount() {
        return timedOutCount;
    }

    private ResultRow findRow(ThreatItem item) {
        return item == null ? null : rowsById.get(item.getId());
    }

    private static final class RiskBadgeCell extends TableCell<ResultRow, RiskLevel> {
        @Override
        protected void updateItem(RiskLevel risk, boolean empty) {
            super.updateItem(risk, empty);
            if (empty || risk == null) {
                setText(empty ? null : "Pending");
                setGraphic(null);
                return;
            }
            setText(null);
            setGraphic(SiftBadges.createRiskBadge(risk));
        }
    }

    private static final class OutcomeTextCell extends TableCell<ResultRow, String> {
        @Override
        protected void updateItem(String outcome, boolean empty) {
            super.updateItem(outcome, empty);
            if (empty || outcome == null) {
                setText(null);
                setGraphic(null);
                return;
            }
            setText(null);
            Label pill = new Label(outcome);
            pill.getStyleClass().add("outcome-badge");
            switch (outcome) {
                case "Complete" -> pill.getStyleClass().add("outcome-completed");
                case "Failed" -> pill.getStyleClass().add("outcome-failed");
                case "Cancelled" -> pill.getStyleClass().add("outcome-cancelled");
                case "Timed Out" -> pill.getStyleClass().add("outcome-timedout");
                default -> pill.getStyleClass().add("outcome-neutral");
            }
            setGraphic(pill);
        }
    }

    private static final class ResultRow {
        final ThreatItem item;
        final SimpleIntegerProperty id;
        final SimpleStringProperty input;
        final SimpleStringProperty type;
        final SimpleObjectProperty<RiskLevel> risk = new SimpleObjectProperty<>(null);
        final SimpleStringProperty outcome = new SimpleStringProperty("Waiting");
        final SimpleStringProperty score = new SimpleStringProperty("-");
        final SimpleStringProperty details = new SimpleStringProperty("Waiting in queue");

        boolean finalized;
        RiskLevel countedRisk;
        ScanOutcome countedOutcome;
        ScanResult result;

        ResultRow(ThreatItem item) {
            this.item = item;
            this.id = new SimpleIntegerProperty(item.getId());
            this.input = new SimpleStringProperty(item.getContent());
            this.type = new SimpleStringProperty(item.getType().name());
        }

        SimpleIntegerProperty idProperty() {
            return id;
        }

        SimpleStringProperty inputProperty() {
            return input;
        }

        SimpleStringProperty typeProperty() {
            return type;
        }

        SimpleObjectProperty<RiskLevel> riskProperty() {
            return risk;
        }

        SimpleStringProperty outcomeProperty() {
            return outcome;
        }

        SimpleStringProperty scoreProperty() {
            return score;
        }

        SimpleStringProperty detailsProperty() {
            return details;
        }
    }
}
