package com.threatscan.ui;

import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanResult;
import com.threatscan.model.Status;
import com.threatscan.model.ThreatItem;

import javafx.beans.Observable;
import javafx.beans.property.SimpleIntegerProperty;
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

import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Collectors;

public class ResultsTableView extends VBox {

    private final TableView<ResultRow> table =
            new TableView<>();

    private final ObservableList<ResultRow> rows =
            FXCollections.observableArrayList(row -> new Observable[]{
                    row.typeProperty(),
                    row.riskProperty(),
                    row.statusProperty()
            });

    private final FilteredList<ResultRow> filteredRows =
            new FilteredList<>(rows, r -> true);

    private final Map<Integer, ResultRow> rowsById =
            new HashMap<>();

    private final ComboBox<String> typeFilterBox = new ComboBox<>();

    private final ComboBox<String> riskFilterBox = new ComboBox<>();

    private final Label placeholderLabel =
            new Label("No scan results yet. Start a new scan.");

    private Consumer<ThreatItem> selectionAction;

    public ResultsTableView() {

        getStyleClass().addAll(
                "panel",
                "table-panel"
        );

        setPadding(Insets.EMPTY);
        setSpacing(0);

        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);
        header.setPadding(new Insets(14, 19, 14, 19));

        Label title = new Label("Recent scan results");
        title.getStyleClass().add("panel-title");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox filterContainer = new HBox(8);
        filterContainer.setAlignment(Pos.CENTER_LEFT);

        Label typeLabel = new Label("Type:");
        typeLabel.getStyleClass().add("field-label");

        typeFilterBox.getStyleClass().add("filter-box-small");
        typeFilterBox.getItems().addAll(
                "All types",
                "URLs",
                "Messages"
        );
        typeFilterBox.setValue("All types");
        typeFilterBox.valueProperty().addListener((obs, oldVal, newVal) -> applyFilter());

        Label riskLabel = new Label("Risk:");
        riskLabel.getStyleClass().add("field-label");

        riskFilterBox.getStyleClass().add("filter-box");
        riskFilterBox.getItems().addAll(
                "All risks",
                "Low risk",
                "Need attention",
                "High risk",
                "Medium risk",
                "Not verified"
        );
        riskFilterBox.setValue("All risks");
        riskFilterBox.valueProperty().addListener((obs, oldVal, newVal) -> applyFilter());

        filterContainer.getChildren().addAll(
                typeLabel,
                typeFilterBox,
                riskLabel,
                riskFilterBox
        );
        header.getChildren().addAll(title, spacer, filterContainer);

        table.setItems(filteredRows);

        placeholderLabel.getStyleClass().add("hint");
        table.setPlaceholder(placeholderLabel);

        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        table.getStyleClass().add("results-table");

        

        TableColumn<ResultRow, Number> idColumn =
                new TableColumn<>("#");

        idColumn.setCellValueFactory(
                data -> data.getValue().idProperty()
        );

        idColumn.setMaxWidth(55);
        idColumn.setMinWidth(42);

        

        TableColumn<ResultRow, String> inputColumn =
                new TableColumn<>("Website or message");

        inputColumn.setCellValueFactory(
                data -> data.getValue().inputProperty()
        );

        inputColumn.setMinWidth(180);

        

        TableColumn<ResultRow, String> typeColumn =
                new TableColumn<>("Type");

        typeColumn.setCellValueFactory(
                data -> data.getValue().typeProperty()
        );

        typeColumn.setMinWidth(75);
        typeColumn.setMaxWidth(100);

        

        TableColumn<ResultRow, String> riskColumn =
                new TableColumn<>("Risk level");

        riskColumn.setCellValueFactory(
                data -> data.getValue().riskProperty()
        );

        riskColumn.setCellFactory(
                column -> new RiskCell()
        );

        riskColumn.setMinWidth(105);

        

        TableColumn<ResultRow, String> statusColumn =
                new TableColumn<>("Status");

        statusColumn.setCellValueFactory(
                data -> data.getValue().statusProperty()
        );

        statusColumn.setMinWidth(90);

        

        TableColumn<ResultRow, String> scoreColumn =
                new TableColumn<>("Score");

        scoreColumn.setCellValueFactory(
                data -> data.getValue().scoreProperty()
        );

        scoreColumn.setMinWidth(65);
        scoreColumn.setMaxWidth(85);

        

        TableColumn<ResultRow, String> detailsColumn =
                new TableColumn<>("Details");

        detailsColumn.setCellValueFactory(
                data -> data.getValue().detailsProperty()
        );

        detailsColumn.setMinWidth(150);

        table.getColumns().add(inputColumn);
table.getColumns().add(typeColumn);
table.getColumns().add(riskColumn);
table.getColumns().add(statusColumn);
table.getColumns().add(scoreColumn);
table.getColumns().add(detailsColumn);

        table.getSelectionModel()
                .selectedItemProperty()
                .addListener(
                        (observable, oldRow, newRow) -> {

                            if (newRow != null
                                    && selectionAction != null) {

                                selectionAction.accept(
                                        newRow.item
                                );
                            }
                        }
                );

        VBox.setVgrow(table, Priority.ALWAYS);

        getChildren().addAll(
                header,
                table
        );
    }

    public void setOnItemSelected(
            Consumer<ThreatItem> action
    ) {

        this.selectionAction = action;
    }

    public void addPending(ThreatItem item) {

        if (item == null) return;

        ResultRow row = new ResultRow(item);

        rowsById.put(item.getId(), row);

        rows.add(row);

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

        row.status.set("Analyzing");

        row.risk.set("-");

        row.score.set("-");

        row.details.set("Analysis in progress");

        table.refresh();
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

        RiskLevel risk = result.getRisk();

        row.risk.set(
                risk == null
                        ? "NOT_VERIFIED"
                        : risk.name()
        );

        row.status.set(
                result.getStatus() == null
                        ? "Complete"
                        : displayStatus(result.getStatus())
        );

        row.score.set(
                risk == RiskLevel.NOT_VERIFIED
                        ? "-"
                        : String.valueOf(result.getScore())
        );

        String message = result.getMessage();

        String reasons =
                result.getReasons() == null
                        ? ""
                        : result.getReasons()
                                .stream()
                                .collect(Collectors.joining("; "));

        row.details.set(
                message != null && !message.isBlank()
                        ? message
                        : reasons
        );

        row.result = result;

        table.refresh();

        if (table.getSelectionModel().getSelectedItem() == null && filteredRows.contains(row)) {

            table.getSelectionModel().select(row);
        }

        if (table.getSelectionModel().getSelectedItem() == row
                && selectionAction != null) {

            selectionAction.accept(item);
        }
    }

    public void clear() {

        rows.clear();

        rowsById.clear();

        table.getSelectionModel().clearSelection();

        placeholderLabel.setText("No scan results yet. Start a new scan.");
    }

    public void setFilter(String filter) {

        if (filter == null) return;

        if ("URLs".equalsIgnoreCase(filter) || "URL".equalsIgnoreCase(filter)) {
            if (typeFilterBox != null) typeFilterBox.setValue("URLs");
        } else if ("Messages".equalsIgnoreCase(filter) || "Message".equalsIgnoreCase(filter)) {
            if (typeFilterBox != null) typeFilterBox.setValue("Messages");
        } else if ("All types".equalsIgnoreCase(filter)) {
            if (typeFilterBox != null) typeFilterBox.setValue("All types");
        } else if ("All items".equalsIgnoreCase(filter) || "All".equalsIgnoreCase(filter) || "All risks".equalsIgnoreCase(filter)) {
            if (typeFilterBox != null) typeFilterBox.setValue("All types");
            if (riskFilterBox != null) riskFilterBox.setValue("All risks");
        } else {
            if (riskFilterBox != null) riskFilterBox.setValue(filter);
        }
    }

    public String getFilter() {

        String type = typeFilterBox != null ? typeFilterBox.getValue() : "All types";
        String risk = riskFilterBox != null ? riskFilterBox.getValue() : "All risks";
        return type + " / " + risk;
    }

    public void applyFilter() {

        String typeFilter = typeFilterBox != null ? typeFilterBox.getValue() : "All types";
        String riskFilter = riskFilterBox != null ? riskFilterBox.getValue() : "All risks";

        filteredRows.setPredicate(row -> {
            boolean typeMatches = true;
            if ("URLs".equalsIgnoreCase(typeFilter) || "URL".equalsIgnoreCase(typeFilter)) {
                typeMatches = "URL".equalsIgnoreCase(row.typeProperty().get());
            } else if ("Messages".equalsIgnoreCase(typeFilter) || "Message".equalsIgnoreCase(typeFilter)) {
                typeMatches = "MESSAGE".equalsIgnoreCase(row.typeProperty().get());
            }

            if (!typeMatches) {
                return false;
            }

            if (riskFilter == null
                    || "All risks".equalsIgnoreCase(riskFilter)
                    || "All items".equalsIgnoreCase(riskFilter)
                    || "All".equalsIgnoreCase(riskFilter)) {
                return true;
            } else if ("Low risk".equalsIgnoreCase(riskFilter) || "LOW".equalsIgnoreCase(riskFilter)) {
                return "LOW".equalsIgnoreCase(row.riskProperty().get());
            } else if ("Need attention".equalsIgnoreCase(riskFilter)) {
                String r = row.riskProperty().get();
                return "MEDIUM".equalsIgnoreCase(r)
                        || "HIGH".equalsIgnoreCase(r)
                        || "NOT_VERIFIED".equalsIgnoreCase(r);
            } else if ("High risk".equalsIgnoreCase(riskFilter) || "HIGH".equalsIgnoreCase(riskFilter)) {
                return "HIGH".equalsIgnoreCase(row.riskProperty().get());
            } else if ("Medium risk".equalsIgnoreCase(riskFilter) || "MEDIUM".equalsIgnoreCase(riskFilter)) {
                return "MEDIUM".equalsIgnoreCase(row.riskProperty().get());
            } else if ("Not verified".equalsIgnoreCase(riskFilter) || "NOT_VERIFIED".equalsIgnoreCase(riskFilter)) {
                return "NOT_VERIFIED".equalsIgnoreCase(row.riskProperty().get());
            }

            return true;
        });

        if (rows.isEmpty()) {
            placeholderLabel.setText("No scan results yet. Start a new scan.");
        } else {
            placeholderLabel.setText("No results match the selected filter.");
        }

        ResultRow selected = table.getSelectionModel().getSelectedItem();
        if (selected != null && !filteredRows.contains(selected)) {
            if (!filteredRows.isEmpty()) {
                table.getSelectionModel().select(0);
            } else {
                table.getSelectionModel().clearSelection();
                if (selectionAction != null) {
                    selectionAction.accept(null);
                }
            }
        }
    }

    public ScanResult getResultFor(ThreatItem item) {

        ResultRow row = findRow(item);

        return row == null ? null : row.result;
    }

    public int getTotalCount() {

        return rows.size();
    }

    public int getLowRiskCount() {

        return (int) rows.stream()
                .filter(row -> "LOW".equals(row.risk.get()))
                .count();
    }

    public int getAttentionCount() {

        return (int) rows.stream()
                .filter(row ->
                        "MEDIUM".equals(row.risk.get())
                        || "HIGH".equals(row.risk.get())
                        || "NOT_VERIFIED".equals(row.risk.get())
                )
                .count();
    }

    public int getProcessingCount() {

        return (int) rows.stream()
                .filter(row ->
                        "Waiting".equals(row.status.get())
                        || "Analyzing".equals(row.status.get())
                )
                .count();
    }

    private ResultRow findRow(ThreatItem item) {

        return item == null
                ? null
                : rowsById.get(item.getId());
    }

    private String displayStatus(Status status) {

        return switch (status) {

            case PENDING -> "Waiting";

            case RUNNING -> "Analyzing";

            case DONE -> "Complete";

            case ERROR -> "Error";
        };
    }

    

    private static class RiskCell
            extends TableCell<ResultRow, String> {

        @Override
        protected void updateItem(
                String risk,
                boolean empty
        ) {

            super.updateItem(risk, empty);

            getStyleClass().removeAll(
                    "risk-low",
                    "risk-medium",
                    "risk-high",
                    "risk-notverified"
            );

            if (empty || risk == null
                    || risk.isBlank()
                    || "-".equals(risk)) {

                setText("-");

                setGraphic(null);

                return;
            }

            String normalized = risk.toUpperCase();

            setText(switch (normalized) {

                case "LOW" -> "LOW";

                case "MEDIUM" -> "MEDIUM";

                case "HIGH" -> "HIGH";

                case "NOT_VERIFIED" -> "NOT VERIFIED";

                default -> normalized;
            });

            switch (normalized) {

                case "LOW" ->
                        getStyleClass().add("risk-low");

                case "MEDIUM" ->
                        getStyleClass().add("risk-medium");

                case "HIGH" ->
                        getStyleClass().add("risk-high");

                case "NOT_VERIFIED" ->
                        getStyleClass().add("risk-notverified");

                default -> {
                }
            }
        }
    }

    

    private static class ResultRow {

        private final ThreatItem item;

        private final SimpleIntegerProperty id;

        private final SimpleStringProperty input;

        private final SimpleStringProperty type;

        private final SimpleStringProperty risk =
                new SimpleStringProperty("-");

        private final SimpleStringProperty status =
                new SimpleStringProperty("Waiting");

        private final SimpleStringProperty score =
                new SimpleStringProperty("-");

        private final SimpleStringProperty details =
                new SimpleStringProperty("Waiting for analysis");

        private ScanResult result;

        private ResultRow(ThreatItem item) {

            this.item = item;

            this.id = new SimpleIntegerProperty(
                    item.getId()
            );

            this.input = new SimpleStringProperty(
                    item.getContent()
            );

            this.type = new SimpleStringProperty(
                    item.getType().name()
            );
        }

        public SimpleIntegerProperty idProperty() {
            return id;
        }

        public SimpleStringProperty inputProperty() {
            return input;
        }

        public SimpleStringProperty typeProperty() {
            return type;
        }

        public SimpleStringProperty riskProperty() {
            return risk;
        }

        public SimpleStringProperty statusProperty() {
            return status;
        }

        public SimpleStringProperty scoreProperty() {
            return score;
        }

        public SimpleStringProperty detailsProperty() {
            return details;
        }
    }
}