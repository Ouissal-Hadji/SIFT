package com.threatscan.ui;

import com.threatscan.model.BatchSummary;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.input.Dragboard;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.util.function.Consumer;

/**
 * Dedicated first-class CSV batch workflow featuring drag-and-drop / file picker upload,
 * accurate format guidance, live batch summary metrics, and the shared live results table
 * and details inspector.
 */
public class CsvScanView extends VBox {

    private final VBox dropzone = new VBox(6);
    private final Label fileInfoLabel = new Label("No CSV file selected yet.");
    private final Button chooseBtn = new Button("Choose File");
    private final Button scanBtn = new Button("Start CSV Scan");
    private final Button clearBtn = new Button("Clear");
    private final Button cancelBtn = new Button("Cancel");
    private final Label noticeLabel = new Label();

    private final Label batchStatusLabel = new Label("No CSV batch loaded yet.");
    private final Label totalStat = new Label("0");
    private final Label completedStat = new Label("0");
    private final Label lowStat = new Label("0");
    private final Label mediumStat = new Label("0");
    private final Label highStat = new Label("0");
    private final Label unverifiedStat = new Label("0");

    private final VBox resultsHost = new VBox();

    private final Consumer<File> onRunCsv;
    private final Runnable onCancelCsv;

    private File selectedFile;
    private boolean busy;

    public CsvScanView(Consumer<File> onRunCsv, Runnable onCancelCsv) {
        this.onRunCsv = onRunCsv;
        this.onCancelCsv = onCancelCsv;

        getStyleClass().add("page-container");
        setSpacing(14);
        setFillWidth(true);

        VBox header = buildHeader();
        HBox topRow = buildUploadAndFormatRow();
        VBox summaryCard = buildSummaryStrip();

        noticeLabel.setWrapText(true);
        noticeLabel.setMaxWidth(Double.MAX_VALUE);
        noticeLabel.setVisible(false);
        noticeLabel.setManaged(false);

        VBox.setVgrow(resultsHost, Priority.ALWAYS);
        resultsHost.setFillWidth(true);

        getChildren().addAll(header, topRow, noticeLabel, summaryCard, resultsHost);
    }

    private VBox buildHeader() {
        Label title = new Label("CSV Batch Scan");
        title.getStyleClass().add("page-title");

        Label subtitle = new Label("Upload a CSV file to analyze multiple URLs and messages concurrently.");
        subtitle.getStyleClass().add("page-subtitle");

        return new VBox(2, title, subtitle);
    }

    private HBox buildUploadAndFormatRow() {
        HBox row = new HBox(16);
        row.setAlignment(Pos.TOP_LEFT);

        // Left: Dropzone + file controls card
        VBox uploadCard = new VBox(10);
        uploadCard.getStyleClass().add("surface-card-compact");
        HBox.setHgrow(uploadCard, Priority.ALWAYS);

        HBox dropInner = new HBox(14);
        dropInner.setAlignment(Pos.CENTER_LEFT);

        Node uploadIcon = SiftIcons.upload(24);
        uploadIcon.getStyleClass().add("icon-cyan");

        VBox dropText = new VBox(2);
        HBox.setHgrow(dropText, Priority.ALWAYS);
        Label dropTitle = new Label("Drag and drop a .csv file here, or choose one from disk");
        dropTitle.getStyleClass().add("section-heading");
        dropTitle.setWrapText(true);
        fileInfoLabel.getStyleClass().add("muted-text");
        fileInfoLabel.setWrapText(true);
        dropText.getChildren().addAll(dropTitle, fileInfoLabel);

        chooseBtn.setGraphic(SiftIcons.csv(14));
        chooseBtn.getStyleClass().addAll("btn-secondary", "btn-compact");
        chooseBtn.setMinWidth(Region.USE_PREF_SIZE);
        chooseBtn.setOnAction(e -> openChooser());

        dropInner.getChildren().addAll(uploadIcon, dropText, chooseBtn);

        dropzone.getStyleClass().add("dropzone");
        dropzone.setStyle("-fx-padding: 14px 16px;");
        dropzone.getChildren().add(dropInner);
        configureDragAndDrop(dropzone);

        scanBtn.setGraphic(SiftIcons.play(14));
        scanBtn.getStyleClass().addAll("btn-primary", "btn-compact");
        scanBtn.setDisable(true);
        scanBtn.setOnAction(e -> submitSelectedFile());

        clearBtn.getStyleClass().addAll("btn-quiet", "btn-compact");
        clearBtn.setDisable(true);
        clearBtn.setOnAction(e -> {
            setSelectedFile(null);
            clearNotice();
        });

        cancelBtn.setGraphic(SiftIcons.stop(13));
        cancelBtn.getStyleClass().addAll("btn-danger", "btn-compact");
        cancelBtn.setVisible(false);
        cancelBtn.setManaged(false);
        cancelBtn.setOnAction(e -> {
            setCancelling();
            if (onCancelCsv != null) {
                onCancelCsv.run();
            }
        });

        HBox actions = new HBox(10, scanBtn, clearBtn, cancelBtn);
        actions.setAlignment(Pos.CENTER_LEFT);

        uploadCard.getChildren().addAll(dropzone, actions);

        // Right: Compact CSV Format Guide matching CsvParserService
        VBox formatBox = InputPanel.createCsvFormatGuide();
        formatBox.setMinWidth(270);
        formatBox.setPrefWidth(320);
        formatBox.setMaxWidth(360);

        row.getChildren().addAll(uploadCard, formatBox);
        return row;
    }

    private VBox buildSummaryStrip() {
        VBox box = new VBox(8);
        box.getStyleClass().add("surface-card-compact");

        HBox top = new HBox(12);
        top.setAlignment(Pos.CENTER_LEFT);
        Label heading = new Label("Batch Summary");
        heading.getStyleClass().add("section-heading");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        batchStatusLabel.getStyleClass().add("muted-text");
        top.getChildren().addAll(heading, spacer, batchStatusLabel);

        HBox metrics = new HBox(12,
                metricCell("Total Rows", totalStat, null),
                metricCell("Completed", completedStat, "stat-value-cyan"),
                metricCell("Low Risk", lowStat, "stat-value-low"),
                metricCell("Medium Risk", mediumStat, "stat-value-medium"),
                metricCell("High Risk", highStat, "stat-value-high"),
                metricCell("Not Verified", unverifiedStat, null)
        );

        box.getChildren().addAll(top, metrics);
        return box;
    }

    private HBox metricCell(String label, Label value, String accentClass) {
        HBox cell = new HBox(8);
        cell.setAlignment(Pos.BASELINE_LEFT);
        cell.getStyleClass().add("settings-row");
        cell.setStyle("-fx-padding: 8px 12px;");
        HBox.setHgrow(cell, Priority.ALWAYS);

        Label k = new Label(label);
        k.getStyleClass().add("muted-text");

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);

        value.getStyleClass().add("card-title");
        if (accentClass != null) {
            value.getStyleClass().add(accentClass);
        }

        cell.getChildren().addAll(k, sp, value);
        return cell;
    }

    private void configureDragAndDrop(VBox target) {
        target.setOnDragOver(event -> {
            Dragboard db = event.getDragboard();
            if (!busy && db.hasFiles() && InputPanel.hasCsvFile(db.getFiles())) {
                event.acceptTransferModes(TransferMode.COPY);
                if (!target.getStyleClass().contains("dropzone-active")) {
                    target.getStyleClass().add("dropzone-active");
                }
            }
            event.consume();
        });

        target.setOnDragExited(event -> {
            target.getStyleClass().remove("dropzone-active");
            event.consume();
        });

        target.setOnDragDropped(event -> {
            target.getStyleClass().remove("dropzone-active");
            Dragboard db = event.getDragboard();
            boolean ok = false;
            if (!busy && db.hasFiles()) {
                File csv = InputPanel.firstCsvFile(db.getFiles());
                if (csv != null) {
                    setSelectedFile(csv);
                    clearNotice();
                    ok = true;
                } else {
                    showNotice("Please drop a valid .csv file.", "notice-error");
                }
            }
            event.setDropCompleted(ok);
            event.consume();
        });
    }

    private void openChooser() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Select a CSV File for SIFT");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV files (*.csv)", "*.csv"));
        File file = chooser.showOpenDialog(getScene() == null ? null : getScene().getWindow());
        if (file != null) {
            setSelectedFile(file);
            clearNotice();
        }
    }

    private void submitSelectedFile() {
        if (selectedFile == null) {
            showNotice("Choose or drop a .csv file first.", "notice-error");
            return;
        }
        clearNotice();
        if (onRunCsv != null) {
            setBusy(true);
            onRunCsv.accept(selectedFile);
        }
    }

    public void attachWorkspace(Node workspaceNode) {
        resultsHost.getChildren().setAll(workspaceNode);
        VBox.setVgrow(workspaceNode, Priority.ALWAYS);
    }

    public void setSelectedFile(File file) {
        this.selectedFile = file;
        if (file == null) {
            fileInfoLabel.setText("No CSV file selected yet.");
            scanBtn.setDisable(true);
            clearBtn.setDisable(true);
        } else {
            fileInfoLabel.setText("Selected: " + file.getName() + " (" + InputPanel.formatFileSize(file.length()) + ")");
            scanBtn.setDisable(busy);
            clearBtn.setDisable(busy);
        }
    }

    public void setBusy(boolean busy) {
        this.busy = busy;
        chooseBtn.setDisable(busy);
        scanBtn.setDisable(busy || selectedFile == null);
        clearBtn.setDisable(busy || selectedFile == null);
        cancelBtn.setVisible(busy);
        cancelBtn.setManaged(busy);
        cancelBtn.setDisable(!busy);
        cancelBtn.setText("Cancel");
    }

    public void setCancelling() {
        cancelBtn.setDisable(true);
        cancelBtn.setText("Cancelling...");
    }

    public void showNotice(String message, String styleClass) {
        boolean show = message != null && !message.isBlank();
        noticeLabel.getStyleClass().removeAll("notice-info", "notice-warning", "notice-error", "notice-success");
        if (show) {
            noticeLabel.getStyleClass().add(styleClass);
            noticeLabel.setText(message);
        } else {
            noticeLabel.setText("");
        }
        noticeLabel.setVisible(show);
        noticeLabel.setManaged(show);
    }

    public void clearNotice() {
        showNotice("", "notice-info");
    }

    public void updateLiveSummary(
            int total,
            int completed,
            int low,
            int medium,
            int high,
            int notVerified,
            int failed,
            int cancelled,
            int timedOut,
            boolean running
    ) {
        totalStat.setText(String.valueOf(total));
        completedStat.setText(String.valueOf(completed));
        lowStat.setText(String.valueOf(low));
        mediumStat.setText(String.valueOf(medium));
        highStat.setText(String.valueOf(high));
        unverifiedStat.setText(String.valueOf(notVerified));

        if (total == 0) {
            batchStatusLabel.setText("No CSV batch loaded yet.");
            return;
        }
        int finalized = completed + failed + cancelled + timedOut;
        if (running) {
            batchStatusLabel.setText("Processing: " + finalized + " of " + total + " finalized");
        } else {
            batchStatusLabel.setText(formatOutcomeBreakdown(failed, cancelled, timedOut, false, -1));
        }
    }

    public void showBatchSummary(BatchSummary summary) {
        if (summary == null) {
            return;
        }
        totalStat.setText(String.valueOf(summary.totalItems()));
        completedStat.setText(String.valueOf(summary.completedCount()));
        lowStat.setText(String.valueOf(summary.lowCount()));
        mediumStat.setText(String.valueOf(summary.mediumCount()));
        highStat.setText(String.valueOf(summary.highCount()));
        unverifiedStat.setText(String.valueOf(summary.notVerifiedCount()));
        batchStatusLabel.setText(formatOutcomeBreakdown(
                summary.failedCount(),
                summary.cancelledCount(),
                summary.timedOutCount(),
                summary.batchCancelled(),
                summary.durationMs()
        ));
    }

    private static String formatOutcomeBreakdown(
            int failed, int cancelled, int timedOut, boolean batchCancelled, long durationMs
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append(batchCancelled ? "Batch cancelled" : "Batch complete");
        if (durationMs >= 0) {
            sb.append(" in ").append(durationMs).append(" ms");
        }
        if (failed > 0 || cancelled > 0 || timedOut > 0) {
            sb.append("  |  Failed: ").append(failed)
                    .append(", Cancelled: ").append(cancelled)
                    .append(", Timed Out: ").append(timedOut);
        }
        return sb.toString();
    }
}
