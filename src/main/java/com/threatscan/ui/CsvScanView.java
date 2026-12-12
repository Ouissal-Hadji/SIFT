package com.threatscan.ui;

import com.threatscan.model.BatchSummary;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.image.ImageView;
import javafx.scene.input.Dragboard;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.util.function.Consumer;

/**
 * Dedicated first-class CSV batch workflow matching the Analyze CSV File card design,
 * featuring the same hero header, centered drag-and-drop upload card, format guide,
 * Risk Levels and Batch Summary column, and shared live results table and details inspector.
 */
public class CsvScanView extends ScrollPane {

    private final VBox dropzone = new VBox(8);
    private final Label fileInfoLabel = new Label("No CSV file selected yet.");
    private final Button chooseBtn = new Button("Choose File");
    private final Button scanBtn = new Button("Start CSV Scan");
    private final Button clearBtn = new Button("Clear File");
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

        getStyleClass().add("main-scroll");
        setFitToWidth(true);

        VBox container = new VBox(14);
        container.getStyleClass().add("page-container");
        container.setMaxWidth(1160);

        noticeLabel.setWrapText(true);
        noticeLabel.setMaxWidth(Double.MAX_VALUE);
        noticeLabel.setVisible(false);
        noticeLabel.setManaged(false);

        resultsHost.setFillWidth(true);
        resultsHost.setMinHeight(460);
        resultsHost.setPrefHeight(520);

        container.getChildren().addAll(
                buildHeroHeader(),
                buildTwoColumnTop(),
                resultsHost
        );

        VBox wrapper = new VBox(container);
        wrapper.setAlignment(Pos.TOP_CENTER);
        wrapper.setStyle("-fx-background-color: transparent;");
        setContent(wrapper);
    }

    private HBox buildHeroHeader() {
        HBox row = new HBox(16);
        row.setAlignment(Pos.CENTER_LEFT);

        VBox titles = new VBox(4);
        HBox.setHgrow(titles, Priority.ALWAYS);

        HBox headlineRow = new HBox(0);
        headlineRow.setAlignment(Pos.BASELINE_LEFT);

        Label part1 = new Label("CSV ");
        part1.getStyleClass().add("hero-title");

        Label part2 = new Label("Scan");
        part2.getStyleClass().add("hero-accent");

        headlineRow.getChildren().addAll(part1, part2);

        Label subtitle = new Label("Upload a CSV file to analyze multiple URLs and messages concurrently.");
        subtitle.getStyleClass().add("page-subtitle");

        titles.getChildren().addAll(headlineRow, subtitle);

        ImageView mascot = SiftAssets.createMascotView(96);
        Label bubble = new Label("Let's keep you safe!");
        bubble.getStyleClass().add("mascot-bubble");
        bubble.setMinWidth(Region.USE_PREF_SIZE);

        HBox mascotCluster = new HBox(8, mascot, bubble);
        mascotCluster.setAlignment(Pos.CENTER_RIGHT);

        row.getChildren().addAll(titles, mascotCluster);
        return row;
    }

    private HBox buildTwoColumnTop() {
        HBox body = new HBox(18);
        body.setAlignment(Pos.TOP_LEFT);

        // Left: Exact same CSV upload surface-card design as Analyze -> CSV File
        VBox uploadCard = buildUploadCard();
        uploadCard.setMinWidth(0);
        HBox.setHgrow(uploadCard, Priority.ALWAYS);

        // Right: Matching Risk Levels + Batch Summary column (same width as AnalyzeView)
        VBox rightCol = new VBox(14);
        rightCol.setMinWidth(296);
        rightCol.setPrefWidth(352);
        rightCol.setMaxWidth(384);
        rightCol.getChildren().addAll(
                AnalyzeView.createRiskLegendCard(),
                buildSummaryCard()
        );

        body.getChildren().addAll(uploadCard, rightCol);
        return body;
    }

    private VBox buildUploadCard() {
        VBox uploadCard = new VBox(12);
        uploadCard.getStyleClass().add("surface-card");

        Node uploadIcon = SiftIcons.upload(28);
        uploadIcon.getStyleClass().add("icon-cyan");

        Label dropTitle = new Label("Drag & drop your CSV file here");
        dropTitle.getStyleClass().add("card-title");

        Label dropSub = new Label("or click to browse");
        dropSub.getStyleClass().add("muted-text");

        chooseBtn.setText("Choose File");
        chooseBtn.setGraphic(SiftIcons.csv(15));
        chooseBtn.getStyleClass().addAll("btn-secondary", "btn-compact");
        chooseBtn.setMinWidth(Region.USE_PREF_SIZE);
        chooseBtn.setOnAction(e -> openChooser());

        dropzone.getStyleClass().add("dropzone");
        dropzone.getChildren().addAll(uploadIcon, dropTitle, dropSub, chooseBtn);
        configureDragAndDrop(dropzone);

        fileInfoLabel.getStyleClass().add("body-text");
        fileInfoLabel.setWrapText(true);

        scanBtn.setGraphic(SiftIcons.play(14));
        scanBtn.getStyleClass().add("btn-primary");
        scanBtn.setDisable(true);
        scanBtn.setOnAction(e -> submitSelectedFile());

        clearBtn.getStyleClass().add("btn-quiet");
        clearBtn.setDisable(true);
        clearBtn.setOnAction(e -> {
            setSelectedFile(null);
            clearNotice();
        });

        cancelBtn.setGraphic(SiftIcons.stop(13));
        cancelBtn.getStyleClass().add("btn-danger");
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

        VBox formatGuide = InputPanel.createCsvFormatGuide();

        uploadCard.getChildren().addAll(dropzone, fileInfoLabel, actions, formatGuide, noticeLabel);
        return uploadCard;
    }

    private VBox buildSummaryCard() {
        VBox box = new VBox(10);
        box.getStyleClass().add("surface-card");

        VBox head = new VBox(3);
        Label heading = new Label("Batch Summary");
        heading.getStyleClass().add("card-title");
        batchStatusLabel.getStyleClass().add("muted-text");
        batchStatusLabel.setWrapText(true);
        head.getChildren().addAll(heading, batchStatusLabel);

        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(8);

        ColumnConstraints col1 = new ColumnConstraints();
        col1.setPercentWidth(50);
        ColumnConstraints col2 = new ColumnConstraints();
        col2.setPercentWidth(50);
        grid.getColumnConstraints().addAll(col1, col2);

        grid.add(metricCell("Total Rows", totalStat, null), 0, 0);
        grid.add(metricCell("Completed", completedStat, "stat-value-cyan"), 1, 0);
        grid.add(metricCell("Low Risk", lowStat, "stat-value-low"), 0, 1);
        grid.add(metricCell("Medium Risk", mediumStat, "stat-value-medium"), 1, 1);
        grid.add(metricCell("High Risk", highStat, "stat-value-high"), 0, 2);
        grid.add(metricCell("Not Verified", unverifiedStat, null), 1, 2);

        box.getChildren().addAll(head, grid);
        return box;
    }

    private HBox metricCell(String label, Label value, String accentClass) {
        HBox cell = new HBox(6);
        cell.setAlignment(Pos.BASELINE_LEFT);
        cell.getStyleClass().add("settings-row");
        cell.setStyle("-fx-padding: 8px 11px;");
        GridPane.setHgrow(cell, Priority.ALWAYS);

        Label k = new Label(label);
        k.getStyleClass().add("muted-text");
        k.setMinWidth(Region.USE_PREF_SIZE);

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);

        value.getStyleClass().add("card-title");
        value.setMinWidth(Region.USE_PREF_SIZE);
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
            fileInfoLabel.setText("Selected file: " + file.getName() + " (" + InputPanel.formatFileSize(file.length()) + ")");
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
        updateLiveSummary(total, completed, low, medium, high, notVerified, failed, cancelled, timedOut, running, false);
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
            boolean running,
            boolean cancelling
    ) {
        totalStat.setText(String.valueOf(total));
        completedStat.setText(String.valueOf(completed));
        lowStat.setText(String.valueOf(low));
        mediumStat.setText(String.valueOf(medium));
        highStat.setText(String.valueOf(high));
        unverifiedStat.setText(String.valueOf(notVerified));

        if (total == 0) {
            batchStatusLabel.setText(cancelling ? "Cancelling CSV scan..." : "No CSV batch loaded yet.");
            return;
        }
        int finalized = completed + failed + cancelled + timedOut;
        if (running) {
            String prefix = cancelling ? "Cancelling: " : "Processing: ";
            batchStatusLabel.setText(prefix + finalized + " of " + total + " finalized");
        } else {
            batchStatusLabel.setText(formatOutcomeBreakdown(
                    completed, total, failed, cancelled, timedOut, cancelled > 0, -1));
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
        if (summary.totalItems() == 0 && summary.batchCancelled()) {
            batchStatusLabel.setText("Batch cancelled before processing started");
            return;
        }
        batchStatusLabel.setText(formatOutcomeBreakdown(
                summary.completedCount(),
                summary.totalItems(),
                summary.failedCount(),
                summary.cancelledCount(),
                summary.timedOutCount(),
                summary.batchCancelled(),
                summary.durationMs()
        ));
    }

    private static String formatOutcomeBreakdown(
            int completed,
            int total,
            int failed,
            int cancelled,
            int timedOut,
            boolean batchCancelled,
            long durationMs
    ) {
        StringBuilder sb = new StringBuilder();
        if (batchCancelled) {
            sb.append("Batch cancelled");
        } else if (failed > 0 || timedOut > 0) {
            sb.append("Batch finished");
        } else {
            sb.append("Batch complete");
        }
        if (durationMs >= 0) {
            sb.append(" in ").append(durationMs).append(" ms");
        }
        if (batchCancelled || failed > 0 || cancelled > 0 || timedOut > 0) {
            sb.append("  |  Completed: ").append(completed).append('/').append(total);
            if (cancelled > 0) {
                sb.append(", Cancelled: ").append(cancelled);
            }
            if (failed > 0) {
                sb.append(", Failed: ").append(failed);
            }
            if (timedOut > 0) {
                sb.append(", Timed Out: ").append(timedOut);
            }
        }
        return sb.toString();
    }
}
