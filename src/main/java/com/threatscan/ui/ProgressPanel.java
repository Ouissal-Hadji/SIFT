package com.threatscan.ui;

import com.threatscan.model.BatchSummary;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

/**
 * Persistent bottom progress and status bar communicating real-time completed/remaining counts
 * and exposing a non-blocking Cancel action whenever a scan is running.
 */
public class ProgressPanel extends VBox {

    private final ProgressBar progressBar = new ProgressBar(0);
    private final Label statusLabel = new Label("Ready to analyze.");
    private final Label countLabel = new Label("Idle");
    private final Button cancelButton = new Button("Cancel Scan");
    private Runnable cancelAction;

    public ProgressPanel() {
        getStyleClass().add("progress-bar-panel");
        setSpacing(8);

        statusLabel.getStyleClass().add("section-heading");
        countLabel.getStyleClass().add("muted-text");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        cancelButton.setGraphic(SiftIcons.stop(13));
        cancelButton.getStyleClass().addAll("btn-danger", "btn-compact");
        cancelButton.setVisible(false);
        cancelButton.setManaged(false);
        cancelButton.setOnAction(e -> {
            setCancelling();
            if (cancelAction != null) {
                cancelAction.run();
            }
        });

        HBox topRow = new HBox(12, statusLabel, spacer, countLabel, cancelButton);
        topRow.setAlignment(Pos.CENTER_LEFT);

        progressBar.setMaxWidth(Double.MAX_VALUE);
        progressBar.getStyleClass().add("scan-progress");

        getChildren().addAll(topRow, progressBar);
    }

    public void setOnCancel(Runnable action) {
        this.cancelAction = action;
    }

    public void setProgress(int done, int total) {
        int safeTotal = Math.max(0, total);
        int safeDone = Math.max(0, Math.min(done, safeTotal));
        int remaining = safeTotal - safeDone;

        if (safeTotal == 0) {
            progressBar.setProgress(0);
            countLabel.setText("Idle");
        } else {
            progressBar.setProgress((double) safeDone / safeTotal);
            int pct = (int) Math.round((100.0 * safeDone) / safeTotal);
            countLabel.setText(safeDone + " of " + safeTotal + " completed (" + remaining + " remaining, " + pct + "%)");
        }
    }

    /**
     * Displays accurate final progress and outcome counts for a completed, partially failed,
     * or cancelled batch without misreporting cancelled batches as 100% completed.
     */
    public void setFinishedSummary(BatchSummary summary) {
        progressBar.setProgress(ScanUiState.progressBarValue(summary));
        countLabel.setText(ScanUiState.formatProgressCountLabel(summary));
    }

    public void setIndeterminate(String status) {
        progressBar.setProgress(ProgressBar.INDETERMINATE_PROGRESS);
        setStatusText(status);
        countLabel.setText("Working...");
    }

    public void setStatusText(String message) {
        statusLabel.setText(message == null ? "" : message);
    }

    public void setRunning(boolean running) {
        cancelButton.setVisible(running);
        cancelButton.setManaged(running);
        cancelButton.setDisable(!running);
        cancelButton.setText("Cancel Scan");
    }

    public void setCancelling() {
        cancelButton.setDisable(true);
        cancelButton.setText("Cancelling...");
        statusLabel.setText("Cancellation requested. Stopping pending items...");
    }

    public void reset() {
        progressBar.setProgress(0);
        countLabel.setText("Idle");
        statusLabel.setText("Ready to analyze.");
        setRunning(false);
    }
}
