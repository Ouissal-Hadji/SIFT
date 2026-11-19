package com.threatscan.ui;

import javafx.geometry.Insets;

import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;

import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

public class ProgressPanel extends VBox {

    private final ProgressBar progressBar =
            new ProgressBar(0);

    private final Label countLabel =
            new Label("0 / 0");

    private final Label statusLabel =
            new Label("Ready to scan.");

    public ProgressPanel() {

        getStyleClass().add("progress-panel");

        setPadding(
                new Insets(13, 22, 17, 22)
        );

        setSpacing(8);

        Label title = new Label("Analysis progress");

        title.getStyleClass().add("panel-title-small");

        countLabel.getStyleClass().add("progress-count");

        HBox heading = new HBox(
                title,
                countLabel
        );

        HBox.setHgrow(
                title,
                Priority.ALWAYS
        );

        progressBar.setMaxWidth(Double.MAX_VALUE);

        progressBar.setPrefHeight(9);

        progressBar.getStyleClass().add("scan-progress");

        statusLabel.getStyleClass().add("hint");

        getChildren().addAll(
                heading,
                progressBar,
                statusLabel
        );
    }

    public void setProgress(int done, int total) {

        int safeTotal = Math.max(0, total);

        int safeDone = Math.max(
                0,
                Math.min(done, safeTotal)
        );

        progressBar.setProgress(
                safeTotal == 0
                        ? 0
                        : (double) safeDone / safeTotal
        );

        countLabel.setText(
                safeDone + " / " + safeTotal
        );
    }

    public void setStatusText(String message) {

        statusLabel.setText(
                message == null ? "" : message
        );
    }

    public void reset() {

        progressBar.setProgress(0);

        countLabel.setText("0 / 0");

        statusLabel.setText("Ready to scan.");
    }
}