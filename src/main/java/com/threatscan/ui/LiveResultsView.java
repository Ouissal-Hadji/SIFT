package com.threatscan.ui;

import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ContentDisplay;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.function.Consumer;

/**
 * Full-height live monitoring and inspection view.
 * Hosts O(1) clickable filter stat tiles, live status controls, and the shared
 * {@link ResultsTableView} + {@link ScanDetailsPane} workspace.
 */
public class LiveResultsView extends VBox {

    private final Label statusSubtitle = new Label("Waiting for scan results. Start a check from Analyze or CSV Scan.");
    private final Label outcomeSummary = new Label();
    private final Button cancelBtn = new Button("Cancel Scan");

    private final Label totalValue = new Label("0");
    private final Label lowValue = new Label("0");
    private final Label mediumValue = new Label("0");
    private final Label highValue = new Label("0");
    private final Label notVerifiedValue = new Label("0");
    private final Label processingValue = new Label("0");

    private final VBox resultsHost = new VBox();

    private final Runnable onCancel;
    private final Consumer<String> onFilterSelected;
    private final Runnable onNewScan;

    public LiveResultsView(Runnable onCancel, Consumer<String> onFilterSelected, Runnable onNewScan) {
        this.onCancel = onCancel;
        this.onFilterSelected = onFilterSelected;
        this.onNewScan = onNewScan;

        getStyleClass().add("page-container");
        setSpacing(14);
        setFillWidth(true);

        outcomeSummary.getStyleClass().add("muted-text");
        outcomeSummary.setVisible(false);
        outcomeSummary.setManaged(false);

        VBox.setVgrow(resultsHost, Priority.ALWAYS);
        resultsHost.setFillWidth(true);

        getChildren().addAll(
                buildHeader(),
                buildStatTiles(),
                outcomeSummary,
                resultsHost
        );
    }

    private HBox buildHeader() {
        HBox header = new HBox(12);
        header.setAlignment(Pos.CENTER_LEFT);

        VBox titleBox = new VBox(2);
        HBox.setHgrow(titleBox, Priority.ALWAYS);

        Label title = new Label("Live Results");
        title.getStyleClass().add("page-title");

        statusSubtitle.getStyleClass().add("page-subtitle");
        statusSubtitle.setWrapText(true);

        titleBox.getChildren().addAll(title, statusSubtitle);

        Button newScanBtn = new Button("New Scan");
        newScanBtn.setGraphic(SiftIcons.analyze(14));
        newScanBtn.getStyleClass().addAll("btn-secondary", "btn-compact");
        newScanBtn.setMinWidth(Region.USE_PREF_SIZE);
        newScanBtn.setOnAction(e -> {
            if (onNewScan != null) {
                onNewScan.run();
            }
        });

        cancelBtn.setGraphic(SiftIcons.stop(13));
        cancelBtn.getStyleClass().addAll("btn-danger", "btn-compact");
        cancelBtn.setMinWidth(Region.USE_PREF_SIZE);
        cancelBtn.setVisible(false);
        cancelBtn.setManaged(false);
        cancelBtn.setOnAction(e -> {
            cancelBtn.setDisable(true);
            cancelBtn.setText("Cancelling...");
            if (onCancel != null) {
                onCancel.run();
            }
        });

        header.getChildren().addAll(titleBox, newScanBtn, cancelBtn);
        return header;
    }

    private HBox buildStatTiles() {
        return new HBox(10,
                buildFilterTile("Total Items", totalValue, null, "All results"),
                buildFilterTile("Low Risk", lowValue, "stat-value-low", "Low risk"),
                buildFilterTile("Medium Risk", mediumValue, "stat-value-medium", "Medium risk"),
                buildFilterTile("High Risk", highValue, "stat-value-high", "High risk"),
                buildFilterTile("Not Verified", notVerifiedValue, null, "Not verified"),
                buildFilterTile("Processing", processingValue, "stat-value-cyan", "All results")
        );
    }

    private Button buildFilterTile(String caption, Label valueLabel, String accentClass, String filterTarget) {
        VBox inner = new VBox(2);
        inner.setAlignment(Pos.CENTER_LEFT);

        Label lbl = new Label(caption);
        lbl.getStyleClass().add("stat-label");

        valueLabel.getStyleClass().add("stat-value");
        if (accentClass != null) {
            valueLabel.getStyleClass().add(accentClass);
        }

        inner.getChildren().addAll(lbl, valueLabel);

        Button tile = new Button();
        tile.setGraphic(inner);
        tile.setContentDisplay(ContentDisplay.GRAPHIC_ONLY);
        tile.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(tile, Priority.ALWAYS);
        tile.getStyleClass().addAll("stat-tile", "stat-tile-clickable");
        tile.setOnAction(e -> {
            if (onFilterSelected != null) {
                onFilterSelected.accept(filterTarget);
            }
        });
        return tile;
    }

    public void attachWorkspace(Node workspaceNode) {
        resultsHost.getChildren().setAll(workspaceNode);
        VBox.setVgrow(workspaceNode, Priority.ALWAYS);
    }

    public void updateStats(
            int total,
            int low,
            int medium,
            int high,
            int notVerified,
            int processing,
            int failed,
            int cancelled,
            int timedOut
    ) {
        totalValue.setText(String.valueOf(total));
        lowValue.setText(String.valueOf(low));
        mediumValue.setText(String.valueOf(medium));
        highValue.setText(String.valueOf(high));
        notVerifiedValue.setText(String.valueOf(notVerified));
        processingValue.setText(String.valueOf(processing));

        boolean showBreakdown = failed > 0 || cancelled > 0 || timedOut > 0;
        if (showBreakdown) {
            outcomeSummary.setText(
                    "Non-completed outcomes: " + failed + " failed, "
                            + cancelled + " cancelled, "
                            + timedOut + " timed out. Click any stat tile above to filter."
            );
        } else {
            outcomeSummary.setText("");
        }
        outcomeSummary.setVisible(showBreakdown);
        outcomeSummary.setManaged(showBreakdown);
    }

    public void setStatusBanner(String text, boolean running, boolean cancelling) {
        if (text != null && !text.isBlank()) {
            statusSubtitle.setText(text);
        }
        cancelBtn.setVisible(running);
        cancelBtn.setManaged(running);
        cancelBtn.setDisable(!running || cancelling);
        cancelBtn.setText(cancelling ? "Cancelling..." : "Cancel Scan");
    }
}
