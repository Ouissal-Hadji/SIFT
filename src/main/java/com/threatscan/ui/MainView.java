package com.threatscan.ui;

import com.threatscan.controller.AnalysisController;
import com.threatscan.model.BatchSummary;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.ProgressListener;
import com.threatscan.service.ScanHistoryService;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.image.ImageView;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Pane;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.util.Duration;

import java.io.File;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Root desktop application shell for SIFT.
 * Hosts the branded sidebar navigation, the seven functional views, the shared
 * live results
 * workspace, the persistent progress/cancel footer, and coalesced JavaFX
 * updates bound to
 * {@link AnalysisController}.
 */
public class MainView extends BorderPane implements ProgressListener {

    public enum NavSection {
        HOME,
        ANALYZE,
        CSV_SCAN,
        LIVE_RESULTS,
        HISTORY,
        SETTINGS,
        ABOUT
    }

    private static final int COALESCE_THRESHOLD = 20;
    private static volatile boolean lightThemeActive = false;

    private final AnalysisController controller;
    private final AtomicBoolean shutdownDone = new AtomicBoolean(false);
    private boolean lightMode = false;

    // Sidebar navigation
    private final Map<NavSection, Button> navButtons = new EnumMap<>(NavSection.class);
    private final Button themeToggleBtn = new Button("Light Mode");
    private final Region sidebarStatusDot = new Region();
    private final Label sidebarStatusLabel = new Label("Ready to analyze");

    // Shared live components
    private final InputPanel inputPanel = new InputPanel();
    private final ResultsTableView liveResultsTable = new ResultsTableView();
    private final ScanDetailsPane liveDetailsPane;
    private final HBox liveWorkspacePane;
    private final ProgressPanel progressPanel = new ProgressPanel();

    // Seven workspace views
    private final StackPane contentHost = new StackPane();
    private final HomeView homeView;
    private final AnalyzeView analyzeView;
    private final CsvScanView csvScanView;
    private final LiveResultsView liveResultsView;
    private final HistoryView historyView;
    private final SettingsView settingsView;
    private final AboutView aboutView;

    // Coalesced UI refresh and cancellation phase state for high-throughput CSV batches
    private final Timeline uiCoalescer;
    private final ScanUiState uiState = new ScanUiState();
    private boolean statsDirty;

    private NavSection activeSection = NavSection.HOME;

    public MainView() {
        getStyleClass().add("app-shell");

        this.controller = new AnalysisController(this);

        this.liveDetailsPane = new ScanDetailsPane(
                controller::isAiConfigured,
                controller::explainWithAi,
                () -> navigateTo(NavSection.SETTINGS));
        this.liveDetailsPane.setMinWidth(390);
        this.liveDetailsPane.setPrefWidth(455);
        this.liveDetailsPane.setMaxWidth(560);
        this.liveDetailsPane.setMaxHeight(Double.MAX_VALUE);

        this.liveResultsTable.setHeaderTitle("Live Scan Results");
        this.liveResultsTable.setMinWidth(0);
        HBox.setHgrow(liveResultsTable, Priority.ALWAYS);

        this.liveResultsTable.setOnItemSelected(item -> {
            if (item == null) {
                liveDetailsPane.showEmptyState();
            } else {
                liveDetailsPane.showItem(item, liveResultsTable.getResultFor(item));
            }
        });

        this.liveWorkspacePane = new HBox(16, liveResultsTable, liveDetailsPane);
        this.liveWorkspacePane.setFillHeight(true);

        this.homeView = new HomeView(
                () -> openAnalyze(InputPanel.Mode.URL),
                () -> openAnalyze(InputPanel.Mode.URL),
                () -> openAnalyze(InputPanel.Mode.MESSAGE),
                () -> navigateTo(NavSection.CSV_SCAN),
                () -> navigateTo(NavSection.LIVE_RESULTS),
                () -> navigateTo(NavSection.HISTORY),
                this::inspectHistoryBatch);

        this.analyzeView = new AnalyzeView(
                inputPanel,
                controller::isAiConfigured,
                controller::explainWithAi,
                () -> navigateTo(NavSection.LIVE_RESULTS),
                () -> navigateTo(NavSection.HISTORY),
                this::inspectHistoryBatch,
                () -> navigateTo(NavSection.SETTINGS));

        this.csvScanView = new CsvScanView(
                this::startCsvAnalysis,
                this::requestCancel);

        this.liveResultsView = new LiveResultsView(
                this::requestCancel,
                liveResultsTable::setFilter,
                () -> navigateTo(NavSection.ANALYZE));

        this.historyView = new HistoryView(
                controller.getHistoryService(),
                controller::isAiConfigured,
                controller::explainWithAi,
                () -> navigateTo(NavSection.ANALYZE),
                () -> navigateTo(NavSection.SETTINGS));

        this.settingsView = new SettingsView(
                controller,
                this::handleAiConfigChanged,
                this::isLightMode,
                this::setLightMode);
        this.aboutView = new AboutView();

        this.uiCoalescer = new Timeline(new KeyFrame(Duration.millis(60), e -> {
            if (statsDirty) {
                flushLiveMetrics();
            }
        }));
        this.uiCoalescer.setCycleCount(Timeline.INDEFINITE);

        connectInputActions();

        setLeft(buildSidebar());
        setCenter(contentHost);
        setBottom(progressPanel);

        refreshSessionViews();
        flushLiveMetrics();
        navigateTo(NavSection.HOME);
    }

    private VBox buildSidebar() {
        VBox sidebar = new VBox(6);
        sidebar.getStyleClass().add("sidebar");
        sidebar.setMinWidth(216);
        sidebar.setPrefWidth(232);
        sidebar.setMaxWidth(246);

        // Centered brand lockup using the approved SIFT icon mark
        VBox brandBox = new VBox(3);
        brandBox.getStyleClass().add("sidebar-brand");

        ImageView iconMark = SiftAssets.createIconView(60);
        Label wordmark = new Label("SIFT");
        wordmark.getStyleClass().add("sidebar-wordmark");
        Label tagline = new Label("Scan. Understand. Stay Safe.");
        tagline.getStyleClass().add("sidebar-tagline");
        brandBox.getChildren().addAll(iconMark, wordmark, tagline);

        Button homeBtn = createNavButton(NavSection.HOME, "Home", SiftIcons.home(18));
        Button analyzeBtn = createNavButton(NavSection.ANALYZE, "Analyze", SiftIcons.analyze(18));
        Button csvBtn = createNavButton(NavSection.CSV_SCAN, "CSV Scan", SiftIcons.csv(18));
        Button liveBtn = createNavButton(NavSection.LIVE_RESULTS, "Live Results", SiftIcons.live(18));
        Button historyBtn = createNavButton(NavSection.HISTORY, "History", SiftIcons.history(18));

        Region divider = new Region();
        divider.getStyleClass().add("sidebar-divider");
        VBox.setMargin(divider, new javafx.geometry.Insets(8, 6, 8, 6));

        Button settingsBtn = createNavButton(NavSection.SETTINGS, "Settings", SiftIcons.settings(18));
        Button aboutBtn = createNavButton(NavSection.ABOUT, "About", SiftIcons.about(18));

        Region spacer = new Region();
        VBox.setVgrow(spacer, Priority.ALWAYS);

        // Theme toggle button (instant Light / Dark Mode switch)
        themeToggleBtn.getStyleClass().add("theme-toggle-btn");
        themeToggleBtn.setMaxWidth(Double.MAX_VALUE);
        themeToggleBtn.setOnAction(e -> setLightMode(!lightMode));
        updateThemeToggleButton();

        // Friendly capsule bottom status indicator
        sidebarStatusDot.getStyleClass().add("status-dot-ready");
        sidebarStatusLabel.getStyleClass().add("sidebar-status-text");
        HBox statusPill = new HBox(9, sidebarStatusDot, sidebarStatusLabel);
        statusPill.getStyleClass().add("sidebar-status-pill");
        statusPill.setAlignment(Pos.CENTER_LEFT);

        sidebar.getChildren().addAll(
                brandBox,
                homeBtn,
                analyzeBtn,
                csvBtn,
                liveBtn,
                historyBtn,
                divider,
                settingsBtn,
                aboutBtn,
                spacer,
                themeToggleBtn,
                statusPill);
        return sidebar;
    }

    public static boolean isLightThemeActive() {
        return lightThemeActive;
    }

    public boolean isLightMode() {
        return lightMode;
    }

    public void setLightMode(boolean enableLight) {
        this.lightMode = enableLight;
        lightThemeActive = enableLight;
        if (enableLight) {
            if (!getStyleClass().contains("light-theme")) {
                getStyleClass().add("light-theme");
            }
        } else {
            getStyleClass().remove("light-theme");
        }
        updateThemeToggleButton();
        if (settingsView != null) {
            settingsView.refresh();
        }
    }

    private void updateThemeToggleButton() {
        if (lightMode) {
            themeToggleBtn.setText("Dark Mode");
            themeToggleBtn.setGraphic(SiftIcons.moon(17));
        } else {
            themeToggleBtn.setText("Light Mode");
            themeToggleBtn.setGraphic(SiftIcons.sun(17));
        }
    }

    private Button createNavButton(NavSection section, String label, Node icon) {
        Button btn = new Button(label);
        btn.setGraphic(icon);
        btn.getStyleClass().add("nav-button");
        btn.setMaxWidth(Double.MAX_VALUE);
        btn.setOnAction(e -> navigateTo(section));
        navButtons.put(section, btn);
        return btn;
    }

    private void connectInputActions() {
        inputPanel.setOnAnalyze((text, type) -> {
            uiState.beginParsing("Starting analysis...");
            setBusyAcrossUi(true);
            updateSidebarStatus("Analyzing...", "status-dot-busy");
            progressPanel.setRunning(true);
            progressPanel.setIndeterminate(uiState.getDisplayedStatusText());
            liveResultsView.setStatusBanner(uiState.getDisplayedStatusText(), true, false);
            controller.analyzeSingle(text, type);
        });

        inputPanel.setOnBrowseCsv(this::startCsvAnalysis);

        inputPanel.setOnClear(() -> {
            if (!uiState.isBusy()) {
                progressPanel.setStatusText("Input cleared.");
            }
        });

        inputPanel.setOnCancel(this::requestCancel);
        progressPanel.setOnCancel(this::requestCancel);
    }

    private void startCsvAnalysis(File file) {
        if (file == null) {
            return;
        }
        String readingStatus = "Reading CSV file " + file.getName() + "...";
        uiState.beginParsing(readingStatus);
        inputPanel.setSelectedCsvFile(file);
        csvScanView.setSelectedFile(file);
        csvScanView.clearNotice();
        setBusyAcrossUi(true);
        updateSidebarStatus("Reading CSV...", "status-dot-busy");
        progressPanel.setRunning(true);
        progressPanel.setIndeterminate(readingStatus);
        liveResultsView.setStatusBanner(readingStatus, true, false);
        controller.analyzeCsv(file);
    }

    private void requestCancel() {
        uiState.requestCancel();
        if (uiState.isCancelling()) {
            applyCancellingUiState();
        }
        controller.cancel();
    }

    private void applyCancellingUiState() {
        inputPanel.setCancelling();
        csvScanView.setCancelling();
        progressPanel.setCancelling();
        liveResultsView.setStatusBanner(ScanUiState.CANCELLING_STATUS_TEXT, true, true);
        updateSidebarStatus("Cancelling...", "status-dot-cancelling");
    }

    public void openAnalyze(InputPanel.Mode mode) {
        analyzeView.setMode(mode);
        navigateTo(NavSection.ANALYZE);
    }

    public void navigateTo(NavSection section) {
        if (section == null) {
            return;
        }
        this.activeSection = section;

        for (Map.Entry<NavSection, Button> entry : navButtons.entrySet()) {
            Button btn = entry.getValue();
            btn.getStyleClass().remove("nav-button-active");
            if (entry.getKey() == section) {
                btn.getStyleClass().add("nav-button-active");
            }
        }

        Node target = switch (section) {
            case HOME -> {
                refreshSessionViews();
                yield homeView;
            }
            case ANALYZE -> {
                analyzeView.refreshRecentScans(controller.getHistoryService().getHistory());
                yield analyzeView;
            }
            case CSV_SCAN -> {
                attachSharedWorkspaceTo(csvScanView);
                yield csvScanView;
            }
            case LIVE_RESULTS -> {
                attachSharedWorkspaceTo(liveResultsView);
                flushLiveMetrics();
                yield liveResultsView;
            }
            case HISTORY -> {
                historyView.refresh();
                yield historyView;
            }
            case SETTINGS -> {
                settingsView.refresh();
                yield settingsView;
            }
            case ABOUT -> aboutView;
        };

        contentHost.getChildren().setAll(target);
    }

    private void inspectHistoryBatch(BatchSummary summary) {
        navigateTo(NavSection.HISTORY);
        historyView.selectBatch(summary);
    }

    private void attachSharedWorkspaceTo(Node destinationView) {
        Parent currentParent = liveWorkspacePane.getParent();
        if (currentParent instanceof Pane pane) {
            pane.getChildren().remove(liveWorkspacePane);
        }
        if (destinationView == csvScanView) {
            liveResultsTable.setHeaderTitle("CSV Batch Results");
            csvScanView.attachWorkspace(liveWorkspacePane);
        } else if (destinationView == liveResultsView) {
            liveResultsTable.setHeaderTitle("Live Scan Results");
            liveResultsView.attachWorkspace(liveWorkspacePane);
        }
    }

    private void handleAiConfigChanged() {
        liveDetailsPane.refresh();
        analyzeView.refreshAiState();
        historyView.refreshAiState();
        refreshSessionViews();
    }

    private void refreshSessionViews() {
        ScanHistoryService history = controller.getHistoryService();
        ScanHistoryService.HistoryStats stats = history.getStats();
        List<BatchSummary> snapshots = history.getHistory();

        homeView.refresh(
                stats,
                snapshots,
                controller.isAiConfigured(),
                controller.getConfig().workerCount());
        analyzeView.refreshRecentScans(snapshots);
        if (activeSection == NavSection.HISTORY) {
            historyView.refresh();
        }
    }

    private void setBusyAcrossUi(boolean busy) {
        inputPanel.setBusy(busy);
        csvScanView.setBusy(busy);
    }

    private void updateSidebarStatus(String text, String dotStyleClass) {
        sidebarStatusDot.getStyleClass().removeAll("status-dot-ready", "status-dot-busy", "status-dot-cancelling");
        sidebarStatusDot.getStyleClass().add(dotStyleClass);
        sidebarStatusLabel.setText(text);
    }

    private void flushLiveMetrics() {
        statsDirty = false;
        liveResultsTable.flushPendingUpdates();
        int total = liveResultsTable.getTotalCount();
        int low = liveResultsTable.getLowRiskCount();
        int medium = liveResultsTable.getMediumRiskCount();
        int high = liveResultsTable.getHighRiskCount();
        int notVerified = liveResultsTable.getNotVerifiedCount();
        int processing = liveResultsTable.getProcessingCount();
        int completed = liveResultsTable.getCompletedCount();
        int failed = liveResultsTable.getFailedCount();
        int cancelled = liveResultsTable.getCancelledCount();
        int timedOut = liveResultsTable.getTimedOutCount();

        liveResultsView.updateStats(total, low, medium, high, notVerified, processing, failed, cancelled, timedOut);
        csvScanView.updateLiveSummary(total, completed, low, medium, high, notVerified, failed, cancelled, timedOut,
                uiState.isBatchRunning(), uiState.isCancelling());

        if (uiState.isBatchRunning()) {
            progressPanel.setProgress(uiState.getLatestDone(), uiState.getLatestTotal());
            progressPanel.setStatusText(uiState.getDisplayedStatusText());
            analyzeView.onProgress(uiState.getLatestDone(), uiState.getLatestTotal());
        }
    }

    // ----------------------------------------------------------------
    // ProgressListener

    @Override
    public void onBatchStarted(List<ThreatItem> items) {
        runOnUi(() -> {
            List<ThreatItem> safeItems = items == null ? List.of() : items;
            uiState.onBatchStarted(safeItems.size());

            liveDetailsPane.beginNewBatch();
            liveResultsTable.setBatchUpdating(safeItems.size() > COALESCE_THRESHOLD);
            liveResultsTable.setPendingItems(safeItems);
            analyzeView.onBatchStarted(safeItems);

            setBusyAcrossUi(true);
            progressPanel.setRunning(true);
            progressPanel.setProgress(0, safeItems.size());

            if (uiState.isCancelling()) {
                applyCancellingUiState();
            } else {
                String statusText = uiState.getDisplayedStatusText();
                updateSidebarStatus("Analyzing...", "status-dot-busy");
                progressPanel.setStatusText(statusText);
                liveResultsView.setStatusBanner(statusText, true, false);
            }

            ThreatItem selected = liveResultsTable.getSelectedItem();
            if (selected != null) {
                liveDetailsPane.showItem(selected, liveResultsTable.getResultFor(selected));
            } else {
                liveDetailsPane.showEmptyState();
            }

            if (safeItems.size() > COALESCE_THRESHOLD) {
                uiCoalescer.playFromStart();
            } else {
                uiCoalescer.stop();
            }
            flushLiveMetrics();
        });
    }

    @Override
    public void onItemStarted(ThreatItem item) {
        runOnUi(() -> {
            if (item == null) {
                return;
            }
            liveResultsTable.markRunning(item);
            uiState.onItemStarted(item.getId());
            statsDirty = true;

            if (uiState.getLatestTotal() <= COALESCE_THRESHOLD) {
                flushLiveMetrics();
            }
        });
    }

    @Override
    public void onItemCompleted(ScanResult result) {
        runOnUi(() -> {
            if (result == null) {
                return;
            }
            liveResultsTable.showResult(result);
            analyzeView.onItemCompleted(result);
            statsDirty = true;

            if (uiState.getLatestTotal() <= COALESCE_THRESHOLD) {
                flushLiveMetrics();
            }
        });
    }

    @Override
    public void onProgress(int done, int total) {
        runOnUi(() -> {
            uiState.onProgress(done, total);
            statsDirty = true;

            if (total <= COALESCE_THRESHOLD) {
                flushLiveMetrics();
            }
        });
    }

    @Override
    public void onBatchFinished(BatchSummary summary) {
        runOnUi(() -> {
            uiCoalescer.stop();
            uiState.onBatchFinished(summary);
            liveResultsTable.setBatchUpdating(false);
            setBusyAcrossUi(false);
            updateSidebarStatus("Ready to analyze", "status-dot-ready");

            flushLiveMetrics();
            if (summary != null) {
                csvScanView.showBatchSummary(summary);
            }

            String message = formatCompletionMessage(summary);
            boolean hasNotices = summary != null
                    && (summary.batchCancelled() || summary.failedCount() > 0 || summary.timedOutCount() > 0);

            progressPanel.setRunning(false);
            progressPanel.setFinishedSummary(summary);
            progressPanel.setStatusText(message);
            liveResultsView.setStatusBanner(message, false, false);

            if (hasNotices) {
                inputPanel.showWarning(message);
                csvScanView.showNotice(message, "notice-warning");
            } else {
                inputPanel.showSuccess(message);
                csvScanView.showNotice(message, "notice-success");
            }

            analyzeView.onBatchFinished(summary);
            refreshSessionViews();
        });
    }

    @Override
    public void onBatchFinished() {
        runOnUi(() -> {
            uiCoalescer.stop();
            uiState.onBatchFinished(null);
            liveResultsTable.setBatchUpdating(false);
            setBusyAcrossUi(false);
            updateSidebarStatus("Ready to analyze", "status-dot-ready");
            progressPanel.setRunning(false);
            progressPanel.setStatusText("Analysis completed.");
            liveResultsView.setStatusBanner("Analysis completed.", false, false);
            flushLiveMetrics();
            refreshSessionViews();
        });
    }

    @Override
    public void onWarning(String message) {
        runOnUi(() -> {
            if (message == null || message.isBlank()) {
                return;
            }
            inputPanel.showWarning(message);
            csvScanView.showNotice(message, "notice-warning");
            if (!uiState.isCancelling()) {
                progressPanel.setStatusText("Warning: " + message);
            }
        });
    }

    @Override
    public void onError(String message) {
        runOnUi(() -> {
            uiCoalescer.stop();
            uiState.onError();
            liveResultsTable.setBatchUpdating(false);
            liveResultsTable.flushPendingUpdates();
            setBusyAcrossUi(false);
            updateSidebarStatus("Ready to analyze", "status-dot-ready");
            progressPanel.setRunning(false);
            progressPanel.setProgress(0, 0);

            String text = (message == null || message.isBlank()) ? "An unexpected error occurred." : message;
            inputPanel.showError(text);
            csvScanView.showNotice(text, "notice-error");
            progressPanel.setStatusText("Error: " + text);
            liveResultsView.setStatusBanner("Error: " + text, false, false);
            analyzeView.onError(text);
        });
    }

    private static String formatCompletionMessage(BatchSummary summary) {
        if (summary == null) {
            return "Analysis finished.";
        }
        if (summary.totalItems() == 0 && summary.batchCancelled()) {
            return "Scan cancelled before processing started.";
        }
        if (summary.batchCancelled()) {
            StringBuilder sb = new StringBuilder();
            sb.append("Scan cancelled: ")
                    .append(summary.completedCount()).append(" completed, ")
                    .append(summary.cancelledCount()).append(" cancelled");
            if (summary.failedCount() > 0) {
                sb.append(", ").append(summary.failedCount()).append(" failed");
            }
            if (summary.timedOutCount() > 0) {
                sb.append(", ").append(summary.timedOutCount()).append(" timed out");
            }
            sb.append(".");
            return sb.toString();
        }
        if (summary.failedCount() > 0 || summary.timedOutCount() > 0) {
            return "Scan finished with unverified items: "
                    + summary.completedCount() + " completed, "
                    + summary.failedCount() + " failed, "
                    + summary.timedOutCount() + " timed out.";
        }
        return "Scan complete: " + summary.totalItems()
                + (summary.totalItems() == 1 ? " item" : " items")
                + " analyzed in " + summary.durationMs() + " ms.";
    }

    private static void runOnUi(Runnable action) {
        if (Platform.isFxApplicationThread()) {
            action.run();
        } else {
            Platform.runLater(action);
        }
    }

    public AnalysisController getController() {
        return controller;
    }

    public void shutdown() {
        if (shutdownDone.compareAndSet(false, true)) {
            uiCoalescer.stop();
            controller.shutdown();
        }
    }
}
