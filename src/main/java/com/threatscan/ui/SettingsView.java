package com.threatscan.ui;

import com.threatscan.controller.AnalysisController;
import com.threatscan.model.BatchConfig;
import com.threatscan.service.GroqAiService;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.Label;
import javafx.scene.control.PasswordField;
import javafx.scene.control.ScrollPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

import java.util.Optional;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/**
 * SIFT Settings screen exposing only real supported configuration:
 * masked Groq API key management (never displayed in plain text) and
 * read-only inspection of the active {@link BatchConfig} concurrency parameters.
 */
public class SettingsView extends ScrollPane {

    private final AnalysisController controller;
    private final Runnable onAiConfigChanged;
    private final BooleanSupplier lightModeSupplier;
    private final Consumer<Boolean> lightModeSetter;

    private final Label themeStatusBadge = new Label();
    private final Button darkThemeBtn = new Button("Dark Mode");
    private final Button lightThemeBtn = new Button("Light Mode");
    private final Label aiStatusBadge = new Label();
    private final PasswordField apiKeyField = new PasswordField();
    private final Button saveKeyBtn = new Button("Save API Key");
    private final Button clearKeyBtn = new Button("Clear Stored Key");
    private final Label aiNoticeLabel = new Label();

    public SettingsView(AnalysisController controller, Runnable onAiConfigChanged) {
        this(controller, onAiConfigChanged, null, null);
    }

    public SettingsView(
            AnalysisController controller,
            Runnable onAiConfigChanged,
            BooleanSupplier lightModeSupplier,
            Consumer<Boolean> lightModeSetter
    ) {
        this.controller = controller;
        this.onAiConfigChanged = onAiConfigChanged;
        this.lightModeSupplier = lightModeSupplier;
        this.lightModeSetter = lightModeSetter;

        getStyleClass().add("main-scroll");
        setFitToWidth(true);

        VBox container = new VBox(18);
        container.getStyleClass().add("page-container");
        container.setMaxWidth(920);

        container.getChildren().addAll(
                buildHeader(),
                buildAppearanceCard(),
                buildGroqCard(),
                buildEngineConfigCard()
        );

        VBox wrapper = new VBox(container);
        wrapper.setAlignment(Pos.TOP_CENTER);
        wrapper.setStyle("-fx-background-color: transparent;");
        setContent(wrapper);

        refresh();
    }

    private VBox buildHeader() {
        Label title = new Label("Settings");
        title.getStyleClass().add("page-title");

        Label subtitle = new Label("Customize appearance, manage optional Groq AI configuration, and inspect active engine settings.");
        subtitle.getStyleClass().add("page-subtitle");

        return new VBox(2, title, subtitle);
    }

    private VBox buildAppearanceCard() {
        VBox card = new VBox(12);
        card.getStyleClass().add("surface-card");

        HBox titleRow = new HBox(10);
        titleRow.setAlignment(Pos.CENTER_LEFT);
        Node sunIcon = SiftIcons.sun(18);
        sunIcon.getStyleClass().add("icon-cyan");
        Label title = new Label("Appearance & Theme");
        title.getStyleClass().add("card-title");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        titleRow.getChildren().addAll(sunIcon, title, spacer, themeStatusBadge);

        Label desc = new Label(
                "Switch between the bright navy Dark Mode and high-contrast Light Mode at any time. "
                        + "Both themes preserve the exact SIFT layout and risk color system."
        );
        desc.getStyleClass().add("body-text");
        desc.setWrapText(true);

        darkThemeBtn.setGraphic(SiftIcons.moon(16));
        darkThemeBtn.getStyleClass().add("mode-tab");
        darkThemeBtn.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(darkThemeBtn, Priority.ALWAYS);
        darkThemeBtn.setOnAction(e -> applyThemeSelection(false));

        lightThemeBtn.setGraphic(SiftIcons.sun(16));
        lightThemeBtn.getStyleClass().add("mode-tab");
        lightThemeBtn.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(lightThemeBtn, Priority.ALWAYS);
        lightThemeBtn.setOnAction(e -> applyThemeSelection(true));

        HBox switcher = new HBox(6, darkThemeBtn, lightThemeBtn);
        switcher.getStyleClass().add("mode-tab-bar");
        switcher.setMaxWidth(360);

        card.getChildren().addAll(titleRow, desc, switcher);
        return card;
    }

    private void applyThemeSelection(boolean light) {
        if (lightModeSetter != null) {
            lightModeSetter.accept(light);
        }
        refresh();
    }

    private VBox buildGroqCard() {
        VBox card = new VBox(12);
        card.getStyleClass().add("surface-card");

        HBox titleRow = new HBox(10);
        titleRow.setAlignment(Pos.CENTER_LEFT);
        Node keyIcon = SiftIcons.key(18);
        keyIcon.getStyleClass().add("icon-ai");
        Label title = new Label("Groq AI Integration (Optional)");
        title.getStyleClass().add("card-title");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        titleRow.getChildren().addAll(keyIcon, title, spacer, aiStatusBadge);

        Label desc = new Label(
                "Groq AI (" + GroqAiService.getInstance().getModel() + ") generates optional plain-language explanations and next steps on demand. "
                        + "It never alters rule-based risk classifications, and SIFT works completely offline without an API key."
        );
        desc.getStyleClass().add("body-text");
        desc.setWrapText(true);

        Label inputLabel = new Label("Groq API Key (masked input, stored key is never shown)");
        inputLabel.getStyleClass().add("field-label");

        apiKeyField.setPromptText("Paste a new Groq API key...");
        apiKeyField.setOnAction(e -> saveApiKey());
        HBox.setHgrow(apiKeyField, Priority.ALWAYS);

        saveKeyBtn.getStyleClass().addAll("btn-primary", "btn-compact");
        saveKeyBtn.setMinWidth(Region.USE_PREF_SIZE);
        saveKeyBtn.setOnAction(e -> saveApiKey());

        clearKeyBtn.getStyleClass().addAll("btn-danger", "btn-compact");
        clearKeyBtn.setMinWidth(Region.USE_PREF_SIZE);
        clearKeyBtn.setOnAction(e -> confirmAndClearApiKey());

        HBox inputRow = new HBox(10, apiKeyField, saveKeyBtn, clearKeyBtn);
        inputRow.setAlignment(Pos.CENTER_LEFT);

        aiNoticeLabel.setWrapText(true);
        aiNoticeLabel.setMaxWidth(Double.MAX_VALUE);
        aiNoticeLabel.setVisible(false);
        aiNoticeLabel.setManaged(false);

        Label note = new Label(
                "Key resolution order: system properties (-Dgroq.api.key), GROQ_API_KEY environment variable, ~/.threatscan_groq_key, or local .env file."
        );
        note.getStyleClass().add("muted-text");
        note.setWrapText(true);

        card.getChildren().addAll(titleRow, desc, inputLabel, inputRow, aiNoticeLabel, note);
        return card;
    }

    private VBox buildEngineConfigCard() {
        VBox card = new VBox(12);
        card.getStyleClass().add("surface-card");

        HBox header = new HBox(10);
        header.setAlignment(Pos.CENTER_LEFT);
        Node gearIcon = SiftIcons.settings(18);
        gearIcon.getStyleClass().add("icon-cyan");
        Label title = new Label("Concurrency Engine Configuration");
        title.getStyleClass().add("card-title");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        Label readOnlyPill = new Label("Read-Only");
        readOnlyPill.getStyleClass().addAll("outcome-badge", "outcome-neutral");
        header.getChildren().addAll(gearIcon, title, spacer, readOnlyPill);

        BatchConfig config = controller.getConfig();
        int hostCores = Runtime.getRuntime().availableProcessors();
        int historyCap = controller.getHistoryService().getMaxBatches();

        VBox rows = new VBox(8,
                configRow("Worker Pool Size", config.workerCount() + " threads", "Detected host CPU cores: " + hostCores),
                configRow("Bounded Queue Capacity", config.queueCapacity() + " items", "Controls semaphore admission permits during large CSV scans"),
                configRow("Per-Item Timeout", config.perItemTimeoutMs() + " ms", "Items exceeding this limit are finalized once as Timed Out"),
                configRow("Cancellation Grace Window", config.cancelGraceMs() + " ms", "Wait period for cooperative worker stop before interrupt"),
                configRow("Session History Capacity", historyCap + " batches", "Bounded in-memory storage; clears when the application closes")
        );

        Label explanation = new Label(
                "Engine concurrency parameters are read-only while running so active worker threads, queue permits, "
                        + "and in-memory history snapshots remain lifecycle-safe."
        );
        explanation.getStyleClass().add("muted-text");
        explanation.setWrapText(true);

        card.getChildren().addAll(header, rows, explanation);
        return card;
    }

    private HBox configRow(String name, String value, String detail) {
        HBox row = new HBox(12);
        row.getStyleClass().add("settings-row");
        row.setAlignment(Pos.CENTER_LEFT);

        VBox left = new VBox(2);
        HBox.setHgrow(left, Priority.ALWAYS);
        Label n = new Label(name);
        n.getStyleClass().add("section-heading");
        Label d = new Label(detail);
        d.getStyleClass().add("muted-text");
        d.setWrapText(true);
        left.getChildren().addAll(n, d);

        Label val = new Label(value);
        val.getStyleClass().add("type-pill");
        val.setMinWidth(Region.USE_PREF_SIZE);

        row.getChildren().addAll(left, val);
        return row;
    }

    private void saveApiKey() {
        String key = apiKeyField.getText() == null ? "" : apiKeyField.getText().trim();
        if (key.isEmpty()) {
            showAiNotice("Enter a Groq API key before saving, or use Clear Stored Key to remove it.", "notice-error");
            apiKeyField.requestFocus();
            return;
        }
        GroqAiService.getInstance().setApiKey(key);
        apiKeyField.clear();
        refresh();
        showAiNotice("Groq API key saved. Optional on-demand AI explanations are now enabled.", "notice-success");
        if (onAiConfigChanged != null) {
            onAiConfigChanged.run();
        }
    }

    private void confirmAndClearApiKey() {
        Alert confirm = new Alert(Alert.AlertType.CONFIRMATION);
        confirm.setTitle("Clear Groq API Key");
        confirm.setHeaderText("Remove the stored Groq API key?");
        confirm.setContentText("SIFT will continue running local rule-based analysis offline without AI explanations.");
        HistoryView.applySiftDialogStyle(confirm);

        Optional<ButtonType> choice = confirm.showAndWait();
        if (choice.isPresent() && choice.get() == ButtonType.OK) {
            GroqAiService.getInstance().setApiKey("");
            apiKeyField.clear();
            refresh();
            showAiNotice("Stored Groq API key cleared.", "notice-info");
            if (onAiConfigChanged != null) {
                onAiConfigChanged.run();
            }
        }
    }

    private void showAiNotice(String text, String styleClass) {
        boolean show = text != null && !text.isBlank();
        aiNoticeLabel.getStyleClass().removeAll("notice-info", "notice-warning", "notice-error", "notice-success");
        if (show) {
            aiNoticeLabel.getStyleClass().add(styleClass);
            aiNoticeLabel.setText(text);
        } else {
            aiNoticeLabel.setText("");
        }
        aiNoticeLabel.setVisible(show);
        aiNoticeLabel.setManaged(show);
    }

    public void refresh() {
        boolean configured = controller.isAiConfigured();
        aiStatusBadge.getStyleClass().setAll("outcome-badge", configured ? "outcome-completed" : "outcome-neutral");
        aiStatusBadge.setText(configured ? "Configured" : "Not Configured");
        clearKeyBtn.setDisable(!configured);

        boolean light = lightModeSupplier != null && lightModeSupplier.getAsBoolean();
        themeStatusBadge.getStyleClass().setAll("type-pill");
        themeStatusBadge.setText(light ? "Light Mode" : "Dark Mode");
        darkThemeBtn.getStyleClass().remove("mode-tab-active");
        lightThemeBtn.getStyleClass().remove("mode-tab-active");
        if (light) {
            lightThemeBtn.getStyleClass().add("mode-tab-active");
        } else {
            darkThemeBtn.getStyleClass().add("mode-tab-active");
        }
    }
}
