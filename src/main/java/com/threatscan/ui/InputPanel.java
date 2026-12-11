package com.threatscan.ui;

import com.threatscan.model.InputType;
import com.threatscan.service.InputValidator;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.input.Dragboard;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.util.List;
import java.util.Locale;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * Primary multi-mode input panel supporting three clear workflows:
 * URL analysis, Message analysis, and CSV File batch upload (drag-and-drop + file chooser).
 */
public class InputPanel extends VBox {

    public enum Mode {
        URL, MESSAGE, CSV
    }

    private final Button urlTab = new Button("URL");
    private final Button messageTab = new Button("Message");
    private final Button csvTab = new Button("CSV File");

    private final VBox urlSection = new VBox(10);
    private final TextField urlField = new TextField();
    private final Button urlAnalyzeBtn = new Button("Analyze");
    private final Button urlClearBtn = new Button("Clear");
    private final Button urlCancelBtn = new Button("Cancel");

    private final VBox messageSection = new VBox(10);
    private final TextArea messageArea = new TextArea();
    private final Label charCountLabel = new Label("0 / " + InputValidator.MAX_LENGTH + " characters");
    private final Button messageAnalyzeBtn = new Button("Analyze Message");
    private final Button messageClearBtn = new Button("Clear");
    private final Button messageCancelBtn = new Button("Cancel");

    private final VBox csvSection = new VBox(12);
    private final VBox dropzone = new VBox(8);
    private final Label selectedFileLabel = new Label("No CSV file selected yet.");
    private final Button chooseCsvBtn = new Button("Choose CSV File");
    private final Button runCsvBtn = new Button("Start CSV Scan");
    private final Button clearCsvBtn = new Button("Clear File");
    private final Button csvCancelBtn = new Button("Cancel");

    private final Label noticeLabel = new Label();

    private Mode activeMode = Mode.URL;
    private File selectedCsvFile;
    private boolean busy;

    private BiConsumer<String, InputType> analyzeAction;
    private Consumer<File> browseAction;
    private Runnable clearAction;
    private Runnable cancelAction;

    public InputPanel() {
        getStyleClass().add("surface-card");
        setSpacing(16);

        HBox tabBar = buildModeTabs();
        buildUrlSection();
        buildMessageSection();
        buildCsvSection();

        noticeLabel.setWrapText(true);
        noticeLabel.setMaxWidth(Double.MAX_VALUE);
        noticeLabel.setVisible(false);
        noticeLabel.setManaged(false);

        getChildren().addAll(tabBar, urlSection, messageSection, csvSection, noticeLabel);
        setMode(Mode.URL);
    }

    private HBox buildModeTabs() {
        urlTab.setGraphic(SiftIcons.globe(16));
        messageTab.setGraphic(SiftIcons.message(16));
        csvTab.setGraphic(SiftIcons.csv(16));

        urlTab.getStyleClass().add("mode-tab");
        messageTab.getStyleClass().add("mode-tab");
        csvTab.getStyleClass().add("mode-tab");

        urlTab.setMinWidth(Region.USE_PREF_SIZE);
        messageTab.setMinWidth(Region.USE_PREF_SIZE);
        csvTab.setMinWidth(Region.USE_PREF_SIZE);
        urlTab.setMaxWidth(Double.MAX_VALUE);
        messageTab.setMaxWidth(Double.MAX_VALUE);
        csvTab.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(urlTab, Priority.ALWAYS);
        HBox.setHgrow(messageTab, Priority.ALWAYS);
        HBox.setHgrow(csvTab, Priority.ALWAYS);

        urlTab.setOnAction(e -> setMode(Mode.URL));
        messageTab.setOnAction(e -> setMode(Mode.MESSAGE));
        csvTab.setOnAction(e -> setMode(Mode.CSV));

        HBox bar = new HBox(4, urlTab, messageTab, csvTab);
        bar.getStyleClass().add("mode-tab-bar");
        return bar;
    }

    private void buildUrlSection() {
        Node linkIcon = SiftIcons.link(16);
        linkIcon.getStyleClass().add("icon-cyan");

        urlField.setPromptText("Enter a URL to analyze...");
        HBox.setHgrow(urlField, Priority.ALWAYS);
        urlField.setOnAction(e -> submitUrl());

        HBox urlBox = new HBox(10, linkIcon, urlField);
        urlBox.getStyleClass().add("url-input-box");
        urlBox.setAlignment(Pos.CENTER_LEFT);
        HBox.setHgrow(urlBox, Priority.ALWAYS);
        urlField.focusedProperty().addListener((obs, was, focused) -> {
            urlBox.getStyleClass().remove("url-input-box-focused");
            if (focused) {
                urlBox.getStyleClass().add("url-input-box-focused");
            }
        });

        urlAnalyzeBtn.setGraphic(SiftIcons.play(14));
        urlAnalyzeBtn.getStyleClass().add("btn-primary");
        urlAnalyzeBtn.setMinWidth(Region.USE_PREF_SIZE);
        urlAnalyzeBtn.setOnAction(e -> submitUrl());

        urlClearBtn.getStyleClass().add("btn-quiet");
        urlClearBtn.setMinWidth(Region.USE_PREF_SIZE);
        urlClearBtn.setOnAction(e -> {
            urlField.clear();
            clearNotice();
            if (clearAction != null) {
                clearAction.run();
            }
        });

        urlCancelBtn.setGraphic(SiftIcons.stop(13));
        urlCancelBtn.getStyleClass().add("btn-danger");
        urlCancelBtn.setMinWidth(Region.USE_PREF_SIZE);
        urlCancelBtn.setVisible(false);
        urlCancelBtn.setManaged(false);
        urlCancelBtn.setOnAction(e -> triggerCancel());

        HBox inputRow = new HBox(10, urlBox, urlAnalyzeBtn, urlClearBtn, urlCancelBtn);
        inputRow.setAlignment(Pos.CENTER_LEFT);

        Label hint = new Label("Example: https://example.com  |  Evaluated locally using SIFT URL rules.");
        hint.getStyleClass().add("muted-text");
        hint.setWrapText(true);

        urlSection.getChildren().addAll(inputRow, hint);
    }

    private void buildMessageSection() {
        HBox labelRow = new HBox(8);
        labelRow.setAlignment(Pos.CENTER_LEFT);
        Label label = new Label("Message Content");
        label.getStyleClass().add("field-label");
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        charCountLabel.getStyleClass().add("muted-text");
        labelRow.getChildren().addAll(label, spacer, charCountLabel);

        messageArea.setPromptText("Paste a suspicious email, SMS, or chat message here...");
        messageArea.setWrapText(true);
        messageArea.setPrefRowCount(4);
        messageArea.textProperty().addListener((obs, o, n) -> {
            int len = n == null ? 0 : n.length();
            charCountLabel.setText(len + " / " + InputValidator.MAX_LENGTH + " characters");
        });

        messageAnalyzeBtn.setGraphic(SiftIcons.play(14));
        messageAnalyzeBtn.getStyleClass().add("btn-primary");
        messageAnalyzeBtn.setOnAction(e -> submitMessage());

        messageClearBtn.getStyleClass().add("btn-quiet");
        messageClearBtn.setOnAction(e -> {
            messageArea.clear();
            clearNotice();
            if (clearAction != null) {
                clearAction.run();
            }
        });

        messageCancelBtn.setGraphic(SiftIcons.stop(13));
        messageCancelBtn.getStyleClass().add("btn-danger");
        messageCancelBtn.setVisible(false);
        messageCancelBtn.setManaged(false);
        messageCancelBtn.setOnAction(e -> triggerCancel());

        HBox actions = new HBox(10, messageAnalyzeBtn, messageClearBtn, messageCancelBtn);
        actions.setAlignment(Pos.CENTER_LEFT);

        Label hint = new Label("Tip: Do not paste personal passwords, private keys, or sensitive credentials.");
        hint.getStyleClass().add("muted-text");
        hint.setWrapText(true);

        messageSection.getChildren().addAll(labelRow, messageArea, actions, hint);
    }

    private void buildCsvSection() {
        Node uploadIcon = SiftIcons.upload(28);
        uploadIcon.getStyleClass().add("icon-cyan");

        Label dropTitle = new Label("Drag & drop your CSV file here");
        dropTitle.getStyleClass().add("card-title");

        Label dropSub = new Label("or click to browse");
        dropSub.getStyleClass().add("muted-text");

        chooseCsvBtn.setText("Choose File");
        chooseCsvBtn.setGraphic(SiftIcons.csv(15));
        chooseCsvBtn.getStyleClass().addAll("btn-secondary", "btn-compact");
        chooseCsvBtn.setMinWidth(Region.USE_PREF_SIZE);
        chooseCsvBtn.setOnAction(e -> openCsvChooser());

        dropzone.getStyleClass().add("dropzone");
        dropzone.getChildren().addAll(uploadIcon, dropTitle, dropSub, chooseCsvBtn);
        configureDragAndDrop(dropzone);

        selectedFileLabel.getStyleClass().add("body-text");
        selectedFileLabel.setWrapText(true);

        runCsvBtn.setGraphic(SiftIcons.play(14));
        runCsvBtn.getStyleClass().add("btn-primary");
        runCsvBtn.setDisable(true);
        runCsvBtn.setOnAction(e -> submitCsv());

        clearCsvBtn.getStyleClass().add("btn-quiet");
        clearCsvBtn.setDisable(true);
        clearCsvBtn.setOnAction(e -> {
            setSelectedCsvFile(null);
            clearNotice();
        });

        csvCancelBtn.setGraphic(SiftIcons.stop(13));
        csvCancelBtn.getStyleClass().add("btn-danger");
        csvCancelBtn.setVisible(false);
        csvCancelBtn.setManaged(false);
        csvCancelBtn.setOnAction(e -> triggerCancel());

        HBox actions = new HBox(10, runCsvBtn, clearCsvBtn, csvCancelBtn);
        actions.setAlignment(Pos.CENTER_LEFT);

        VBox formatGuide = createCsvFormatGuide();

        csvSection.getChildren().addAll(dropzone, selectedFileLabel, actions, formatGuide);
    }

    /** Creates a concise, accurate guide matching {@code CsvParserService} format rules. */
    public static VBox createCsvFormatGuide() {
        VBox box = new VBox(4);
        box.getStyleClass().add("csv-format-box");

        Label heading = new Label("Expected CSV Format (UTF-8)");
        heading.getStyleClass().add("field-label");
        heading.setWrapText(true);

        Label details = new Label(
                "Header columns: type (URL or MESSAGE) and content. Delimiter: comma or semicolon. Invalid rows stay Not Verified."
        );
        details.getStyleClass().add("muted-text");
        details.setWrapText(true);
        details.setMinHeight(Region.USE_PREF_SIZE);

        Label example = new Label(
                "type,content\nURL,https://example.edu\nMESSAGE,\"Verify your account\""
        );
        example.getStyleClass().add("mono-text");
        example.setWrapText(true);
        example.setMinHeight(Region.USE_PREF_SIZE);

        box.getChildren().addAll(heading, details, example);
        return box;
    }

    private void configureDragAndDrop(VBox target) {
        target.setOnDragOver(event -> {
            Dragboard db = event.getDragboard();
            if (!busy && db.hasFiles() && hasCsvFile(db.getFiles())) {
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
            boolean success = false;
            if (!busy && db.hasFiles()) {
                File csv = firstCsvFile(db.getFiles());
                if (csv != null) {
                    setSelectedCsvFile(csv);
                    clearNotice();
                    success = true;
                } else {
                    showError("Please drop a valid .csv file.");
                }
            }
            event.setDropCompleted(success);
            event.consume();
        });
    }

    private void openCsvChooser() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Select a CSV File for SIFT");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV files (*.csv)", "*.csv"));
        File file = chooser.showOpenDialog(getScene() == null ? null : getScene().getWindow());
        if (file != null) {
            setSelectedCsvFile(file);
            clearNotice();
        }
    }

    public void setSelectedCsvFile(File file) {
        this.selectedCsvFile = file;
        if (file == null) {
            selectedFileLabel.setText("No CSV file selected yet.");
            runCsvBtn.setDisable(true);
            clearCsvBtn.setDisable(true);
        } else {
            selectedFileLabel.setText("Selected file: " + file.getName() + " (" + formatFileSize(file.length()) + ")");
            runCsvBtn.setDisable(busy);
            clearCsvBtn.setDisable(busy);
        }
    }

    private void submitUrl() {
        String text = urlField.getText() == null ? "" : urlField.getText().trim();
        if (text.isEmpty()) {
            showError("Please enter a website URL starting with http:// or https://.");
            urlField.requestFocus();
            return;
        }
        clearNotice();
        if (analyzeAction != null) {
            setBusy(true);
            analyzeAction.accept(text, InputType.URL);
        }
    }

    private void submitMessage() {
        String text = messageArea.getText() == null ? "" : messageArea.getText().trim();
        if (text.isEmpty()) {
            showError("Please paste a message before starting analysis.");
            messageArea.requestFocus();
            return;
        }
        clearNotice();
        if (analyzeAction != null) {
            setBusy(true);
            analyzeAction.accept(text, InputType.MESSAGE);
        }
    }

    private void submitCsv() {
        if (selectedCsvFile == null) {
            showError("Choose or drop a .csv file first.");
            return;
        }
        clearNotice();
        if (browseAction != null) {
            setBusy(true);
            browseAction.accept(selectedCsvFile);
        }
    }

    private void triggerCancel() {
        setCancelling();
        if (cancelAction != null) {
            cancelAction.run();
        }
    }

    public void setMode(Mode mode) {
        this.activeMode = mode == null ? Mode.URL : mode;
        setVisibleSection(urlSection, activeMode == Mode.URL);
        setVisibleSection(messageSection, activeMode == Mode.MESSAGE);
        setVisibleSection(csvSection, activeMode == Mode.CSV);

        toggleTab(urlTab, activeMode == Mode.URL);
        toggleTab(messageTab, activeMode == Mode.MESSAGE);
        toggleTab(csvTab, activeMode == Mode.CSV);
        clearNotice();
    }

    public Mode getMode() {
        return activeMode;
    }

    private static void setVisibleSection(Node node, boolean visible) {
        node.setVisible(visible);
        node.setManaged(visible);
    }

    private static void toggleTab(Button tab, boolean active) {
        tab.getStyleClass().remove("mode-tab-active");
        if (active) {
            tab.getStyleClass().add("mode-tab-active");
        }
    }

    public void setOnAnalyze(BiConsumer<String, InputType> action) {
        this.analyzeAction = action;
    }

    public void setOnBrowseCsv(Consumer<File> action) {
        this.browseAction = action;
    }

    public void setOnClear(Runnable action) {
        this.clearAction = action;
    }

    public void setOnCancel(Runnable action) {
        this.cancelAction = action;
    }

    public void showMessage(String message) {
        showNotice(message, "notice-info");
    }

    public void showWarning(String message) {
        showNotice(message, "notice-warning");
    }

    public void showError(String message) {
        showNotice(message, "notice-error");
    }

    public void showSuccess(String message) {
        showNotice(message, "notice-success");
    }

    public void clearNotice() {
        noticeLabel.setText("");
        noticeLabel.setVisible(false);
        noticeLabel.setManaged(false);
    }

    private void showNotice(String message, String styleClass) {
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

    public void clearInput() {
        urlField.clear();
        messageArea.clear();
        setSelectedCsvFile(null);
        clearNotice();
    }

    public void setBusy(boolean busy) {
        this.busy = busy;
        urlAnalyzeBtn.setDisable(busy);
        messageAnalyzeBtn.setDisable(busy);
        chooseCsvBtn.setDisable(busy);
        runCsvBtn.setDisable(busy || selectedCsvFile == null);
        clearCsvBtn.setDisable(busy || selectedCsvFile == null);

        setCancelButtonState(urlCancelBtn, busy);
        setCancelButtonState(messageCancelBtn, busy);
        setCancelButtonState(csvCancelBtn, busy);
    }

    public void setCancelling() {
        disableCancelling(urlCancelBtn);
        disableCancelling(messageCancelBtn);
        disableCancelling(csvCancelBtn);
    }

    private static void setCancelButtonState(Button btn, boolean visible) {
        btn.setVisible(visible);
        btn.setManaged(visible);
        btn.setDisable(!visible);
        btn.setText("Cancel");
    }

    private static void disableCancelling(Button btn) {
        btn.setDisable(true);
        btn.setText("Cancelling...");
    }

    public static boolean hasCsvFile(List<File> files) {
        return firstCsvFile(files) != null;
    }

    public static File firstCsvFile(List<File> files) {
        if (files == null) {
            return null;
        }
        for (File f : files) {
            if (f != null && f.isFile() && f.getName().toLowerCase(Locale.ROOT).endsWith(".csv")) {
                return f;
            }
        }
        return null;
    }

    public static String formatFileSize(long bytes) {
        if (bytes < 1024L) {
            return bytes + " B";
        }
        if (bytes < 1024L * 1024L) {
            return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        }
        return String.format(Locale.ROOT, "%.2f MB", bytes / (1024.0 * 1024.0));
    }
}
