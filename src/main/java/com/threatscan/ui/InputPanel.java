package com.threatscan.ui;

import com.threatscan.model.InputType;

import javafx.geometry.Insets;
import javafx.geometry.Pos;

import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;

import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import javafx.stage.FileChooser;
import javafx.util.StringConverter;

import java.io.File;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

public class InputPanel extends VBox {

    private final TextArea inputArea = new TextArea();

    private final ComboBox<InputType> typeBox =
            new ComboBox<>();

    private final Button analyzeButton =
            new Button("Analyze now");

    private final Button browseButton =
            new Button("＋ Import CSV");

    private final Button clearButton =
            new Button("Clear input");

    private final Button cancelButton =
            new Button("Cancel");

    private final Label messageLabel = new Label();

    private BiConsumer<String, InputType> analyzeAction;

    private Consumer<File> browseAction;

    private Runnable clearAction;

    private Runnable cancelAction;

    public InputPanel() {

        getStyleClass().add("panel");

        setPadding(new Insets(18));
        setSpacing(12);

        Label title = new Label("Start a new scan");
        title.getStyleClass().add("panel-title");

        Label hint = new Label(
                "Check a website link or a message"
        );

        hint.getStyleClass().add("hint");

        Label inputLabel = new Label(
                "What would you like to check?"
        );

        inputLabel.getStyleClass().add("field-label");

        inputArea.setPromptText(
                "Paste a website URL or suspicious message here..."
        );

        inputArea.setWrapText(true);
        inputArea.setPrefRowCount(3);

        inputArea.getStyleClass().add("scan-input");

        Label typeLabel = new Label("Content type");

        typeLabel.getStyleClass().add("field-label");

        typeBox.getItems().setAll(InputType.values());

        typeBox.setValue(InputType.URL);

        typeBox.setMaxWidth(Double.MAX_VALUE);

        typeBox.setConverter(new StringConverter<>() {

            @Override
            public String toString(InputType type) {

                if (type == null) {
                    return "";
                }

                return type == InputType.URL
                        ? "Website URL"
                        : "Text message";
            }

            @Override
            public InputType fromString(String value) {

                return "Text message".equalsIgnoreCase(value)
                        ? InputType.MESSAGE
                        : InputType.URL;
            }
        });

        GridPane fields = new GridPane();

        fields.setHgap(12);
        fields.setVgap(6);

        fields.add(inputLabel, 0, 0);
        fields.add(typeLabel, 1, 0);

        fields.add(inputArea, 0, 1);
        fields.add(typeBox, 1, 1);

        GridPane.setHgrow(inputArea, Priority.ALWAYS);
        GridPane.setHgrow(typeBox, Priority.ALWAYS);

        analyzeButton.getStyleClass().add("btn-primary");
        browseButton.getStyleClass().add("btn");
        clearButton.getStyleClass().add("btn-quiet");
        cancelButton.getStyleClass().add("btn-danger");

        cancelButton.setDisable(true);

        HBox actions = new HBox(
                9,
                analyzeButton,
                browseButton,
                clearButton,
                cancelButton
        );

        actions.setAlignment(Pos.CENTER_LEFT);

        messageLabel.getStyleClass().add("notice");

        messageLabel.setWrapText(true);
        messageLabel.setVisible(false);
        messageLabel.setManaged(false);

        Label safetyTip = new Label(
                "Tip: Never paste passwords, private keys, " +
                "or other confidential information."
        );

        safetyTip.getStyleClass().add("hint");

        getChildren().addAll(
                title,
                hint,
                fields,
                actions,
                messageLabel,
                safetyTip
        );

        

        analyzeButton.setOnAction(event -> {

            String text = inputArea.getText() == null
                    ? ""
                    : inputArea.getText().trim();

            if (text.isEmpty()) {

                showMessage(
                        "Please paste a URL or message before starting a scan."
                );

                inputArea.requestFocus();

                return;
            }

            if (analyzeAction != null) {

                setBusy(true);

                analyzeAction.accept(
                        text,
                        typeBox.getValue()
                );
            }
        });

    

        browseButton.setOnAction(event -> {

            FileChooser chooser = new FileChooser();

            chooser.setTitle("Select a CSV file");

            chooser.getExtensionFilters().add(
                    new FileChooser.ExtensionFilter(
                            "CSV files (*.csv)",
                            "*.csv"
                    )
            );

            File file = chooser.showOpenDialog(
                    getScene() == null
                            ? null
                            : getScene().getWindow()
            );

            if (file != null && browseAction != null) {

                setBusy(true);

                browseAction.accept(file);
            }
        });

        

        clearButton.setOnAction(event -> {

            clearInput();

            if (clearAction != null) {
                clearAction.run();
            }
        });

        

        cancelButton.setOnAction(event -> {

            if (cancelAction != null) {
                cancelAction.run();
            }
        });
    }

    public void setOnAnalyze(
            BiConsumer<String, InputType> action
    ) {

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

        messageLabel.setText(
                message == null ? "" : message
        );

        boolean show =
                message != null && !message.isBlank();

        messageLabel.setVisible(show);
        messageLabel.setManaged(show);
    }

    public void clearInput() {

        inputArea.clear();

        showMessage("");
    }

    public void setBusy(boolean busy) {

        analyzeButton.setDisable(busy);

        browseButton.setDisable(busy);

        cancelButton.setDisable(!busy);
    }

    public void setAnalyzeDisabled(boolean disabled) {

        analyzeButton.setDisable(disabled);
    }
}