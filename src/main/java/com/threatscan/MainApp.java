package com.threatscan;

import javafx.application.Application;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.stage.Stage;

public class MainApp extends Application {
    @Override
    public void start(Stage stage) {
        stage.setTitle("ThreatScan");
        stage.setScene(new Scene(new Label("ThreatScan - environment OK"), 900, 600));
        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}