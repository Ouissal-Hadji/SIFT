package com.threatscan;

import com.threatscan.ui.MainView;
import javafx.application.Application;
import javafx.scene.Scene;
import javafx.stage.Stage;

import java.net.URL;

public class MainApp extends Application {

    private MainView mainView;

    @Override
    public void start(Stage stage) {

        mainView = new MainView();

        Scene scene = new Scene(mainView, 1180, 820);

        URL css = getClass().getResource("/styles.css");

        if (css != null) {
            scene.getStylesheets().add(css.toExternalForm());
        }

        stage.setTitle("ThreatScan - Security Dashboard");
        stage.setMinWidth(900);
        stage.setMinHeight(650);

        stage.setScene(scene);

        stage.setOnCloseRequest(event -> {
            if (mainView != null) {
                mainView.shutdown();
            }
        });

        stage.show();
    }

    public static void main(String[] args) {
        launch(args);
    }
}