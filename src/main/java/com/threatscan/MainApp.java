package com.threatscan;

import com.threatscan.ui.MainView;
import com.threatscan.ui.SiftAssets;
import javafx.application.Application;
import javafx.scene.Scene;
import javafx.scene.image.Image;
import javafx.stage.Stage;

import java.net.URL;

/**
 * Desktop entry point for SIFT (Scan. Understand. Stay Safe.).
 */
public class MainApp extends Application {

    private MainView mainView;

    @Override
    public void start(Stage stage) {
        mainView = new MainView();

        Scene scene = new Scene(mainView, 1340, 860);

        URL css = getClass().getResource("/styles.css");
        if (css != null) {
            scene.getStylesheets().add(css.toExternalForm());
        }

        Image appIcon = SiftAssets.getIconImage();
        if (appIcon != null) {
            stage.getIcons().add(appIcon);
        }

        stage.setTitle("SIFT - Smart Threat Analyzer");
        stage.setMinWidth(1024);
        stage.setMinHeight(700);
        stage.setScene(scene);

        stage.setOnCloseRequest(event -> {
            if (mainView != null) {
                mainView.shutdown();
            }
        });

        stage.show();
    }

    @Override
    public void stop() {
        if (mainView != null) {
            mainView.shutdown();
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
