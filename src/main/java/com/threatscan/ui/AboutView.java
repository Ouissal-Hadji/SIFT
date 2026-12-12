package com.threatscan.ui;

import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.image.ImageView;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;

/**
 * Concise About screen presenting the official SIFT identity, how local analysis works,
 * technology stack, and original P1-P4 team responsibilities.
 */
public class AboutView extends ScrollPane {

    public AboutView() {
        getStyleClass().add("main-scroll");
        setFitToWidth(true);

        VBox container = new VBox(18);
        container.getStyleClass().add("page-container");
        container.setMaxWidth(880);

        container.getChildren().addAll(
                buildBrandCard(),
                buildCapabilitiesCard(),
                buildStackAndTeamCard()
        );

        VBox wrapper = new VBox(container);
        wrapper.setAlignment(Pos.TOP_CENTER);
        wrapper.setStyle("-fx-background-color: transparent;");
        setContent(wrapper);
    }

    private HBox buildBrandCard() {
        HBox card = new HBox(24);
        card.getStyleClass().add("hero-stage");
        card.setAlignment(Pos.CENTER_LEFT);

        VBox text = new VBox(8);
        HBox.setHgrow(text, Priority.ALWAYS);

        ImageView logo = SiftAssets.createLogoView(46);
        HBox logoWrap = new HBox(logo);
        logoWrap.getStyleClass().add("brand-logo-wrap");
        logoWrap.setAlignment(Pos.CENTER_LEFT);
        logoWrap.setMaxWidth(Region.USE_PREF_SIZE);

        Label tagline = new Label("Scan. Understand. Stay Safe.");
        tagline.getStyleClass().add("hero-tagline");

        Label version = new Label("Version 1.0-SNAPSHOT  |  Desktop Threat Analyzer");
        version.getStyleClass().add("muted-text");

        Label summary = new Label(
                "SIFT inspects website URLs, pasted messages, and CSV batches locally using deterministic Java detection rules "
                        + "and a bounded multi-threaded engine. Optional Groq AI explanations can be requested on demand "
                        + "without overriding rule classifications."
        );
        summary.getStyleClass().add("body-text");
        summary.setWrapText(true);

        text.getChildren().addAll(logoWrap, tagline, version, summary);

        ImageView mascot = SiftAssets.createMascotView(118);
        card.getChildren().addAll(text, mascot);
        return card;
    }

    private VBox buildCapabilitiesCard() {
        VBox card = new VBox(10);
        card.getStyleClass().add("surface-card");

        Label title = new Label("How SIFT Evaluates Input");
        title.getStyleClass().add("card-title");

        card.getChildren().addAll(
                title,
                infoRow("Local Rule-Based Analysis",
                        "Evaluates URL structure and message phishing signals deterministically on your machine. Additive scores map to Low Risk (0-2), Medium Risk (3-5), and High Risk (6+)."),
                infoRow("Honest Unverified Outcomes",
                        "Items that fail validation, time out, or are cancelled are never reported as Low Risk. They are marked Not Verified with their exact terminal outcome."),
                infoRow("Concurrent CSV Processing",
                        "Large CSV files are processed concurrently across a bounded ThreadPoolExecutor with semaphore admission control, per-item timeouts, and non-blocking cancellation."),
                infoRow("Optional Groq AI",
                        "When configured in Settings, Groq AI provides plain-language explanations and next steps on demand from matched local rule indicators.")
        );
        return card;
    }

    private VBox buildStackAndTeamCard() {
        VBox card = new VBox(12);
        card.getStyleClass().add("surface-card");

        Label techTitle = new Label("Technology Stack");
        techTitle.getStyleClass().add("card-title");

        FlowPane chips = new FlowPane(8, 8);
        chips.getChildren().addAll(
                chip("Java 17"),
                chip("JavaFX 21.0.5"),
                chip("Maven"),
                chip("java.util.concurrent"),
                chip("JUnit 5")
        );

        Region divider = new Region();
        divider.getStyleClass().add("info-divider");
        VBox.setMargin(divider, new Insets(4, 0, 4, 0));

        Label teamTitle = new Label("Project Architecture & Responsibilities");
        teamTitle.getStyleClass().add("card-title");

        Label courseNote = new Label("Concurrency Programming Project (2026-2027), Universite Abdelhamid Mehri, Constantine 2");
        courseNote.getStyleClass().add("muted-text");
        courseNote.setWrapText(true);

        VBox roles = new VBox(8,
                roleRow("P1", "User Interface", "JavaFX desktop workspace, navigation, live progress, cancellation controls, results tables, and SIFT visual design."),
                roleRow("P2", "Core Architecture, Concurrency & AI", "Shared models, bounded concurrent AnalysisService, ScanHistoryService, AnalysisController, benchmarks, and optional Groq AI integration."),
                roleRow("P3", "Validation & CSV Parsing", "InputValidator, CsvParserService (UTF-8, comma/semicolon delimiters, invalid-row preservation), and custom exceptions."),
                roleRow("P4", "Detection Engine", "Thread-safe RuleBasedAnalyzer, UrlRules, MessageRules, and ScoreMapper with deterministic rule scoring.")
        );

        card.getChildren().addAll(techTitle, chips, divider, teamTitle, courseNote, roles);
        return card;
    }

    private VBox infoRow(String heading, String body) {
        VBox row = new VBox(3);
        row.getStyleClass().add("settings-row");

        Label h = new Label(heading);
        h.getStyleClass().add("section-heading");

        Label b = new Label(body);
        b.getStyleClass().add("body-text");
        b.setWrapText(true);

        row.getChildren().addAll(h, b);
        return row;
    }

    private HBox roleRow(String code, String title, String desc) {
        HBox row = new HBox(12);
        row.getStyleClass().add("settings-row");
        row.setAlignment(Pos.TOP_LEFT);

        Label badge = new Label(code);
        badge.getStyleClass().add("type-pill");
        badge.setMinWidth(38);
        badge.setAlignment(Pos.CENTER);

        VBox text = new VBox(2);
        HBox.setHgrow(text, Priority.ALWAYS);
        Label t = new Label(title);
        t.getStyleClass().add("section-heading");
        Label d = new Label(desc);
        d.getStyleClass().add("body-text");
        d.setWrapText(true);
        text.getChildren().addAll(t, d);

        row.getChildren().addAll(badge, text);
        return row;
    }

    private Label chip(String text) {
        Label l = new Label(text);
        l.getStyleClass().add("type-pill");
        return l;
    }
}
