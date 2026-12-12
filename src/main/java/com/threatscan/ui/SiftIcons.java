package com.threatscan.ui;

import javafx.scene.Node;
import javafx.scene.layout.Region;
import javafx.scene.shape.SVGPath;

/**
 * Lightweight, monochrome vector UI icon set built on JavaFX {@link SVGPath}.
 * Used strictly for interface controls, navigation, and risk indicators (never as a logo substitute).
 */
public final class SiftIcons {

    // 24x24 viewBox stroke-style icon paths (clean geometric paths, zero emoji, zero sparkle glyphs)
    private static final String PATH_HOME =
            "M3 10.5L12 3l9 7.5V20a1 1 0 0 1-1 1h-5.5v-6.5h-5V21H4a1 1 0 0 1-1-1v-9.5z";
    private static final String PATH_ANALYZE =
            "M11 4a7 7 0 1 0 4.9 12l4.3 4.3 1.4-1.4-4.3-4.3A7 7 0 0 0 11 4zm0 2a5 5 0 1 1 0 10 5 5 0 0 1 0-10z";
    private static final String PATH_CSV =
            "M6 2h8l5 5v13a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zm7 1.5V8h4.5L13 3.5zM7 11h10v1.6H7V11zm0 3.5h10v1.6H7v-1.6zm0 3.5h6v1.6H7V18z";
    private static final String PATH_LIVE =
            "M3 12h4l2.5-6.5L13.5 18l2.5-6H21v2h-3.6l-3.9 8.2L9.5 10.1 8.4 14H3v-2z";
    private static final String PATH_HISTORY =
            "M12 4a8 8 0 1 0 7.75 10h-2.1A6 6 0 1 1 12 6a5.9 5.9 0 0 1 4.22 1.78L13.5 10.5H20V4l-2.36 2.36A7.96 7.96 0 0 0 12 4zm-1 4v5l4 2.4 1-1.65-3-1.8V8h-2z";
    private static final String PATH_SETTINGS =
            "M19.14 12.94c.04-.31.06-.63.06-.94s-.02-.63-.06-.94l2.03-1.58a.5.5 0 0 0 .12-.64l-1.92-3.32a.5.5 0 0 0-.61-.22l-2.39.96a7.2 7.2 0 0 0-1.62-.94l-.36-2.54a.48.48 0 0 0-.48-.41h-3.84a.48.48 0 0 0-.48.41l-.36 2.54c-.58.24-1.12.56-1.62.94l-2.39-.96a.5.5 0 0 0-.61.22L2.71 8.84a.5.5 0 0 0 .12.64l2.03 1.58c-.04.31-.06.63-.06.94s.02.63.06.94l-2.03 1.58a.5.5 0 0 0-.12.64l1.92 3.32c.13.22.39.31.61.22l2.39-.96c.5.38 1.04.7 1.62.94l.36 2.54c.04.24.24.41.48.41h3.84c.24 0 .44-.17.48-.41l.36-2.54c.58-.24 1.12-.56 1.62-.94l2.39.96c.22.09.48 0 .61-.22l1.92-3.32a.5.5 0 0 0-.12-.64l-2.03-1.58zM12 15.5A3.5 3.5 0 1 1 12 8.5a3.5 3.5 0 0 1 0 7z";
    private static final String PATH_ABOUT =
            "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 15h-2v-6h2v6zm0-8h-2V7h2v2z";
    private static final String PATH_GLOBE =
            "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm6.93 6h-3.17a15.6 15.6 0 0 0-1.38-3.56A8.03 8.03 0 0 1 18.93 8zM12 4.04c.83 1.2 1.48 2.53 1.91 3.96h-3.82c.43-1.43 1.08-2.76 1.91-3.96zM4.26 14a8.2 8.2 0 0 1 0-4h3.38a16.5 16.5 0 0 0-.14 2c0 .68.05 1.35.14 2H4.26zm.81 2h3.17c.32 1.25.78 2.45 1.38 3.56A8.03 8.03 0 0 1 5.07 16zm3.17-8H5.07a8.03 8.03 0 0 1 4.55-3.56A15.6 15.6 0 0 0 8.24 8zM12 19.96c-.83-1.2-1.48-2.53-1.91-3.96h3.82c-.43 1.43-1.08 2.76-1.91 3.96zM14.34 14H9.66a14.7 14.7 0 0 1-.16-2c0-.68.06-1.35.16-2h4.68c.1.65.16 1.32.16 2s-.06 1.35-.16 2zm.04 5.56c.6-1.11 1.06-2.31 1.38-3.56h3.17a8.03 8.03 0 0 1-4.55 3.56zM16.36 14c.09-.65.14-1.32.14-2s-.05-1.35-.14-2h3.38a8.2 8.2 0 0 1 0 4h-3.38z";
    private static final String PATH_LINK =
            "M10.59 13.41a1 1 0 0 0 1.41 0l3.59-3.59a3 3 0 0 0-4.24-4.24l-1.8 1.8 1.41 1.41 1.8-1.8a1 1 0 0 1 1.41 1.41l-3.59 3.59a1 1 0 0 0 0 1.42zm2.82-2.82a1 1 0 0 0-1.41 0l-3.59 3.59a3 3 0 1 0 4.24 4.24l1.8-1.8-1.41-1.41-1.8 1.8a1 1 0 0 1-1.41-1.41l3.59-3.59a1 1 0 0 0 0-1.42z";
    private static final String PATH_MESSAGE =
            "M4 4h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H8l-4 4V6a2 2 0 0 1 2-2zm2 4v2h12V8H6zm0 4v2h8v-2H6z";
    private static final String PATH_UPLOAD =
            "M12 3l5 5h-3.5v6h-3V8H7l5-5zm-7 14h14v2a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-2z";
    private static final String PATH_PLAY =
            "M8 5.14v13.72a1 1 0 0 0 1.52.85l10.8-6.86a1 1 0 0 0 0-1.7L9.52 4.29A1 1 0 0 0 8 5.14z";
    private static final String PATH_STOP =
            "M6 6h12v12H6z";
    private static final String PATH_SHIELD_CHECK =
            "M12 2L4 5.5v5.8c0 5.1 3.4 9.8 8 11.2 4.6-1.4 8-6.1 8-11.2V5.5L12 2zm-1.2 13.4L7.3 12l1.4-1.4 2.1 2.1 4.9-4.9 1.4 1.4-6.3 6.2z";
    private static final String PATH_WARNING =
            "M12 2.5L1.8 20.5a1 1 0 0 0 .87 1.5h18.66a1 1 0 0 0 .87-1.5L12 2.5zm1 15.5h-2v-2h2v2zm0-4h-2V9h2v5z";
    private static final String PATH_ALERT =
            "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z";
    private static final String PATH_NEUTRAL =
            "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm5 11H7v-2h10v2z";
    private static final String PATH_AI =
            "M9 2v2H7a3 3 0 0 0-3 3v2H2v2h2v2H2v2h2v2a3 3 0 0 0 3 3h2v2h2v-2h2v2h2v-2h2a3 3 0 0 0 3-3v-2h2v-2h-2v-2h2V9h-2V7a3 3 0 0 0-3-3h-2V2h-2v2h-2V2H9zm-2 4h10a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1zm2 3v6h6V9H9z";
    private static final String PATH_KEY =
            "M7.5 14a4.5 4.5 0 1 1 4.24-6H22v3h-2v2h-2v-2h-2v2h-2v-2h-2.26A4.5 4.5 0 0 1 7.5 14zm0-6a1.5 1.5 0 1 0 0 3 1.5 1.5 0 0 0 0-3z";
    private static final String PATH_TRASH =
            "M9 3h6l1 2h4v2H4V5h4l1-2zm-3 6h12l-1 11a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2L6 9zm4 2v8h1.5v-8H10zm3.5 0v8H15v-8h-1.5z";
    private static final String PATH_CLOCK =
            "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm1 5v5.4l3.8 2.2-1 1.7L11 13.5V7h2z";
    private static final String PATH_ARROW_RIGHT =
            "M5 11h11.17l-4.58-4.59L13 5l7 7-7 7-1.41-1.41L16.17 13H5v-2z";
    private static final String PATH_SUN =
            "M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10zm0-5h-1v3h2V2h-1zm0 17h-1v3h2v-3h-1zM2 11v2h3v-2H2zm17 0v2h3v-2h-3zM4.93 5.64l2.12 2.12 1.41-1.41-2.12-2.12-1.41 1.41zm12.73 12.73l2.12 2.12 1.41-1.41-2.12-2.12-1.41 1.41zM19.07 5.64l-1.41-1.41-2.12 2.12 1.41 1.41 2.12-2.12zM6.34 18.36l-1.41-1.41-2.12 2.12 1.41 1.41 2.12-2.12z";
    private static final String PATH_MOON =
            "M12.3 3a9 9 0 1 0 8.7 11.4A7 7 0 0 1 12.3 3z";

    private SiftIcons() {
    }

    public static Node home(double size)        { return icon(PATH_HOME, size, "sift-icon"); }
    public static Node analyze(double size)     { return icon(PATH_ANALYZE, size, "sift-icon"); }
    public static Node csv(double size)         { return icon(PATH_CSV, size, "sift-icon"); }
    public static Node live(double size)        { return icon(PATH_LIVE, size, "sift-icon"); }
    public static Node history(double size)     { return icon(PATH_HISTORY, size, "sift-icon"); }
    public static Node settings(double size)    { return icon(PATH_SETTINGS, size, "sift-icon"); }
    public static Node about(double size)       { return icon(PATH_ABOUT, size, "sift-icon"); }
    public static Node globe(double size)       { return icon(PATH_GLOBE, size, "sift-icon"); }
    public static Node link(double size)        { return icon(PATH_LINK, size, "sift-icon"); }
    public static Node message(double size)     { return icon(PATH_MESSAGE, size, "sift-icon"); }
    public static Node upload(double size)      { return icon(PATH_UPLOAD, size, "sift-icon"); }
    public static Node play(double size)        { return icon(PATH_PLAY, size, "sift-icon"); }
    public static Node stop(double size)        { return icon(PATH_STOP, size, "sift-icon"); }
    public static Node shieldCheck(double size) { return icon(PATH_SHIELD_CHECK, size, "sift-icon"); }
    public static Node warning(double size)     { return icon(PATH_WARNING, size, "sift-icon"); }
    public static Node alert(double size)       { return icon(PATH_ALERT, size, "sift-icon"); }
    public static Node neutral(double size)     { return icon(PATH_NEUTRAL, size, "sift-icon"); }
    public static Node ai(double size)          { return icon(PATH_AI, size, "sift-icon"); }
    public static Node key(double size)         { return icon(PATH_KEY, size, "sift-icon"); }
    public static Node trash(double size)       { return icon(PATH_TRASH, size, "sift-icon"); }
    public static Node clock(double size)       { return icon(PATH_CLOCK, size, "sift-icon"); }
    public static Node arrowRight(double size)  { return icon(PATH_ARROW_RIGHT, size, "sift-icon"); }
    public static Node sun(double size)         { return icon(PATH_SUN, size, "sift-icon"); }
    public static Node moon(double size)        { return icon(PATH_MOON, size, "sift-icon"); }

    public static Region icon(String pathData, double size, String... styleClasses) {
        SVGPath svg = new SVGPath();
        svg.setContent(pathData);
        Region region = new Region();
        region.setShape(svg);
        region.setScaleShape(true);
        region.setCenterShape(true);
        region.setMinSize(size, size);
        region.setPrefSize(size, size);
        region.setMaxSize(size, size);
        region.getStyleClass().addAll(styleClasses);
        return region;
    }
}
