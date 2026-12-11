package com.threatscan.ui;

import javafx.scene.image.Image;
import javafx.scene.image.ImageView;

import java.io.InputStream;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Centralized loader for the official SIFT PNG brand assets located under
 * {@code src/main/resources/images/}. Preserves aspect ratio, transparency, and smooth scaling.
 */
public final class SiftAssets {
    private static final Logger LOG = Logger.getLogger(SiftAssets.class.getName());

    private static final String LOGO_PATH = "/images/sift-logo.png";
    private static final String MASCOT_PATH = "/images/sift-mascot.png";
    private static final String ICON_PATH = "/images/sift-icon.png";

    private static Image logoImage;
    private static Image mascotImage;
    private static Image iconImage;

    private SiftAssets() {
    }

    public static Image getLogoImage() {
        if (logoImage == null) {
            logoImage = loadImage(LOGO_PATH);
        }
        return logoImage;
    }

    public static Image getMascotImage() {
        if (mascotImage == null) {
            mascotImage = loadImage(MASCOT_PATH);
        }
        return mascotImage;
    }

    public static Image getIconImage() {
        if (iconImage == null) {
            iconImage = loadImage(ICON_PATH);
        }
        return iconImage;
    }

    /** Creates a sharp, aspect-preserved ImageView for the main SIFT logo + wordmark. */
    public static ImageView createLogoView(double fitHeight) {
        ImageView view = new ImageView(getLogoImage());
        view.setFitHeight(fitHeight);
        view.setPreserveRatio(true);
        view.setSmooth(true);
        view.setCache(true);
        return view;
    }

    /** Creates a sharp, aspect-preserved ImageView for the standalone SIFT mascot sticker. */
    public static ImageView createMascotView(double fitHeight) {
        ImageView view = new ImageView(getMascotImage());
        view.setFitHeight(fitHeight);
        view.setPreserveRatio(true);
        view.setSmooth(true);
        view.setCache(true);
        return view;
    }

    /** Creates a sharp, aspect-preserved ImageView for the compact SIFT icon mark. */
    public static ImageView createIconView(double fitSize) {
        ImageView view = new ImageView(getIconImage());
        view.setFitWidth(fitSize);
        view.setFitHeight(fitSize);
        view.setPreserveRatio(true);
        view.setSmooth(true);
        view.setCache(true);
        return view;
    }

    private static Image loadImage(String resourcePath) {
        try (InputStream in = SiftAssets.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                LOG.log(Level.WARNING, "Missing SIFT image resource: " + resourcePath);
                return null;
            }
            return new Image(in);
        } catch (Exception e) {
            LOG.log(Level.WARNING, "Failed to load SIFT image resource: " + resourcePath, e);
            return null;
        }
    }
}
