package com.threatscan.ui;

import com.threatscan.model.RiskLevel;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Label;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Region;

/**
 * Shared semantic badges, icons, and plain-language labels for SIFT risk levels and scan outcomes.
 * Ensures consistent colors, icons, and non-misleading copy across every view.
 */
public final class SiftBadges {

    private SiftBadges() {
    }

    /** Creates an icon + label badge for a {@link RiskLevel}. Never communicates risk by color alone. */
    public static HBox createRiskBadge(RiskLevel risk) {
        RiskLevel effective = risk == null ? RiskLevel.NOT_VERIFIED : risk;
        Node icon = createRiskIcon(effective, 14);
        Label text = new Label(riskLabel(effective));
        text.getStyleClass().add("badge-text");

        HBox badge = new HBox(6, icon, text);
        badge.setAlignment(Pos.CENTER);
        badge.setMinWidth(Region.USE_PREF_SIZE);
        badge.setMaxWidth(Region.USE_PREF_SIZE);
        badge.getStyleClass().addAll("risk-badge", riskStyleClass(effective));
        return badge;
    }

    /** Creates a clean semantic pill for a {@link ScanOutcome}. */
    public static Label createOutcomeBadge(ScanOutcome outcome) {
        Label badge = new Label(outcomeLabel(outcome));
        badge.setMinWidth(Region.USE_PREF_SIZE);
        badge.setMaxWidth(Region.USE_PREF_SIZE);
        badge.getStyleClass().addAll("outcome-badge", outcomeStyleClass(outcome));
        return badge;
    }

    public static Node createRiskIcon(RiskLevel risk, double size) {
        RiskLevel effective = risk == null ? RiskLevel.NOT_VERIFIED : risk;
        Node icon = switch (effective) {
            case LOW -> SiftIcons.shieldCheck(size);
            case MEDIUM -> SiftIcons.warning(size);
            case HIGH -> SiftIcons.alert(size);
            case NOT_VERIFIED -> SiftIcons.neutral(size);
        };
        icon.getStyleClass().add(riskIconClass(effective));
        return icon;
    }

    public static String riskLabel(RiskLevel risk) {
        if (risk == null) {
            return "Not Verified";
        }
        return switch (risk) {
            case LOW -> "Low Risk";
            case MEDIUM -> "Medium Risk";
            case HIGH -> "High Risk";
            case NOT_VERIFIED -> "Not Verified";
        };
    }

    public static String riskHeadline(ScanResult result) {
        if (result == null) {
            return "Analysis in progress";
        }
        if (result.getOutcome() != ScanOutcome.COMPLETED) {
            return switch (result.getOutcome()) {
                case FAILED -> "Analysis Failed";
                case CANCELLED -> "Scan Cancelled";
                case TIMED_OUT -> "Analysis Timed Out";
                default -> "Not Verified";
            };
        }
        RiskLevel risk = result.getRisk();
        if (risk == null) {
            return "Not Verified";
        }
        return switch (risk) {
            case LOW -> "Low Risk";
            case MEDIUM -> "Suspicious Activity";
            case HIGH -> "Potential Threat Detected";
            case NOT_VERIFIED -> "Not Verified";
        };
    }

    public static String riskSubheadline(ScanResult result) {
        if (result == null) {
            return "Please wait while SIFT inspects this input.";
        }
        if (result.getOutcome() != ScanOutcome.COMPLETED) {
            return switch (result.getOutcome()) {
                case FAILED -> "This item could not be verified. Do not assume it is safe.";
                case CANCELLED -> "This scan was stopped before verification finished.";
                case TIMED_OUT -> "The check exceeded the time limit before finishing.";
                default -> "This item could not be verified.";
            };
        }
        RiskLevel risk = result.getRisk();
        if (risk == null) {
            return "This item could not be verified.";
        }
        return switch (risk) {
            case LOW -> "No significant threats detected by local rules. Stay cautious with unfamiliar sources.";
            case MEDIUM -> "Some suspicious signs were found. Proceed with caution and verify the source.";
            case HIGH -> "Multiple threat indicators were detected. Avoid clicking links or sharing sensitive data.";
            case NOT_VERIFIED -> "This item could not be verified. Treat it with caution.";
        };
    }

    public static String outcomeLabel(ScanOutcome outcome) {
        if (outcome == null) {
            return "Unknown";
        }
        return switch (outcome) {
            case COMPLETED -> "Complete";
            case FAILED -> "Failed";
            case CANCELLED -> "Cancelled";
            case TIMED_OUT -> "Timed Out";
        };
    }

    public static String riskStyleClass(RiskLevel risk) {
        if (risk == null) {
            return "risk-notverified";
        }
        return switch (risk) {
            case LOW -> "risk-low";
            case MEDIUM -> "risk-medium";
            case HIGH -> "risk-high";
            case NOT_VERIFIED -> "risk-notverified";
        };
    }

    public static String riskCardClass(RiskLevel risk) {
        if (risk == null) {
            return "result-card-neutral";
        }
        return switch (risk) {
            case LOW -> "result-card-low";
            case MEDIUM -> "result-card-medium";
            case HIGH -> "result-card-high";
            case NOT_VERIFIED -> "result-card-neutral";
        };
    }

    public static String riskIconClass(RiskLevel risk) {
        if (risk == null) {
            return "icon-neutral";
        }
        return switch (risk) {
            case LOW -> "icon-low";
            case MEDIUM -> "icon-medium";
            case HIGH -> "icon-high";
            case NOT_VERIFIED -> "icon-neutral";
        };
    }

    public static String outcomeStyleClass(ScanOutcome outcome) {
        if (outcome == null) {
            return "outcome-neutral";
        }
        return switch (outcome) {
            case COMPLETED -> "outcome-completed";
            case FAILED -> "outcome-failed";
            case CANCELLED -> "outcome-cancelled";
            case TIMED_OUT -> "outcome-timedout";
        };
    }
}
