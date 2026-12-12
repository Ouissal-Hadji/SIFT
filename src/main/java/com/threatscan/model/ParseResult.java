package com.threatscan.model;

import java.util.List;

public class ParseResult {
    private final List<ThreatItem> items;
    private final List<String> errors;
    private final List<ScanResult> invalidResults;
    private final boolean cancelled;

    public ParseResult(List<ThreatItem> items, List<String> errors) {
        this(items, errors, List.of(), false);
    }

    public ParseResult(List<ThreatItem> items, List<String> errors, List<ScanResult> invalidResults) {
        this(items, errors, invalidResults, false);
    }

    public ParseResult(List<ThreatItem> items, List<String> errors, List<ScanResult> invalidResults, boolean cancelled) {
        this.items = items == null ? List.of() : List.copyOf(items);
        this.errors = errors == null ? List.of() : List.copyOf(errors);
        this.invalidResults = invalidResults == null ? List.of() : List.copyOf(invalidResults);
        this.cancelled = cancelled;
    }

    /** Returns an empty ParseResult representing a parse aborted by cancellation (never partial data). */
    public static ParseResult cancelled() {
        return new ParseResult(List.of(), List.of(), List.of(), true);
    }

    public List<ThreatItem> getItems() { return items; }
    public List<String> getErrors() { return errors; }
    public List<ScanResult> getInvalidResults() { return invalidResults; }
    public boolean isCancelled() { return cancelled; }
}

