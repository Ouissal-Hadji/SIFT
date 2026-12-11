package com.threatscan.model;

import java.util.List;

public class ParseResult {
    private final List<ThreatItem> items;
    private final List<String> errors;
    private final List<ScanResult> invalidResults;

    public ParseResult(List<ThreatItem> items, List<String> errors) {
        this(items, errors, List.of());
    }

    public ParseResult(List<ThreatItem> items, List<String> errors, List<ScanResult> invalidResults) {
        this.items = items == null ? List.of() : List.copyOf(items);
        this.errors = errors == null ? List.of() : List.copyOf(errors);
        this.invalidResults = invalidResults == null ? List.of() : List.copyOf(invalidResults);
    }

    public List<ThreatItem> getItems() { return items; }
    public List<String> getErrors() { return errors; }
    public List<ScanResult> getInvalidResults() { return invalidResults; }
}

