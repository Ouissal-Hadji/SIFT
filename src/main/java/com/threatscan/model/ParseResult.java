package com.threatscan.model;
import java.util.List;
public class ParseResult {
     private final List<ThreatItem> items;
    private final List<String> errors;

    public ParseResult(List<ThreatItem> items, List<String> errors) {
        this.items = List.copyOf(items);
        this.errors = List.copyOf(errors);
    }

    public List<ThreatItem> getItems() { return items; }
    public List<String> getErrors() { return errors; }
}

