package com.threatscan.model;

import java.util.Objects;

/** One thing to analyze (a URL or a message). Immutable. */
public final class ThreatItem {
    private final int id;
    private final InputType type;
    private final String content;

    public ThreatItem(int id, InputType type, String content) {
        this.id = id;
        this.type = Objects.requireNonNull(type, "type");
        this.content = Objects.requireNonNull(content, "content");
    }

    public int getId() { return id; }
    public InputType getType() { return type; }
    public String getContent() { return content; }

    @Override
    public String toString() { return "#" + id + " " + type + ": " + content; }
}