package com.threatscan.service;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;

import com.threatscan.exception.CsvFormatException;
import com.threatscan.exception.InvalidInputException;
import com.threatscan.model.InputType;
import com.threatscan.model.ParseResult;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;

public class CsvParserService {

    static final int CANCEL_CHECK_INTERVAL = 256;

    public ParseResult parse(File file) throws CsvFormatException {
        return parseInternal(file, null);
    }

    /**
     * Parses a CSV file while periodically observing a cancellation signal (every 256 lines).
     * When cancelled, reading stops promptly and an empty {@link ParseResult#cancelled()} is
     * returned so partial rows are never submitted for analysis.
     */
    public ParseResult parse(File file, BooleanSupplier isCancelled) throws CsvFormatException {
        if (isCancelRequested(isCancelled)) {
            return ParseResult.cancelled();
        }
        // Preserve backward compatibility for subclasses that override only parse(File).
        if (getClass() != CsvParserService.class) {
            return parse(file);
        }
        return parseInternal(file, isCancelled);
    }

    private ParseResult parseInternal(File file, BooleanSupplier cancelSignal) throws CsvFormatException {
        if (isCancelRequested(cancelSignal)) {
            return ParseResult.cancelled();
        }
        if (file == null || !file.exists()) {
            throw new CsvFormatException("File not found.");
        }
        if (!file.isFile() || !file.canRead()) {
            throw new CsvFormatException("File cannot be read.");
        }

        List<ThreatItem> items = new ArrayList<>();
        List<String> errors = new ArrayList<>();
        List<PendingInvalid> pendingInvalids = new ArrayList<>();
        int nextValidId = 1;

        try (BufferedReader reader = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {
            String line;
            int lineNo = 0;
            boolean headerSeen = false;
            char delimiter = ',';
            int typeCol = -1;
            int contentCol = -1;
            int headerCellCount = 0;

            while ((line = reader.readLine()) != null) {
                lineNo++;
                if (lineNo % CANCEL_CHECK_INTERVAL == 0 && isCancelRequested(cancelSignal)) {
                    return ParseResult.cancelled();
                }
                if (line.startsWith("\uFEFF")) {
                    line = line.substring(1);
                }
                if (line.isBlank())
                    continue;

                if (!headerSeen) {
                    long commas = line.chars().filter(ch -> ch == ',').count();
                    long semicolons = line.chars().filter(ch -> ch == ';').count();
                    delimiter = semicolons > commas ? ';' : ',';

                    List<String> headerCells = parseLine(line, delimiter);
                    for (int i = 0; i < headerCells.size(); i++) {
                        String col = cleanHeader(headerCells.get(i));
                        if (col.equals("type") || col.equals("input_type") || col.equals("inputtype")) {
                            if (typeCol == -1)
                                typeCol = i;
                        } else if (col.equals("content") || col.equals("text") || col.equals("url")
                                || col.equals("message") || col.equals("data") || col.equals("input")) {
                            if (contentCol == -1)
                                contentCol = i;
                        }
                    }

                    if (typeCol == -1 || contentCol == -1) {
                        throw new CsvFormatException(
                                "Invalid CSV: header must contain \"type\" (or \"input_type\") and \"content\" columns.");
                    }
                    headerCellCount = headerCells.size();
                    headerSeen = true;
                    continue;
                }

                String typeStr;
                String content;

                if (headerCellCount == 2 && typeCol == 0 && contentCol == 1) {
                    int sep = findDelimiterOutsideQuotes(line, delimiter);
                    if (sep < 0) {
                        errors.add("Line " + lineNo + ": expected 2 columns (type,content).");
                        continue;
                    }
                    typeStr = unquote(line.substring(0, sep).trim());
                    content = unquote(line.substring(sep + 1).trim());
                } else {
                    List<String> cells = parseLine(line, delimiter);
                    int maxCol = Math.max(typeCol, contentCol);
                    if (cells.size() <= maxCol) {
                        errors.add("Line " + lineNo + ": expected at least " + (maxCol + 1) + " columns.");
                        continue;
                    }
                    typeStr = cells.get(typeCol).trim();
                    content = cells.get(contentCol).trim();
                }

                InputType type;
                try {
                    if ("TEXT".equalsIgnoreCase(typeStr) || "MSG".equalsIgnoreCase(typeStr)) {
                        type = InputType.MESSAGE;
                    } else {
                        type = InputType.valueOf(typeStr.toUpperCase());
                    }
                } catch (IllegalArgumentException e) {
                    errors.add("Line " + lineNo + ": unknown type \"" + typeStr + "\".");
                    continue;
                }

                try {
                    InputValidator.validate(content, type);
                } catch (InvalidInputException e) {
                    String msg = e.getMessage();
                    errors.add("Line " + lineNo + ": " + msg);
                    pendingInvalids.add(new PendingInvalid(type, content, msg));
                    continue;
                }

                items.add(new ThreatItem(nextValidId++, type, content));
            }

            if (isCancelRequested(cancelSignal)) {
                return ParseResult.cancelled();
            }

            if (!headerSeen) {
                throw new CsvFormatException("File is empty.");
            }
        } catch (IOException e) {
            throw new CsvFormatException("Could not read file: " + e.getMessage(), e);
        }

        List<ScanResult> invalidResults = new ArrayList<>(pendingInvalids.size());
        int nextInvalidId = nextValidId;
        for (PendingInvalid pending : pendingInvalids) {
            ThreatItem invalidItem = new ThreatItem(nextInvalidId++, pending.type(), pending.content());
            invalidResults.add(ScanResult.failed(invalidItem, pending.reason()));
        }

        return new ParseResult(items, errors, invalidResults);
    }

    private static boolean isCancelRequested(BooleanSupplier cancelSignal) {
        return (cancelSignal != null && cancelSignal.getAsBoolean())
                || Thread.currentThread().isInterrupted();
    }

    private record PendingInvalid(InputType type, String content, String reason) {}

    private static int findDelimiterOutsideQuotes(String line, char delimiter) {
        boolean inQuotes = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == delimiter && !inQuotes) {
                return i;
            }
        }
        return -1;
    }

    private static List<String> parseLine(String line, char delimiter) {
        List<String> cells = new ArrayList<>();
        StringBuilder sb = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
                sb.append(c);
            } else if (c == delimiter && !inQuotes) {
                cells.add(unquote(sb.toString()));
                sb.setLength(0);
            } else {
                sb.append(c);
            }
        }
        cells.add(unquote(sb.toString()));
        return cells;
    }

    private static String unquote(String s) {
        if (s == null)
            return "";
        s = s.trim();
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
            return s.substring(1, s.length() - 1).replace("\"\"", "\"").trim();
        }
        return s;
    }

    private static String cleanHeader(String h) {
        if (h == null)
            return "";
        h = unquote(h).trim().toLowerCase();
        return h.replace("-", "_").replace(" ", "");
    }
}
