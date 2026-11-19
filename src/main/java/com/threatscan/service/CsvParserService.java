package com.threatscan.service;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import com.threatscan.exception.CsvFormatException;
import com.threatscan.exception.InvalidInputException;
import com.threatscan.model.InputType;
import com.threatscan.model.ParseResult;
import com.threatscan.model.ThreatItem;
public class CsvParserService {
     public ParseResult parse(File file) throws CsvFormatException {
        if (file == null || !file.exists()) {
            throw new CsvFormatException("File not found.");
        }
        if (!file.isFile() || !file.canRead()) {
            throw new CsvFormatException("File cannot be read.");
        }

        List<ThreatItem> items = new ArrayList<>();
        List<String> errors = new ArrayList<>();

        try (BufferedReader reader = Files.newBufferedReader(file.toPath(), StandardCharsets.UTF_8)) {
            String line;
            int lineNo = 0;
            boolean headerSeen = false;
            int nextId = 1;

            while ((line = reader.readLine()) != null) {
                lineNo++;
                if (lineNo == 1 && line.startsWith("\uFEFF")) {
                    line = line.substring(1);
                }
                if (line.isBlank()) continue;

                if (!headerSeen) {
                    String h = line.trim().replace(" ", "").toLowerCase();
                    if (!h.equals("type,content")) {
                        throw new CsvFormatException("Invalid CSV: header must be \"type,content\".");
                    }
                    headerSeen = true;
                    continue;
                }

                int comma = line.indexOf(',');
                if (comma < 0) {
                    errors.add("Line " + lineNo + ": expected 2 columns (type,content).");
                    continue;
                }
                String typeStr = line.substring(0, comma).trim();
                String content = unquote(line.substring(comma + 1).trim());

                InputType type;
                try {
                    type = InputType.valueOf(typeStr.toUpperCase());
                } catch (IllegalArgumentException e) {
                    errors.add("Line " + lineNo + ": unknown type \"" + typeStr + "\".");
                    continue;
                }
                try {
                    InputValidator.validate(content, type);
                } catch (InvalidInputException e) {
                    errors.add("Line " + lineNo + ": " + e.getMessage());
                    continue;
                }
                items.add(new ThreatItem(nextId++, type, content));
            }

            if (!headerSeen) {
                throw new CsvFormatException("File is empty.");
            }
        } catch (IOException e) {
            throw new CsvFormatException("Could not read file: " + e.getMessage(), e);
        }
        return new ParseResult(items, errors);
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && s.startsWith("\"") && s.endsWith("\"")) {
            return s.substring(1, s.length() - 1).replace("\"\"", "\"");
        }
        return s;
    }
    
}
