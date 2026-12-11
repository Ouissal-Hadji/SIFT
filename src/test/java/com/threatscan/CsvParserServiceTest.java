package com.threatscan;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.util.HashSet;
import java.util.Set;

import com.threatscan.exception.AnalysisException;
import com.threatscan.exception.CsvFormatException;
import com.threatscan.model.InputType;
import com.threatscan.model.ParseResult;
import com.threatscan.model.ScanOutcome;
import com.threatscan.model.ScanResult;
import com.threatscan.model.ThreatItem;
import com.threatscan.service.CsvParserService;

class CsvParserServiceTest {

    private final CsvParserService parser = new CsvParserService();

    private static File sample(String name) {
        return new File("src/test/resources/" + name);
    }

    @Test
    void validFileGivesAllItemsAndNoErrors() throws Exception {
        ParseResult r = parser.parse(sample("sample_valid.csv"));
        assertEquals(4, r.getItems().size());
        assertTrue(r.getErrors().isEmpty());
        assertEquals(1, r.getItems().get(0).getId());
        assertEquals(InputType.URL, r.getItems().get(0).getType());
        assertEquals(InputType.MESSAGE, r.getItems().get(1).getType());
        // quotes removed, comma kept inside the message
        assertEquals("URGENT: your account is blocked, send your password now",
                r.getItems().get(1).getContent());
    }

    @Test
    void badRowsAreSkippedAndReported() throws Exception {
        ParseResult r = parser.parse(sample("sample_bad_rows.csv"));
        assertEquals(3, r.getItems().size());
        assertEquals(5, r.getErrors().size());
        assertTrue(r.getErrors().get(0).startsWith("Line 4:"));
        assertTrue(r.getErrors().get(1).startsWith("Line 5:"));
        assertTrue(r.getErrors().get(2).startsWith("Line 6:"));
        assertTrue(r.getErrors().get(3).startsWith("Line 7:"));
        assertTrue(r.getErrors().get(4).startsWith("Line 9:"));
        // ids are 1, 2, 3 with no gaps
        assertEquals(1, r.getItems().get(0).getId());
        assertEquals(2, r.getItems().get(1).getId());
        assertEquals(3, r.getItems().get(2).getId());
    }

    @Test
    void emptyFileThrowsCsvFormatException() {
        assertNotNull(assertThrows(CsvFormatException.class, () -> parser.parse(sample("sample_empty.csv"))));
    }

    @Test
    void missingFileThrowsCsvFormatException() {
        assertNotNull(assertThrows(CsvFormatException.class, () -> parser.parse(new File("does_not_exist.csv"))));
    }

    @Test
    void nullFileThrowsCsvFormatException() {
        assertNotNull(assertThrows(CsvFormatException.class, () -> parser.parse(null)));
    }

    @Test
    void wrongHeaderThrowsCsvFormatException(@TempDir Path dir) throws IOException {
        Path f = dir.resolve("wrong_header.csv");
        Files.writeString(f, "name,value\nURL,http://a.com\n", StandardCharsets.UTF_8);
        assertNotNull(assertThrows(CsvFormatException.class, () -> parser.parse(f.toFile())));
    }

    @Test
    void onlyBlankLinesThrowsCsvFormatException(@TempDir Path dir) throws IOException {
        Path f = dir.resolve("blank.csv");
        Files.writeString(f, "\n\n   \n", StandardCharsets.UTF_8);
        assertNotNull(assertThrows(CsvFormatException.class, () -> parser.parse(f.toFile())));
    }

    @Test
    void headerOnlyFileGivesNoItemsAndNoCrash(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("header_only.csv");
        Files.writeString(f, "type,content\n", StandardCharsets.UTF_8);
        ParseResult r = parser.parse(f.toFile());
        assertTrue(r.getItems().isEmpty());
        assertTrue(r.getErrors().isEmpty());
    }

    @Test
    void folderInsteadOfFileThrowsCsvFormatException(@TempDir Path dir) {
        assertNotNull(assertThrows(CsvFormatException.class, () -> parser.parse(dir.toFile())));
    }

    @Test
    void multiColumnDatasetWithInputTypeHeaderIsParsedCorrectly(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("dataset.csv");
        String content = "id,input_type,content,expected_risk_level\n"
                + "1,URL,https://www.example.edu/courses,Low\n"
                + "2,MESSAGE,\"Urgent notice, check account\",High\n"
                + "3,URL,ht!tp://bad-url.com,Not Verified\n";
        Files.writeString(f, content, StandardCharsets.UTF_8);

        ParseResult r = parser.parse(f.toFile());
        assertEquals(2, r.getItems().size());
        assertEquals(1, r.getErrors().size());
        assertEquals("https://www.example.edu/courses", r.getItems().get(0).getContent());
        assertEquals("Urgent notice, check account", r.getItems().get(1).getContent());
        assertTrue(r.getErrors().get(0).startsWith("Line 4:"));
    }

    @Test
    void semicolonDelimitedCsvIsParsedCorrectly(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("semicolon.csv");
        String content = "type;content\n"
                + "URL;https://example.com\n"
                + "MESSAGE;Hello world\n";
        Files.writeString(f, content, StandardCharsets.UTF_8);

        ParseResult r = parser.parse(f.toFile());
        assertEquals(2, r.getItems().size());
        assertTrue(r.getErrors().isEmpty());
    }

    @Test
    void overTenThousandValidRowsDoNotCollideWithInvalidIds(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("large_mixed.csv");
        StringBuilder sb = new StringBuilder("type,content\n");
        for (int i = 0; i < 10_050; i++) {
            sb.append("URL,https://example").append(i).append(".com\n");
        }
        sb.append("URL,ht!tp://invalid.example\n");
        sb.append("MESSAGE,\n");
        Files.writeString(f, sb.toString(), StandardCharsets.UTF_8);

        ParseResult r = parser.parse(f.toFile());
        assertEquals(10_050, r.getItems().size());
        assertEquals(2, r.getInvalidResults().size());

        Set<Integer> seenIds = new HashSet<>();
        for (ThreatItem item : r.getItems()) {
            assertTrue(seenIds.add(item.getId()), "Duplicate valid item ID: " + item.getId());
        }
        for (ScanResult invalid : r.getInvalidResults()) {
            assertEquals(ScanOutcome.FAILED, invalid.getOutcome());
            assertTrue(seenIds.add(invalid.getItem().getId()),
                    "Invalid item ID collided with valid item ID: " + invalid.getItem().getId());
        }
    }

    @Test
    void quotedFirstColumnInTwoColumnCsvRespectsQuotes(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("quoted_first_col.csv");
        String content = "type,content\n"
                + "\"URL\",https://example.com\n"
                + "\"TYPE,EXTRA\",https://ignored.com\n"
                + "MESSAGE,Hello, unquoted comma message\n";
        Files.writeString(f, content, StandardCharsets.UTF_8);

        ParseResult r = parser.parse(f.toFile());
        assertEquals(2, r.getItems().size());
        assertEquals(1, r.getErrors().size());
        assertEquals("https://example.com", r.getItems().get(0).getContent());
        assertEquals("Hello, unquoted comma message", r.getItems().get(1).getContent());
        assertTrue(r.getErrors().get(0).contains("TYPE,EXTRA"));

        IllegalStateException cause = new IllegalStateException("root");
        AnalysisException ex = new AnalysisException("wrapped", cause);
        assertEquals("wrapped", ex.getMessage());
        assertEquals(cause, ex.getCause());
    }
}
    

