package com.threatscan;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import org.junit.jupiter.api.Test;

import com.threatscan.exception.InvalidInputException;
import com.threatscan.model.InputType;
import com.threatscan.service.InputValidator;
public class InputValidatorTest {
     @Test
    void emptyTextIsRejected() {
        assertNotNull(assertThrows(InvalidInputException.class,
                () -> InputValidator.validate("", InputType.URL)));
        assertNotNull(assertThrows(InvalidInputException.class,
                () -> InputValidator.validate("   ", InputType.MESSAGE)));
    }

    @Test
    void nullTextIsRejected() {
                assertNotNull(assertThrows(InvalidInputException.class,
                        () -> InputValidator.validate(null, InputType.MESSAGE)));
    }

    @Test
    void nullTypeIsRejected() {
                assertNotNull(assertThrows(InvalidInputException.class,
                        () -> InputValidator.validate("hello", null)));
    }

    @Test
    void tooLongTextIsRejected() {
        String longText = "a".repeat(InputValidator.MAX_LENGTH + 1);
                assertNotNull(assertThrows(InvalidInputException.class,
                        () -> InputValidator.validate(longText, InputType.MESSAGE)));
    }

    @Test
    void textOfMaxLengthIsAccepted() {
        String maxText = "a".repeat(InputValidator.MAX_LENGTH);
        assertDoesNotThrow(() -> InputValidator.validate(maxText, InputType.MESSAGE));
    }

    @Test
    void badUrlsAreRejected() {
        assertNotNull(assertThrows(InvalidInputException.class,
                () -> InputValidator.validate("htp//bad", InputType.URL)));
        assertNotNull(assertThrows(InvalidInputException.class,
                () -> InputValidator.validate("http://", InputType.URL)));
        assertNotNull(assertThrows(InvalidInputException.class,
                () -> InputValidator.validate("http://a b.com", InputType.URL)));
        assertNotNull(assertThrows(InvalidInputException.class,
                () -> InputValidator.validate("ftp://site.com", InputType.URL)));
    }

    @Test
    void goodUrlsAreAccepted() {
        assertDoesNotThrow(() -> InputValidator.validate("https://www.univ-constantine2.dz", InputType.URL));
        assertDoesNotThrow(() -> InputValidator.validate("http://192.168.1.5/verify-login", InputType.URL));
        assertDoesNotThrow(() -> InputValidator.validate("  HTTPS://site.com  ", InputType.URL));
    }

    @Test
    void messageIsNotCheckedAsUrl() {
        assertDoesNotThrow(() -> InputValidator.validate("You won a prize!", InputType.MESSAGE));
    }
}

    

