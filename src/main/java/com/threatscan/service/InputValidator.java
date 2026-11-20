package com.threatscan.service;
import java.net.URI;
import java.net.URISyntaxException;

import com.threatscan.exception.InvalidInputException;
import com.threatscan.model.InputType;
public class InputValidator {
    public static final int MAX_LENGTH = 5000;

    private InputValidator() {}

    public static void validate(String text, InputType type) throws InvalidInputException {
        if (type == null) {
            throw new InvalidInputException("Please choose an input type (URL or message).");
        }
        if (text == null || text.isBlank()) {
            throw new InvalidInputException("Input is empty. Please type a URL or a message.");
        }
        if (text.length() > MAX_LENGTH) {
            throw new InvalidInputException("Input is too long (max " + MAX_LENGTH + " characters).");
        }
        if (type == InputType.URL) {
            validateUrl(text.trim());
        }
    }

    private static void validateUrl(String url) throws InvalidInputException {
        URI uri;
        try {
            uri = new URI(url);
        } catch (URISyntaxException e) {
            throw new InvalidInputException("Malformed URL: " + e.getReason());
        }
        String scheme = uri.getScheme();
        if (scheme == null
                || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
            throw new InvalidInputException("URL must start with http:// or https://");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new InvalidInputException("URL has no valid host.");
        }
    }
    
}
