package com.threatscan.exception;

/** Thrown when an item cannot be verified (timeout, API error...). It becomes NOT_VERIFIED. */
public class AnalysisException extends Exception {
    public AnalysisException(String message) { super(message); }

    public AnalysisException(String message, Throwable cause) { super(message, cause); }
}