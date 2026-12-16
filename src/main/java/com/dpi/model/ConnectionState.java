package com.dpi.model;

/**
 * Lifecycle state of a tracked network connection.
 */
public enum ConnectionState {
    NEW,
    ESTABLISHED,
    CLASSIFIED,
    BLOCKED,
    CLOSED
}
