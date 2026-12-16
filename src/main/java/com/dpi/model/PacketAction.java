package com.dpi.model;

/**
 * Action to take on a packet after inspection and rule evaluation.
 */
public enum PacketAction {
    FORWARD,
    DROP,
    INSPECT,
    LOG_ONLY
}
