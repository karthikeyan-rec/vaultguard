package com.passwordmanager;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

/** Mutable Clock so lockout/OTP expiry tests simulate time without sleeping. */
public class MutableClock extends Clock {
    private Instant instant;
    public MutableClock(Instant start) { this.instant = start; }
    public void advance(java.time.Duration d) { instant = instant.plus(d); }
    @Override public ZoneId getZone() { return ZoneOffset.UTC; }
    @Override public Clock withZone(ZoneId zone) { return this; }
    @Override public Instant instant() { return instant; }
}
