/**
 * Virtual clock for deterministic fleet scenarios (E03).
 *
 * Replaces wall-clock time inside the mock provider fleet so that deadlines,
 * silence windows, disconnect timing, and late-event ordering are fully
 * reproducible. The clock is monotonic, integer-valued, and bounded; no fleet
 * module reads Date.now() or schedules real timers.
 */

export const MAX_VIRTUAL_SPAN_MS = 3_600_000; // one virtual hour

export class VirtualClock {
  constructor({ epoch = 0 } = {}) {
    if (!Number.isInteger(epoch) || epoch < 0 || epoch > Number.MAX_SAFE_INTEGER) {
      throw new Error('clock: epoch must be a non-negative safe integer');
    }
    this.epoch = epoch;
    this.current = epoch;
    this.advances = 0;
  }

  get now() {
    return this.current;
  }

  /** Advance by a non-negative delta within the bounded virtual span. */
  advance(deltaMs) {
    if (!Number.isInteger(deltaMs) || deltaMs < 0) {
      throw new Error('clock: deltaMs must be a non-negative integer');
    }
    return this.advanceTo(this.current + deltaMs);
  }

  /** Advance to an absolute virtual time; rewinding is rejected. */
  advanceTo(targetMs) {
    if (!Number.isInteger(targetMs) || targetMs < this.current) {
      throw new Error('clock: target must be an integer at or ahead of the current time');
    }
    if (targetMs - this.epoch > MAX_VIRTUAL_SPAN_MS) {
      throw new Error(`clock: virtual span exceeds ${MAX_VIRTUAL_SPAN_MS} ms`);
    }
    if (targetMs !== this.current) this.advances += 1;
    this.current = targetMs;
    return this.current;
  }

  /** Absolute deadline for a delay measured from the current instant. */
  deadlineAt(delayMs) {
    if (!Number.isInteger(delayMs) || delayMs <= 0 || delayMs > MAX_VIRTUAL_SPAN_MS) {
      throw new Error(`clock: delayMs must be integer 1..${MAX_VIRTUAL_SPAN_MS}`);
    }
    return this.current + delayMs;
  }
}
