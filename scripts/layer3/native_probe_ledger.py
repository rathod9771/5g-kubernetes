"""Bounded, fail-closed packet matching for finalized capture segments."""

from dataclasses import dataclass
from decimal import Decimal


@dataclass(frozen=True)
class Segment:
    tap: str
    owner: tuple
    start: Decimal
    end: Decimal
    packets: tuple
    healthy: bool


class ProbeLedger:
    """Track one direction for a pinned session and an explicit match deadline."""

    def __init__(self, taps, owner, match_delay, *, capacity=256):
        if (len(taps) < 2 or len(set(taps)) != len(taps)
                or not match_delay.is_finite() or match_delay <= 0 or not 1 <= capacity <= 4096):
            raise ValueError("Invalid probe ledger configuration")
        self.taps = tuple(taps)
        self.owner = owner
        self.match_delay = match_delay
        self.capacity = capacity
        self.coverage = {tap: [] for tap in self.taps}
        self.observations = {}

    def add(self, segment):
        if (segment.tap not in self.coverage or segment.owner != self.owner
                or segment.healthy is not True or not segment.start.is_finite()
                or not segment.end.is_finite() or segment.end <= segment.start):
            raise ValueError("Unqualified capture segment")
        intervals = self.coverage[segment.tap]
        if len(intervals) >= self.capacity:
            raise ValueError("Capture coverage capacity exhausted")
        pending = {}
        for key, stamp in segment.packets:
            if not stamp.is_finite() or not segment.start <= stamp <= segment.end:
                raise ValueError("Packet outside capture segment")
            previous = pending.get(key, self.observations.get(key, {}).get(segment.tap))
            if previous is not None and previous != stamp:
                raise ValueError("Conflicting packet identity on one tap")
            pending[key] = stamp
        additions = pending.keys() - self.observations.keys()
        if len(additions) + len(self.observations) > self.capacity:
            raise ValueError("Pending packet capacity exhausted")
        intervals.append((segment.start, segment.end))
        for key, stamp in pending.items():
            self.observations.setdefault(key, {})[segment.tap] = stamp

    def _covered(self, tap, start, end):
        cursor = start
        for left, right in sorted(self.coverage[tap]):
            if left > cursor:
                break
            cursor = max(cursor, right)
            if cursor >= end:
                return True
        return False

    def evaluate(self, key, *, controls_healthy):
        observed = self.observations.get(key, {})
        ingress = observed.get(self.taps[0])
        if ingress is None or controls_healthy is not True:
            return "UNKNOWN"
        deadline = ingress + self.match_delay
        if any(stamp < ingress or stamp > deadline for stamp in observed.values()):
            return "UNKNOWN"
        if all(tap in observed for tap in self.taps):
            return "DELIVERED"
        if not all(self._covered(tap, ingress, deadline) for tap in self.taps):
            return "UNKNOWN"
        if any(tap in observed for tap in self.taps[1:]):
            return "UNKNOWN"
        return "FORWARDING_LOSS_CANDIDATE"
