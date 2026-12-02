"""Maintain traffic and outcome counts for a rolling event-time window."""

from collections import Counter, deque
from dataclasses import dataclass
from decimal import Decimal


@dataclass
class _Arrival:
    timestamp: Decimal
    client_id: str
    status_code: int | None = None
    decision: str | None = None


class RollingMetrics:
    def __init__(self, window_seconds):
        self.window_seconds = window_seconds
        self.window_duration = Decimal(str(window_seconds))
        self.arrivals = deque()
        self.client_counts = Counter()
        self.errors = 0
        self.rate_limited = 0
        self.blocked = 0

    @property
    def total_requests(self):
        return len(self.arrivals)

    def evict(self, timestamp):
        while self.arrivals:
            oldest = self.arrivals[0]
            if timestamp - oldest.timestamp < self.window_duration:
                break

            self.arrivals.popleft()
            client_id = oldest.client_id
            self.client_counts[client_id] -= 1
            if self.client_counts[client_id] == 0:
                del self.client_counts[client_id]
            self._update_outcome_counts(oldest, change=-1)

    def record_arrival(self, timestamp, client_id):
        self.arrivals.append(_Arrival(timestamp, client_id))
        self.client_counts[client_id] += 1

    def record_outcome(self, status_code, decision):
        arrival = self.arrivals[-1]
        arrival.status_code = status_code
        arrival.decision = decision
        self._update_outcome_counts(arrival, change=1)

    def _update_outcome_counts(self, arrival, change):
        status_code = arrival.status_code
        if status_code is not None and 400 <= status_code < 500:
            self.errors += change
        if arrival.decision == "rate_limited":
            self.rate_limited += change
        if arrival.decision == "blocked":
            self.blocked += change

    def snapshot(self, client_id):
        total = self.total_requests
        return {
            "per_source_requests": self.client_counts[client_id],
            "total_requests": total,
            "aggregate_rate": total / self.window_seconds,
            "unique_sources": len(self.client_counts),
            "error_rate": self.errors / total if total else 0.0,
            "rate_limited_requests": self.rate_limited,
            "blocked_requests": self.blocked,
        }
