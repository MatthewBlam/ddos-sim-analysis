"""Apply per-client mitigation using simulated event time."""

from collections import deque
from dataclasses import dataclass, field
from decimal import Decimal


@dataclass
class _Client:
    state: str = "normal"
    blocked_until: Decimal | None = None
    violation_count: int = 0
    last_violation: Decimal | None = None
    admissions: deque = field(default_factory=deque)

    def clear_violations(self):
        self.violation_count = 0
        self.last_violation = None

    def transition(self, state, reason, transitions):
        if self.state != state:
            transitions.append({"from": self.state, "to": state, "reason": reason})
            self.state = state


class Mitigator:
    def __init__(self, settings):
        self.clients = {}
        self.allowlist = set(settings["allowlist"])
        self.rate_limit = settings["rate_limit_per_second"]
        self.violations_before_block = settings["violations_before_block"]
        self.repeat_interval = Decimal(str(settings["window_seconds"]))
        self.cooldown = Decimal(str(settings["block_cooldown_seconds"]))

    def decide(self, timestamp, client_id, path, *, source_over_threshold, new_source_episode):
        if client_id not in self.clients:
            self.clients[client_id] = _Client()
        client = self.clients[client_id]

        transitions = []
        decision, reason = self._apply_policy(
            client,
            client_id,
            timestamp,
            source_over_threshold,
            new_source_episode,
            transitions
        )

        if decision == "blocked":
            status_code = 403
        elif decision == "rate_limited":
            status_code = 429
        else:
            status_code = 200 if path == "/" else 404

        result = {
            "status_code": status_code,
            "decision": decision,
            "client_state": client.state,
            "state_transitions": transitions,
            "reason": reason,
        }

        if client.violation_count:
            result["violation_count"] = client.violation_count

        if client.blocked_until is not None:
            expiry = client.blocked_until
            result["blocked_until"] = (int(expiry) if expiry == expiry.to_integral_value() else float(expiry))

        return result

    def _apply_policy(self, client, client_id, timestamp, source_over_threshold, new_source_episode, transitions):
        if client_id in self.allowlist:
            client.transition("allowlisted", "allowlist", transitions)
            return "allowlisted", "allowlist"

        if client.blocked_until is not None:
            if timestamp < client.blocked_until:
                return "blocked", "active_block"
            client.blocked_until = None
            client.clear_violations()
            client.transition("normal", "cooldown_expired", transitions)

        while client.admissions and timestamp - client.admissions[0] >= 1:
            client.admissions.popleft()

        if not source_over_threshold:
            client.clear_violations()
            client.transition("normal", "below_source_threshold", transitions)
            client.admissions.append(timestamp)
            return "allowed", "below_source_threshold"

        client.transition("suspicious", "source_threshold_exceeded", transitions)
        if new_source_episode:
            client.clear_violations()
        if (
            client.last_violation is None
            or timestamp - client.last_violation >= self.repeat_interval
        ):
            client.violation_count += 1
            client.last_violation = timestamp

        if client.violation_count >= self.violations_before_block:
            client.blocked_until = timestamp + self.cooldown
            client.transition("blocked", "repeat_violation", transitions)
            return "blocked", "repeat_violation"

        if len(client.admissions) >= self.rate_limit:
            return "rate_limited", "rate_cap_exceeded"

        client.admissions.append(timestamp)
        return "allowed", "within_rate_cap"
