"""Evaluate per-client and service-wide request-count thresholds."""


def evaluate_rules(timestamp, client_id, previous_source_count, previous_total, settings):
    matched_rules = []
    alerts = []
    rules = (
        ("A", "client", previous_source_count, settings["per_source_threshold"]),
        ("B", "global", previous_total, settings["global_threshold"]),
    )
    for rule, scope, previous_count, threshold in rules:
        count = previous_count + 1
        if count <= threshold:
            continue

        matched_rules.append(rule)
        if previous_count <= threshold:
            alert = {
                "rule": rule,
                "scope": scope,
                "timestamp": timestamp,
                "count": count,
                "threshold": threshold,
            }
            if scope == "client":
                alert["client_id"] = client_id
            alerts.append(alert)

    return matched_rules, alerts
