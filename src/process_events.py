"""Replay local request records and write simulated admission decisions."""

import argparse
from collections import Counter
import csv
from decimal import Decimal
from itertools import zip_longest
import json
import math
from pathlib import Path
import sys
import tempfile

if __package__:
    from .detector import evaluate_rules
    from .metrics import RollingMetrics
    from .mitigation import Mitigator
else:
    from detector import evaluate_rules
    from metrics import RollingMetrics
    from mitigation import Mitigator


EXPERIMENTS = (
    ("A - Normal", "normal", "normal_decisions", "settings", "normal"),
    ("B - Flash crowd", "burst", "burst_decisions", "settings", "burst"),
    ("C - Mixed attack", "mixed_attack", "attack_decisions", "settings", "mixed_attack"),
    ("D - Lower threshold", "mixed_attack", "attack_tuned_low_decisions",
     "settings_tuned_low", "attack_tuned_low"),
    ("D - Higher threshold", "mixed_attack", "attack_tuned_high_decisions",
     "settings_tuned_high", "attack_tuned_high"),
)


def reject_json_constant(value):
    raise ValueError(f"invalid JSON constant {value}")


def is_finite_number(value):
    return type(value) is int or (type(value) is float and math.isfinite(value))


def load_settings(path):
    try:
        with path.open(encoding="utf-8") as source:
            settings = json.load(source, parse_constant=reject_json_constant)

        if not isinstance(settings, dict):
            raise ValueError("settings must be a JSON object")

        for field in ("window_seconds", "block_cooldown_seconds"):
            value = settings.get(field)
            if not is_finite_number(value) or value <= 0:
                raise ValueError(f"{field} must be a positive finite number")

        for field in (
            "per_source_threshold",
            "global_threshold",
            "rate_limit_per_second",
            "violations_before_block",
        ):
            minimum = 2 if field == "violations_before_block" else 1
            value = settings.get(field)
            if type(value) is not int or value < minimum:
                raise ValueError(f"{field} must be an integer of at least {minimum}")

        allowlist = settings.get("allowlist")
        if not isinstance(allowlist, list) or not allowlist:
            raise ValueError("allowlist must be a nonempty list of client IDs")
        if any(not isinstance(client_id, str) or not client_id for client_id in allowlist):
            raise ValueError("allowlist entries must be nonempty strings")
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from error

    return settings


def read_events(path):
    previous_timestamp = None
    with path.open("rb") as source:
        for line_number, line in enumerate(source, start=1):
            try:
                record = json.loads(line.decode("utf-8"), parse_constant=reject_json_constant)
                if not isinstance(record, dict):
                    raise ValueError("event must be a JSON object")
                
                timestamp = record.get("timestamp")
                if not is_finite_number(timestamp) or timestamp < 0:
                    raise ValueError("timestamp must be a finite nonnegative number")
                
                if previous_timestamp is not None and timestamp < previous_timestamp:
                    raise ValueError("timestamp must be in nondecreasing order")
                
                for field in ("client_id", "method", "path"):
                    value = record.get(field)
                    if not isinstance(value, str) or not value:
                        raise ValueError(f"{field} must be a nonempty string")
                
                if record.get("label") not in ("legitimate", "attack"):
                    raise ValueError("label must be legitimate or attack")
            
            except ValueError as error:
                raise ValueError(f"{path}:{line_number}: {error}") from error

            previous_timestamp = timestamp
            # The replay engine receives request fields without evaluation metadata
            yield {
                "event_id": line_number,
                "timestamp": timestamp,
                "client_id": record["client_id"],
                "method": record["method"],
                "path": record["path"],
            }


def replay(input_path, config_path, log_path):
    settings = load_settings(config_path)
    if log_path.resolve() in (input_path.resolve(), config_path.resolve()):
        raise ValueError(f"{log_path}: log must differ from the input and settings files")

    metrics = RollingMetrics(settings["window_seconds"])
    mitigator = Mitigator(settings)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=log_path.parent, delete=False
        ) as output:
            temporary_path = Path(output.name)
            for event in read_events(input_path):
                # Compare elapsed decimal times at the window boundary
                timestamp = Decimal(str(event["timestamp"]))
                client_id = event["client_id"]
                metrics.evict(timestamp)
                previous_source_count = metrics.client_counts[client_id]
                previous_total = metrics.total_requests
                metrics.record_arrival(timestamp, client_id)
                matched_rules, alerts = evaluate_rules(
                    event["timestamp"],
                    client_id,
                    previous_source_count,
                    previous_total,
                    settings,
                )
                outcome = mitigator.decide(
                    timestamp,
                    client_id,
                    event["path"],
                    source_over_threshold="A" in matched_rules,
                    new_source_episode=any(alert["rule"] == "A" for alert in alerts),
                )

                decision = {
                    **event,
                    **outcome,
                    "matched_rules": matched_rules,
                    "alerts": alerts,
                }
                metrics.record_outcome(decision["status_code"], decision["decision"])
                decision["metrics"] = metrics.snapshot(client_id)
                output.write(json.dumps(decision, allow_nan=False) + "\n")

        temporary_path.replace(log_path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def join_decisions(input_path, log_path):
    request_fields = ("timestamp", "client_id", "method", "path")
    with input_path.open(encoding="utf-8") as events, log_path.open(encoding="utf-8") as log:
        for event_id, (event_line, log_line) in enumerate(zip_longest(events, log), start=1):
            if event_line is None or log_line is None:
                raise ValueError(f"{log_path}:{event_id}: row count does not match {input_path}")
            
            try:
                event, row = json.loads(event_line), json.loads(log_line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{input_path} or {log_path}, row {event_id}: {error.msg}") from error
            
            if not isinstance(event, dict) or not isinstance(row, dict):
                raise ValueError(f"{input_path} or {log_path}, row {event_id}: expected JSON objects")
            
            if (
                row.get("event_id") != event_id or any(field not in event
                or row.get(field) != event[field] for field in request_fields)
            ):
                raise ValueError(f"{log_path}:{event_id}: decision does not match {input_path}")
            
            if event.get("label") not in ("legitimate", "attack"):
                raise ValueError(f"{input_path}:{event_id}: invalid evaluation label")
            
            if row.get("decision") not in ("allowed", "allowlisted", "rate_limited", "blocked"):
                raise ValueError(f"{log_path}:{event_id}: invalid decision")
            
            if not isinstance(row.get("alerts"), list):
                raise ValueError(f"{log_path}:{event_id}: expected an alerts list")
            
            yield event["label"], row


def summarize(name, config_path, rows):
    denied = {"rate_limited", "blocked"}
    counts = Counter(row["decision"] for _, row in rows)
    legitimate = [row for label, row in rows if label == "legitimate"]
    attack = [row for label, row in rows if label == "attack"]
    false_positives = sum(row["decision"] in denied for row in legitimate)
    false_negatives = sum(row["decision"] not in denied for row in attack)
    source_alerts = [
        row for _, row in rows if any(alert["rule"] == "A" for alert in row["alerts"])
    ]
    first_attack_alert = next(
        (row for row in attack if any(alert["rule"] == "A" for alert in row["alerts"])), None
    )
    latency = "N/A"
    if first_attack_alert is not None:
        onset = Decimal(str(attack[0]["timestamp"]))
        latency = Decimal(str(first_attack_alert["timestamp"])) - onset

    def rate(numerator, denominator):
        return numerator / denominator if denominator else "N/A"

    return {
        "experiment": name,
        "config": str(config_path),
        "events": len(rows),
        "allowed": counts["allowed"] + counts["allowlisted"],
        "rate_limited": counts["rate_limited"],
        "blocked": counts["blocked"],
        "alerted_sources": len({row["client_id"] for row in source_alerts}),
        "detection_time_seconds": latency,
        "legitimate_success_rate": rate(len(legitimate) - false_positives, len(legitimate)),
        "attack_mitigation_rate": rate(len(attack) - false_negatives, len(attack)),
        "global_alerts": sum(alert["rule"] == "B" for _, row in rows for alert in row["alerts"]),
        "legitimate_source_alerts": sum(
            alert["rule"] == "A" for row in legitimate for alert in row["alerts"]
        ),
        "false_positive_count": false_positives,
        "false_positive_rate": rate(false_positives, len(legitimate)),
        "false_negative_count": false_negatives,
        "false_negative_rate": rate(false_negatives, len(attack)),
    }


def plot_traffic(name, rows, output_path):
    from matplotlib import rc_context
    from matplotlib.figure import Figure
    from matplotlib.ticker import MaxNLocator

    arrivals = [0] * 60
    mitigated = [0] * 60
    alerts = {"A": set(), "B": set()}
    
    for _, row in rows:
        second = int(row["timestamp"])
        if not 0 <= second < 60:
            raise ValueError(f"{name}: timestamp outside the 60-second observation interval")
        arrivals[second] += 1
        if row["decision"] in {"rate_limited", "blocked"}:
            mitigated[second] += 1
        for alert in row["alerts"]:
            alerts[alert["rule"]].add(second)

    figure = Figure(figsize=(8, 3.35), layout="constrained")
    figure.suptitle(name)
    axes = figure.subplots()
    edges = range(len(arrivals) + 1)
    axes.stairs(arrivals, edges, baseline=None, label="Arrivals", color="#24549a")
    axes.stairs(mitigated, edges, baseline=None, label="Mitigated", color="#9b3b16")
    for rule, color, marker, height in (
        ("A", "#694093", "^", 0.93),
        ("B", "#17654b", "D", 0.84),
    ):
        seconds = sorted(alerts[rule])
        axes.scatter(
            [second + 0.5 for second in seconds], [height] * len(seconds),
            transform=axes.get_xaxis_transform(), marker=marker, color=color,
            label=f"Rule {rule} alert",
        )
    axes.set(
        xlabel="Elapsed time (seconds)",
        ylabel="Events per second",
        xlim=(0, len(arrivals)),
        ylim=(0, max(4, max(arrivals) * 1.3)),
    )
    axes.yaxis.set_major_locator(MaxNLocator(integer=True))
    axes.grid(axis="y", alpha=0.25)
    axes.legend(loc="lower center", bbox_to_anchor=(0.5, 1), ncols=4, frameon=False)
    with rc_context({"svg.hashsalt": "ddos-simulation", "svg.fonttype": "none"}):
        figure.savefig(output_path, metadata={"Date": None, "Title": name})


def evaluate(summary_path):
    summaries = []
    graphs = {}
    for name, dataset, log, config, graph in EXPERIMENTS:
        config_path = Path("config") / f"{config}.json"
        input_path = Path("data") / f"{dataset}.jsonl"
        log_path = Path("logs") / f"{log}.jsonl"
        rows = list(join_decisions(input_path, log_path))
        summaries.append(summarize(name, config_path, rows))
        graphs[graph] = (name, rows)

    summary_path.parent.mkdir(parents=True, exist_ok=True)
    with summary_path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=list(summaries[0]))
        writer.writeheader()
        writer.writerows(summaries)
    try:
        for graph, (name, rows) in graphs.items():
            plot_traffic(name, rows, summary_path.parent / f"{graph}.svg")
    except ModuleNotFoundError as error:
        if error.name != "matplotlib":
            raise
        print(
            "Plots require Matplotlib. Install it with python3 -m pip install matplotlib.",
            file=sys.stderr,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    replay_parser = commands.add_parser("replay", help="replay a JSON Lines dataset")
    replay_parser.add_argument("--input", required=True, type=Path)
    replay_parser.add_argument("--config", required=True, type=Path)
    replay_parser.add_argument("--log", required=True, type=Path)
    evaluate_parser = commands.add_parser("evaluate", help="summarize the saved experiment logs")
    evaluate_parser.add_argument("--summary", required=True, type=Path)
    args = parser.parse_args()

    try:
        if args.command == "replay":
            replay(args.input, args.config, args.log)
        else:
            evaluate(args.summary)
    except (ValueError, OSError, KeyError) as error:
        parser.exit(1, f"error: {error}\n")


if __name__ == "__main__":
    main()
