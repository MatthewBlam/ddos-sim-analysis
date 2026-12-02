"""Generate reproducible JSON Lines request records for offline replay."""

import argparse
from collections import Counter
import json
from pathlib import Path
from random import Random


DURATION_SECONDS = 60
TICKS_PER_SECOND = 1_000_000_000
NORMAL_CLIENTS = ("trusted-client", "client-1", "client-2", "client-3")
SCENARIOS = {
    "normal": [
        (NORMAL_CLIENTS, "legitimate", [(0, DURATION_SECONDS, 1)]),
    ],
    "burst": [
        (NORMAL_CLIENTS, "legitimate", [(0, 20, 1), (20, 23, 6), (23, DURATION_SECONDS, 1)]),
    ],
    "mixed_attack": [
        (NORMAL_CLIENTS[:2], "legitimate", [(0, DURATION_SECONDS, 1)]),
        (("client-2",), "attack", [(5, 55, 8)]),
    ],
}


def generate(scenario, seed):
    rng = Random(seed)
    events = []
    workload = []
    for client_ids, label, periods in SCENARIOS[scenario]:
        workload.append({
            "client_ids": client_ids,
            "label": label,
            "periods": [
                {"start": start, "end": end, "requests_per_second": rate}
                for start, end, rate in periods
            ],
        })
        for client_id in client_ids:
            phase = rng.randrange(TICKS_PER_SECOND)
            for start, end, rate in periods:
                for index in range((end - start) * rate):
                    # Integer ticks keep each timestamp inside its scheduled period.
                    offset = (index * TICKS_PER_SECOND + phase) // rate
                    timestamp = (start * TICKS_PER_SECOND + offset) / TICKS_PER_SECOND
                    path = "/"
                    if scenario == "normal" and client_id == "client-1" and index == 0:
                        path = "/missing"
                    events.append({
                        "timestamp": timestamp,
                        "client_id": client_id,
                        "method": "GET",
                        "path": path,
                        "label": label,
                    })

    events.sort(key=lambda event: event["timestamp"])
    counts = Counter(event["client_id"] for event in events)
    summary = {
        "scenario": scenario,
        "seed": seed,
        "duration_seconds": DURATION_SECONDS,
        "workload": workload,
        "events": len(events),
        "clients": len(counts),
        "aggregate_requests_per_second": len(events) / DURATION_SECONDS,
        "per_client_requests_per_second": {
            client_id: count / DURATION_SECONDS for client_id, count in counts.items()
        },
    }
    return events, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=SCENARIOS, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    events, summary = generate(args.scenario, args.seed)
    try:
        with args.output.open("w", encoding="utf-8") as output:
            for event in events:
                output.write(json.dumps(event) + "\n")
    except OSError as error:
        parser.exit(1, f"error: {error}\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
