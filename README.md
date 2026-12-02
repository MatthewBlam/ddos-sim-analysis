# Offline DDoS detection simulation

Requires Python 3.11+. The simulator reads local JSONL records and uses simulated time. It makes no network requests. Matplotlib is needed only to regenerate the plots.

## Reproduce the experiments

Run from the project root. Each replay starts with fresh metrics and client state. Reuse seed `3201` to reproduce the bundled datasets.

```sh
mkdir -p data logs
python3 src/generate_traffic.py --scenario normal --seed 3201 --output data/normal.jsonl
python3 src/generate_traffic.py --scenario burst --seed 3201 --output data/burst.jsonl
python3 src/generate_traffic.py --scenario mixed_attack --seed 3201 --output data/mixed_attack.jsonl

python3 src/process_events.py replay --input data/normal.jsonl --config config/settings.json --log logs/normal_decisions.jsonl
python3 src/process_events.py replay --input data/burst.jsonl --config config/settings.json --log logs/burst_decisions.jsonl
python3 src/process_events.py replay --input data/mixed_attack.jsonl --config config/settings.json --log logs/attack_decisions.jsonl
python3 src/process_events.py replay --input data/mixed_attack.jsonl --config config/settings_tuned_low.json --log logs/attack_tuned_low_decisions.jsonl
python3 src/process_events.py replay --input data/mixed_attack.jsonl --config config/settings_tuned_high.json --log logs/attack_tuned_high_decisions.jsonl
```

Each dataset spans 60 simulated seconds.

- **A - Normal** — Four legitimate clients at 1 request/s each, with one request to `/missing`.
- **B - Flash crowd** — The same four clients rise from 1 to 6 requests/s each for seconds 20–23, then return to 1 request/s.
- **C - Mixed** — Two legitimate clients at 1 request/s each and one attack-labeled client at 8 requests/s during seconds 5–55.
- **D - Tuning** — Replay C's exact dataset with per-source thresholds of 15 and 45. C uses 30.

## Settings

Pass a JSON file with `--config`. The [baseline settings](config/settings.json) are:

| Setting                   | Default and meaning                                                                 |
| ------------------------- | ----------------------------------------------------------------------------------- |
| `window_seconds`          | 10 seconds for rolling counts and the minimum interval between repeated violations. |
| `per_source_threshold`    | Rule A alerts when a client crosses above 30 requests in the window.                |
| `global_threshold`        | Rule B alerts when total traffic crosses above 80 requests in the window.           |
| `rate_limit_per_second`   | At most 3 admissions per rolling second for a suspicious client.                    |
| `block_cooldown_seconds`  | Blocks expire after 30 simulated seconds.                                           |
| `violations_before_block` | A block starts after 2 counted violations.                                          |
| `allowlist`               | `trusted-client` is exempt from mitigation and still counts toward traffic metrics. |

## Results

Install Matplotlib for the SVG plots. The evaluation command can generate the CSV with the standard library alone.

```sh
python3 -m pip install matplotlib
python3 src/process_events.py evaluate --summary results/experiment_summary.csv
```

The [summary CSV](results/experiment_summary.csv) and plots are in `results/`. The [report](report/report.pdf) explains the design and compares the runs.

Both 200 and 404 count as admitted. Evaluation uses labels to measure the share of legitimate requests admitted and the share of attack-labeled requests rate-limited or blocked. False positives are legitimate denials, and false negatives are admitted attack-labeled requests. Detection time measures the delay from the first attack-labeled request to the first Rule A alert on one. Rule B alerts are counted separately. The CSV uses `N/A` for unavailable rates and detection times.
