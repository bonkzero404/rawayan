#!/usr/bin/env bash
# Median and range per dimension, peer, direction and metric: bench/summarize.sh RESULTS_DIR
# Writes RESULTS_DIR/summary.csv and prints it as a table.
set -euo pipefail
dir="${1:?usage: bench/summarize.sh RESULTS_DIR}"
python3 -I - "$dir/results.csv" "$dir/summary.csv" <<'EOF'
import csv, statistics, sys

runs = {}
with open(sys.argv[1]) as f:
    for r in csv.DictReader(f):
        try:
            v = float(r["value"])
        except ValueError:
            continue
        runs.setdefault((r["dim"], r["peer"], r["dir"], r["metric"]), []).append(v)
with open(sys.argv[2], "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["dim", "peer", "dir", "metric", "n", "median", "min", "max"])
    for key, v in sorted(runs.items()):
        w.writerow([*key, len(v), f"{statistics.median(v):.6g}", f"{min(v):.6g}", f"{max(v):.6g}"])
EOF
column -t -s, "$dir/summary.csv"
