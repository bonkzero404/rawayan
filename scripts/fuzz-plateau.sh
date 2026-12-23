#!/usr/bin/env bash
# Records each fuzz target's coverage and reports how long it has been flat on
# the current commit, for the plateau rule in docs/SPEC.md §15. Run it
# periodically, for example hourly from cron, next to the fuzzers:
#
#   scripts/fuzz-plateau.sh LOG_DIR HISTORY_FILE COMMIT
#
# LOG_DIR holds one libFuzzer log per target (<target>.log). HISTORY_FILE
# collects one line per target and run: time, commit, target, coverage.
# A dead fuzzer's log keeps its last coverage line, so a target whose log ends
# in a crash report, or whose fuzzer process is gone, shows as STOPPED rather
# than flat. A plateaued fuzzer can stay quiet for hours, so the log's age is
# not a sign of anything.
set -eu

logs="$1"
history="$2"
commit="$3"
now=$(date +%s)

stopped=""
for log in "$logs"/*.log; do
    target=$(basename "$log" .log)
    # A crash with coverage lines after it is a fork worker the parent outlived.
    if awk '/ERROR: libFuzzer|deadly signal|SUMMARY: (libFuzzer|AddressSanitizer)/ { d = 1 }
            /cov: [0-9]+/ { d = 0 } END { exit !d }' "$log"; then
        stopped="$stopped $target:crashed"
        continue
    fi
    if ! pgrep -f "/release/$target( |\$)" >/dev/null; then
        stopped="$stopped $target:not-running"
        continue
    fi
    cov=$(grep -oE 'cov: [0-9]+' "$log" | tail -1 | cut -d' ' -f2 || true)
    [ -n "$cov" ] || continue
    printf '%s\t%s\t%s\t%s\n' "$now" "$commit" "$target" "$cov" >>"$history"
done

touch "$history"
# A target is flat since the first sample that showed its current coverage.
awk -F'\t' -v now="$now" -v commit="$commit" -v stopped="$stopped" '
    $2 == commit && (!($3 in cov) || $4 != cov[$3]) { cov[$3] = $4; since[$3] = $1 }
    END {
        n = split(stopped, s, " ")
        for (i = 1; i <= n; i++) { split(s[i], p, ":"); dead[p[1]] = p[2] }
        for (t in dead) printf "%-18s STOPPED (%s)\n", t, dead[t]
        for (t in cov) if (!(t in dead)) printf "%-18s cov %-6s flat %5.1f h\n", t, cov[t], (now - since[t]) / 3600
    }
' "$history" | sort
