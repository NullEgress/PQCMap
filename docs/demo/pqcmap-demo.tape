# PQCMap End-to-End VHS Demo Tape
# Re-render from repository root:
#   ./docs/demo/demo-env.sh /tmp/pqcmap-vhs-demo start
#   vhs docs/demo/pqcmap-demo.tape
#   ./docs/demo/demo-env.sh /tmp/pqcmap-vhs-demo stop

Output "docs/demo/pqcmap-demo.gif"

Set Shell "bash"
Set FontSize 13
Set Width 1440
Set Height 740
Set Padding 20
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful
Set BorderRadius 10
Set TypingSpeed 30ms
Set Framerate 15

Hide
Type "export PATH=/tmp/pqcmap-vhs-demo/bin:$PWD/.venv/bin:$PATH"
Enter
Type "cd /tmp/pqcmap-vhs-demo && export PS1='$ ' && clear"
Enter
Sleep 500ms
Show

# 1. Live two-pass PQC scan (readable table output on interactive terminals)
Type "# 1. Live two-pass PQC scan with independent KEX/cert grading & middlebox detection"
Enter
Sleep 600ms
Type "pqcmap scan --probe-pqc --ca-bundle ca.pem --timeout 1s --timeout-min 400ms -f targets.txt"
Enter
Sleep 7s

# 2. Save NDJSON and ingest into offline DuckDB CBOM analyzer
Type "clear"
Enter
Sleep 400ms
Type "# 2. Save NDJSON, correlate with cbomkit-theia CBOM & compute HNDL risk tiers"
Enter
Sleep 600ms
Type "pqcmap scan --probe-pqc --quiet --ca-bundle ca.pem --timeout 1s --timeout-min 400ms -f targets.txt -o scan.jsonl"
Enter
Sleep 4.5s
Type "pqcmap-cbom --db demo.duckdb ingest-wire scan.jsonl"
Enter
Sleep 6s
Type "pqcmap-cbom --db demo.duckdb ingest-cbom theia.cbom.json --import-id disk-cbom"
Enter
Sleep 5s
Type "pqcmap-cbom --db demo.duckdb load-inventory inventory.yaml"
Enter
Sleep 5s
Type "pqcmap-cbom --db demo.duckdb correlate --crqc-horizon-year 2030"
Enter
Sleep 7s

# 3. Export redacted CycloneDX 1.7 CBOM + standalone HTML & Markdown reports
Type "clear"
Enter
Sleep 400ms
Type "# 3. Export redacted CycloneDX 1.7 CBOM & generate standalone HTML + Markdown reports"
Enter
Sleep 600ms
Type "pqcmap-cbom --db demo.duckdb export --spec-version 1.7 --redact -o unified.cdx.json"
Enter
Sleep 4.5s
Type "pqcmap-cbom --db demo.duckdb report --format html -o dashboard.html"
Enter
Sleep 4.5s
Type "pqcmap-cbom --db demo.duckdb report --format md -o report.md"
Enter
Sleep 4.5s

# 4. Open the generated Markdown report interactively in less
Type "# 4. Open the generated Markdown report interactively"
Enter
Sleep 600ms
Type "less report.md"
Enter
Sleep 7s
Down 6
Sleep 3s
Type "q"
Sleep 2s
