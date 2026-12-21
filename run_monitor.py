#!/usr/bin/env python3
"""CISA KEV and NIST NVD Alert Starter

Runs the dvsllc/nist-nvd-cisa-kev-vulnerabilities Apify Actor for each configured query, saves the
normalized JSON records, writes a flat CSV, and diffs this run against the
previous run so you can see which records are new.

Standard library only. Needs an Apify API token in the APIFY_TOKEN environment
variable (https://console.apify.com/settings/integrations).
"""
import csv
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ACTOR = "dvsllc~nist-nvd-cisa-kev-vulnerabilities"
ENDPOINT = "https://api.apify.com/v2/acts/{actor}/run-sync-get-dataset-items"

# Default queries. One set of output files per key. Override with MONITOR_INPUTS
# (a JSON object of the same shape) in the environment.
DEFAULT_INPUTS = {'kev': {'mode': 'kev_enriched', 'maxResults': 100}}

OUT_DIR = os.environ.get("OUTPUT_DIR", "output")
PREV_DIR = os.environ.get("PREVIOUS_DIR", os.path.join(OUT_DIR, "previous"))


def record_key(rec):
    return f"{rec.get('dataset', '')}:{rec.get('id', '')}"


def run_actor(token, actor_input):
    url = ENDPOINT.format(actor=ACTOR) + "?" + urllib.parse.urlencode({"timeout": 300, "format": "json"})
    req = urllib.request.Request(
        url,
        data=json.dumps(actor_input).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=330) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")[:500]
        raise SystemExit(f"Apify returned HTTP {e.code} for {ACTOR}: {body}")


def flatten(rec):
    row = {k: rec.get(k) for k in ("source", "dataset", "id", "fetchedAt", "url", "summary")}
    for k, v in (rec.get("data") or {}).items():
        if k == "raw":
            continue
        row[f"data.{k}"] = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v
    return row


def write_csv(path, rows):
    cols = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols or ["id"])
        w.writeheader()
        w.writerows(rows)


def load_json(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main():
    token = os.environ.get("APIFY_TOKEN", "").strip()
    if not token:
        raise SystemExit("APIFY_TOKEN is not set.")
    override = os.environ.get("MONITOR_INPUTS", "").strip()
    inputs = json.loads(override) if override else DEFAULT_INPUTS
    os.makedirs(OUT_DIR, exist_ok=True)

    summary = {"actor": ACTOR.replace("~", "/"), "runAt": datetime.now(timezone.utc).isoformat(), "queries": {}}
    new_rows = []
    for name, actor_input in inputs.items():
        records = run_actor(token, actor_input)
        if not isinstance(records, list):
            raise SystemExit(f"Unexpected response for query {name}: {type(records).__name__}")
        with open(os.path.join(OUT_DIR, f"{name}.json"), "w", encoding="utf-8") as f:
            json.dump(records, f, indent=2, ensure_ascii=False)
        write_csv(os.path.join(OUT_DIR, f"{name}.csv"), [flatten(r) for r in records])

        previous = load_json(os.path.join(PREV_DIR, f"{name}.json"))
        if previous is None:
            new = []
            status = "baseline (no previous run to compare)"
        else:
            seen = {record_key(r) for r in previous}
            new = [r for r in records if record_key(r) not in seen]
            status = "compared with previous run"
        with open(os.path.join(OUT_DIR, f"{name}.new.json"), "w", encoding="utf-8") as f:
            json.dump(new, f, indent=2, ensure_ascii=False)
        new_rows.extend(flatten(r) for r in new)
        summary["queries"][name] = {"input": actor_input, "records": len(records), "new": len(new), "status": status}
        print(f"{name}: {len(records)} records, {len(new)} new ({status})")

    write_csv(os.path.join(OUT_DIR, "new_records.csv"), new_rows)
    with open(os.path.join(OUT_DIR, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    step_out = os.environ.get("GITHUB_OUTPUT")
    if step_out:
        with open(step_out, "a", encoding="utf-8") as f:
            f.write(f"new_count={len(new_rows)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
