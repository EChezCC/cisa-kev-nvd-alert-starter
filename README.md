# CISA KEV and NIST NVD Alert Starter

A tiny, MIT-licensed starter that checks entries in the CISA Known Exploited Vulnerabilities catalog, enriched with NIST NVD data once a week with GitHub Actions and shows you which records are new since the last run.

It calls the [dvsllc/nist-nvd-cisa-kev-vulnerabilities](https://apify.com/dvsllc/nist-nvd-cisa-kev-vulnerabilities) Actor on Apify through the Apify REST API. No packages to install: `run_monitor.py` uses only the Python standard library. The script starts the Actor asynchronously with a 19-minute run timeout and waits up to about 20 minutes for it to finish, because the default `kev_enriched` query can take longer than the Actor's 300-second default timeout.

- Actor page and docs: https://apify.com/dvsllc/nist-nvd-cisa-kev-vulnerabilities
- Landing page with input fields, output fields and samples: https://datavisualsolutions.com/data-apis/cve-kev-vulnerabilities/
- All five DVS US federal open-data APIs: https://datavisualsolutions.com/data-apis/
- MCP server for AI agents (Official MCP Registry): `com.datavisualsolutions/us-open-data` v1.0.0, served by `https://mcp.apify.com?tools=dvsllc/nist-nvd-cisa-kev-vulnerabilities`

Useful for AppSec, SecOps and MSP teams that want a weekly list of known-exploited CVEs, with newly added ones called out.

## Quickstart (local)

```bash
git clone https://github.com/EChezCC/cisa-kev-nvd-alert-starter.git
cd cisa-kev-nvd-alert-starter
export APIFY_TOKEN="your-apify-api-token"
python3 run_monitor.py
```

Output goes to `output/`:

| File | Contents |
| --- | --- |
| `<query>.json` | Normalized records returned by the Actor |
| `<query>.csv` | The same records flattened for spreadsheets |
| `<query>.new.json` | Records not seen in the previous run |
| `new_records.csv` | All new records across queries |
| `summary.json` | Record counts and new counts per query |

To compare against an earlier run locally, copy the earlier `<query>.json` files into `output/previous/` before running again.

## Weekly monitoring with GitHub Actions (free for public repos)

1. Create your own copy of this repository (use this template or fork it).
2. In the repository, open **Settings > Secrets and variables > Actions** and add a secret named `APIFY_TOKEN` with your Apify API token.
3. Open the **Actions** tab, enable workflows, and run **Weekly monitor** once with **Run workflow**. That first run is the baseline.
4. After that, the workflow runs every Monday at 12:17 UTC. Each run starts the Actor asynchronously with a 19-minute timeout, waits up to about 20 minutes for the default query to finish, then saves its JSON and CSV files as a workflow artifact (kept 90 days) and keeps the latest results in the Actions cache so the next run can diff against them.

Until `APIFY_TOKEN` is set, the scheduled workflow skips with a notice instead of failing.

Default queries:

```json
{
  "kev": {
    "mode": "kev_enriched",
    "maxResults": 100
  }
}
```

To change them without editing code, pass a JSON object with the same shape as the `monitor_inputs` input when you click **Run workflow**, or set the `MONITOR_INPUTS` environment variable locally. Input field reference: https://datavisualsolutions.com/data-apis/cve-kev-vulnerabilities/

## Cost

Runs are billed to your own Apify account, pay per event. Default weekly run: 100 results = about $0.30 per weekly run at $0.003 per result plus $0.00005 per start. GitHub Actions minutes are free for public repositories. There are no other services or paid dependencies.

## Output format

Every record uses the same normalized envelope: `source`, `dataset`, `id`, `fetchedAt`, `url`, `summary`, and `data` (normalized fields plus the original source record in `data.raw`). Records are identified by `dataset` + `id` when diffing.

## Data source

NIST National Vulnerability Database (NVD) and the CISA Known Exploited Vulnerabilities catalog. Works of the U.S. federal government are generally in the public domain in the United States.

## License

MIT. See [LICENSE](LICENSE).
