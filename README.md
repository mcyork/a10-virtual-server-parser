# A10 Virtual Server Parser

Exploratory tooling for A10 Thunder aXAPI v3 — built with AI assistance to understand, trace, and compare virtual server configurations across partitions and sites.

## What it does

- **Dependency tracing** — Walk a virtual server's full tree: ports → service groups → real servers, SSL templates, persistence, aFlex scripts
- **aFlex pool discovery** — Parse `@pool` hints from aFlex (Tcl) scripts to resolve dynamic backend routing
- **Multi-partition support** — Scan all partitions on a device, trace VIPs by name or IP
- **Config drift detection** — Compare the same VIP across multiple A10 devices, flag differences in TLS settings, cipher suites, backend pools, cert expiry
- **HTML reports** — Self-contained single-file reports for documentation or drift review
- **Offline mode** — Dump a device config to JSON, run all analysis without live access

## Quick start

```bash
pip install -r requirements.txt
cp .env.example .env  # edit with your A10 host/credentials
```

### Trace a virtual server
```bash
python main.py --name VS_WEB_PROD              # live, single VS
python main.py --partition dmz1                 # live, all VS in partition
python main.py --from-file config.json --json   # offline, JSON output
```

### Generate a VIP report
```bash
python report.py 10.10.1.200                    # text report by IP
python report.py 10.10.1.200 --html report.html # HTML doc report
```

### Dump device config
```bash
python lab_dump.py                    # standard dump
python lab_dump.py --full             # includes cert metadata + aFlex text
```

### Drift detection across sites
```bash
python run.py seeds/compare.json              # text summary
python run.py seeds/compare.json --html drift.html  # HTML report
```

Seed file format:
```json
{
  "application": "Web Platform",
  "sites": [
    {"name": "dc1", "host": "10.0.1.1"},
    {"name": "dc2", "host": "10.0.2.1"}
  ],
  "vip_groups": [
    {"label": "Frontend", "ips": "10.10.1.200"}
  ]
}
```

Per-site credentials via env vars: `A10_DC1_USER`, `A10_DC1_PASS`, etc.

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `A10_HOST` | — | Device management IP |
| `A10_USERNAME` | `admin` | aXAPI username |
| `A10_PASSWORD` | `a10` | aXAPI password |
| `A10_VERIFY_SSL` | `false` | Verify TLS cert |

## aFlex @pool hints

aFlex scripts use Tcl and dynamically select backends at runtime, making static analysis impossible. This tool uses a comment convention to bridge the gap:

```tcl
# @pool: SG_WEB_443 condition=default
# @pool: SG_API_INTERNAL condition=client_addr 10.0.0.0/8
when HTTP_REQUEST {
    if { [IP::client_addr] starts_with "10." } {
        pool SG_API_INTERNAL
    } else {
        pool SG_WEB_443
    }
}
```

Scripts without `@pool` hints are flagged as unresolved in trace output.

## Background

Built while exploring A10 Thunder's aXAPI v3 on an AWS vThunder BYOL instance. Started as a curiosity project to understand the API surface through direct interaction — with significant AI assistance for interpreting responses and generating the parsing/reporting code.

## License

MIT
