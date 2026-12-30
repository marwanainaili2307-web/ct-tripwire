# ct-tripwire

Stdlib-only Certificate Transparency monitor for `.dz` brand impersonation.

It polls [crt.sh](https://crt.sh) for newly issued certificates matching a
watchlist of Algerian public-sector, banking, telecom, and energy brands
(`src/targets.json`), stores them in SQLite, and clusters them by structural
template (issuer CA, SAN count, wildcard pattern, TLD distribution) so
lookalike-domain campaigns reusing one certificate template surface as a
single cluster instead of scattered hits.

Defensive research tool: it only reads public CT log data. No scanning, no
probing of target infrastructure.

## Usage

Requires Python 3.11+. No dependencies.

```sh
python3 src/ct_tripwire.py --hours 6
```

Findings are written as JSON and printed to stdout. Certificates are kept in
a local SQLite database so repeat runs only report what is new.

## Configuration

| Env var  | Default                 | Meaning                          |
|----------|-------------------------|----------------------------------|
| `CT_DB`  | `./data/ct_tripwire.db` | SQLite database path             |
| `CT_OUT` | `./out/findings.json`   | Findings JSON path (or a directory for timestamped files) |

Edit `src/targets.json` to change watched domains (`exact_domains`) and
brand strings (`brand_keywords`).

## Workflows

- `ci.yml` — offline unit tests + byte-compile check on push/PR.
- `monitor.yml` — manual (`workflow_dispatch`) monitor run. Findings are
  uploaded as a workflow artifact only; nothing is committed back to the repo.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## License

MIT
