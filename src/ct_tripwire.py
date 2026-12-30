#!/usr/bin/env python3
"""
CT Tripwire — Certificate Transparency monitoring for .dz brand impersonation.
Monitors crt.sh for new certs matching target brands, clusters by template reuse.
Designed for GH Actions cron (runs every 6h).
"""
import json, os, re, sys, time, hashlib, sqlite3
from datetime import datetime, timezone, timedelta
from urllib import request, parse
import urllib
from collections import defaultdict

DB_PATH = os.environ.get('CT_DB', './data/ct_tripwire.db')
TARGETS_FILE = os.path.join(os.path.dirname(__file__), 'targets.json')
CRTSH_API = 'https://crt.sh/?q={}&output=json'
UA = 'CT-Tripwire/1.0 (+https://marwan-naili.me/)'

# ---------- DB ----------
def init_db():
    parent = os.path.dirname(DB_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.execute('''CREATE TABLE IF NOT EXISTS certs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        crt_sh_id TEXT UNIQUE,
        issuer_ca_id TEXT,
        issuer_name TEXT,
        not_before TEXT,
        not_after TEXT,
        common_name TEXT,
        san_list TEXT,
        serial_number TEXT,
        sha256_fingerprint TEXT,
        template_hash TEXT,
        cluster_id TEXT,
        first_seen TEXT,
        raw_json TEXT
    )''')
    con.execute('''CREATE INDEX IF NOT EXISTS idx_template ON certs(template_hash)''')
    con.execute('''CREATE INDEX IF NOT EXISTS idx_cluster ON certs(cluster_id)''')
    con.execute('''CREATE INDEX IF NOT EXISTS idx_issuer ON certs(issuer_ca_id)''')
    con.commit()
    return con

# ---------- Targets ----------
def load_targets():
    if os.path.exists(TARGETS_FILE):
        return json.load(open(TARGETS_FILE))
    # Default .dz high-value targets
    return {
        "exact_domains": [
            "gov.dz", "sonatrach.dz", "mf.gov.dz", "poste.dz", "djezzy.dz", "ooredoo.dz", "mobilis.dz",
            "baridi.dz", "eldjazair.com.dz", "naftal.dz", "cpa.dz", "cnac.dz", "airalgerie.dz",
            "bnadel.dz", "bna.dz", "bdia.dz", "cncl.dz", "caar.dz", "arpt.dz", "mdn.dz"
        ],
        "brand_keywords": [
            "sonatrach", "naftal", "mobilis", "djezzy", "ooredoo", "poste", "baridi",
            "air algerie", "airalgerie", "etat algerien", "gouv dz", "ministere",
            "banque nationale", "bna", "bdia", "cnac", "cpa", "arpt", "mdn"
        ]
    }

# ---------- CT source fetch ----------
# OBSERVED: crt.sh hard-429s on concurrent requests and 502s under load.
# Single-threaded, paced, exponential backoff is the only pattern that survives.

def _parse_not_before(nb):
    """crt.sh returns naive UTC timestamps."""
    try:
        return datetime.fromisoformat(nb.replace('Z', '+00:00')).replace(tzinfo=timezone.utc)
    except Exception:
        return None

def fetch_crtsh(query, max_attempts=5, base_wait=8):
    url = CRTSH_API.format(parse.quote(query))
    last_err = None
    for attempt in range(max_attempts):
        req = request.Request(url, headers={'User-Agent': UA, 'Accept': 'application/json'})
        try:
            with request.urlopen(req, timeout=45) as r:
                return json.load(r)
        except Exception as e:
            last_err = e
            if attempt < max_attempts - 1:
                wait = base_wait * (2 ** attempt)
                print(f"    crt.sh {query}: {e} (retry {attempt+1}/{max_attempts-1} in {wait}s)")
                time.sleep(wait)
    raise last_err

def fetch_recent(targets, hours=6):
    """Paced single-threaded fetch; filter by not_before locally.
    crt.sh's after= parameter 502s unconditionally -> client-side filter."""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    all_certs = []
    seen_ids = set()
    domains = targets['exact_domains']
    failures = []
    for i, domain in enumerate(domains, 1):
        try:
            certs = fetch_crtsh(domain)
        except Exception as e:
            print(f"  [{i}/{len(domains)}] {domain}: FAILED ({e})")
            failures.append(domain)
            continue
        kept = 0
        for c in certs:
            cid = str(c.get('id') or '')
            if not cid or cid in seen_ids:
                continue
            nb_dt = _parse_not_before(c.get('not_before', ''))
            if nb_dt and nb_dt >= cutoff:
                seen_ids.add(cid)
                all_certs.append(c)
                kept += 1
        print(f"  [{i}/{len(domains)}] {domain}: {len(certs)} total, {kept} in window")
        time.sleep(2)  # pace against crt.sh rate limiting
    if failures:
        print(f"  ({len(failures)} domains failed: {', '.join(failures)})")
    return all_certs

# ---------- Template extraction ----------
def extract_template(cert):
    """Extract structural template for clustering."""
    parts = []
    # Issuer CA ID is strongest template signal
    if cert.get('issuer_ca_id'):
        parts.append(f"ca:{cert['issuer_ca_id']}")
    # Key algorithm / size if available
    # crt.sh doesn't always expose key info; skip for now
    # SAN count and pattern
    san = cert.get('name_value', '')
    sans = [s.strip() for s in san.replace('\n', ' ').split() if s.strip()]
    parts.append(f"san_count:{len(sans)}")
    # Wildcard pattern
    wc = sum(1 for s in sans if s.startswith('*.'))
    parts.append(f"wildcard:{wc}")
    # TLD distribution
    tlds = defaultdict(int)
    for s in sans:
        if '.' in s:
            tlds[s.split('.')[-1].lower()] += 1
    parts.append(f"tlds:{','.join(f'{k}{v}' for k,v in sorted(tlds.items()))}")
    return '|'.join(parts)

def template_hash(template):
    return hashlib.sha256(template.encode()).hexdigest()[:16]

# ---------- Matching ----------
def matches_targets(cert, targets):
    cn = (cert.get('common_name') or '').lower()
    san = (cert.get('name_value') or '').lower()
    all_names = cn + ' ' + san
    for d in targets['exact_domains']:
        if d in all_names:
            return True, f"exact:{d}"
    for kw in targets['brand_keywords']:
        if kw in all_names:
            return True, f"keyword:{kw}"
    return False, None

# ---------- Clustering ----------
def cluster_certs(con, hours=168):
    """Cluster certs by template_hash within time window."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    cur = con.execute('''
        SELECT id, template_hash, issuer_ca_id, first_seen
        FROM certs WHERE first_seen > ? AND cluster_id IS NULL
        ORDER BY template_hash, first_seen
    ''', (since,))
    rows = cur.fetchall()
    clusters = defaultdict(list)
    for cid, th, ica, fs in rows:
        clusters[th].append((cid, ica, fs))
    cluster_id = 0
    for th, members in clusters.items():
        if len(members) >= 2:
            cluster_id += 1
            cid_str = f"cluster_{cluster_id:04d}_{th[:8]}"
            for m in members:
                con.execute('UPDATE certs SET cluster_id=? WHERE id=?', (cid_str, m[0]))
    con.commit()
    return cluster_id

# ---------- Main ----------
def main(hours=6, out_dir=None):
    con = init_db()
    targets = load_targets()

    # Fetch recent .dz certs
    print(f"[{datetime.now().isoformat()}] Fetching recent certs for {len(targets['exact_domains'])} target domains (window {hours}h)...")
    try:
        certs = fetch_recent(targets, hours=hours)
    except Exception as e:
        print(f"Fetch failed: {e}", file=sys.stderr)
        sys.exit(1)

    new_count = 0
    match_count = 0
    for c in certs:
        crt_sh_id = str(c.get('id') or c.get('crt_sh_id') or c.get('ID') or '')
        if not crt_sh_id:
            continue
        # Upsert
        template = extract_template(c)
        th = template_hash(template)
        matched, reason = matches_targets(c, targets)
        try:
            con.execute('''
                INSERT OR IGNORE INTO certs
                (crt_sh_id, issuer_ca_id, issuer_name, not_before, not_after,
                 common_name, san_list, serial_number, sha256_fingerprint,
                 template_hash, cluster_id, first_seen, raw_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            ''', (
                crt_sh_id,
                c.get('issuer_ca_id'), c.get('issuer_name'),
                c.get('not_before'), c.get('not_after'),
                c.get('common_name'), c.get('name_value'),
                c.get('serial_number'), c.get('sha256'),
                th, None if not matched else 'matched',  # pre-mark matched
                datetime.now(timezone.utc).isoformat(),
                json.dumps(c)
            ))
            if con.total_changes > 0:
                new_count += 1
                if matched:
                    match_count += 1
                    con.execute('UPDATE certs SET cluster_id=? WHERE crt_sh_id=?', ('matched', crt_sh_id))
        except sqlite3.IntegrityError:
            pass

    # Cluster unmatched certs by template
    clusters_formed = cluster_certs(con)
    con.commit()

    # Output findings
    findings = []
    cur = con.execute('''
        SELECT crt_sh_id, issuer_name, common_name, san_list, template_hash, cluster_id, first_seen, raw_json
        FROM certs WHERE cluster_id IN ('matched') OR cluster_id LIKE 'cluster_%'
        ORDER BY first_seen DESC LIMIT 50
    ''')
    for row in cur.fetchall():
        findings.append({
            'crt_sh_id': row[0], 'issuer': row[1], 'cn': row[2], 'san': row[3],
            'template_hash': row[4], 'cluster_id': row[5], 'first_seen': row[6],
            'url': f'https://crt.sh/?id={row[0]}'
        })

    print(f"New certs: {new_count}, Brand matches: {match_count}, Clusters formed: {clusters_formed}")
    if findings:
        print(json.dumps(findings, indent=2))
        # Write findings file for GH Actions artifact
        # Determine output directory: argument > env var > default
        out_dir = out_dir or os.environ.get('CT_OUT') or './out/findings.json'
        if out_dir.endswith('.json'):
            parent = os.path.dirname(out_dir)
            if parent:
                os.makedirs(parent, exist_ok=True)
            out_path = out_dir
        else:
            os.makedirs(out_dir, exist_ok=True)
            ts = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
            out_path = f'{out_dir}/findings_{ts}.json'
        with open(out_path, 'w') as f:
            json.dump(findings, f, indent=2)

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='CT Tripwire – monitor .dz brand TLS certificates')
    parser.add_argument('--hours', type=int, default=6,
                        help='Lookback window in hours (default: 6)')
    parser.add_argument('--out-dir', type=str, default=None,
                        help='Findings JSON path or directory (default: env CT_OUT or ./out/findings.json)')
    args = parser.parse_args()
    main(hours=args.hours, out_dir=args.out_dir)