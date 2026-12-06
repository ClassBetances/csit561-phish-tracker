#!/usr/bin/env python3
"""
Phishing freshness tracker (CSIT 561 - Blocklist vs. ML project).

Pulls newly reported phishing URLs from public feeds, checks each one against
Google Safe Browsing the moment it is first seen (T0), then re-checks it at
fixed checkpoints so we can measure how long the blocklist takes to catch up.

SAFETY: URLs are only ever handled as text. This script never opens, fetches,
or resolves a phishing URL. The only network calls go to the feeds and to the
Safe Browsing API.

Usage:
    python phish_tracker.py run                 # collect + T0 checks + due re-checks (run hourly)
    python phish_tracker.py add-benign FILE     # add fresh legitimate URLs (one per line)
    python phish_tracker.py report              # detection rate at each checkpoint
    python phish_tracker.py export out.csv      # one row per URL, for modeling/analysis

Environment:
    GSB_API_KEY          Google Safe Browsing API key (required for `run`)
    (Fresh legitimate URLs are collected automatically from Hacker News and GDELT news.)
    PHISHSTATS_API_KEY   optional; free PhishStats key (raises daily limit)
    TRACKER_DB           optional; database path (default data/tracker.db)
"""

import argparse
import csv
import io
import random
import zipfile
import urllib.parse
import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

DB_PATH = os.environ.get("TRACKER_DB", "data/tracker.db")

# Hours after T0 at which Safe Browsing is re-queried. The slides report
# 0 / 24 / 72; the extra points make the "blocklist delay" estimate sharper.
CHECKPOINTS_H = [0, 6, 12, 24, 48, 72]

GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}"
GSB_BATCH = 500  # API maximum per request
GSB_THREAT_TYPES = [
    "SOCIAL_ENGINEERING",  # phishing - the one that matters for this study
    "MALWARE",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]

OPENPHISH_FEED = "https://openphish.com/feed.txt"
PHISHSTATS_API = "https://api.phishstats.info/api/phishing?_sort=-id&_p=0&_size=100"
USER_AGENT = "csit561-phish-freshness-study/1.0 (academic, non-commercial)"

SCHEMA = """
CREATE TABLE IF NOT EXISTS urls (
    id                INTEGER PRIMARY KEY,
    url               TEXT NOT NULL UNIQUE,
    label             TEXT NOT NULL,          -- 'phish' or 'benign'
    source            TEXT NOT NULL,          -- openphish, phishstats, or benign source name
    cohort            TEXT NOT NULL,          -- 'fresh' (counts for freshness) or 'baseline'
    source_first_seen TEXT,                   -- timestamp reported by the feed, if it gives one
    t0                TEXT NOT NULL           -- when WE first saw it (UTC, ISO 8601)
);
CREATE TABLE IF NOT EXISTS checks (
    url_id        INTEGER NOT NULL REFERENCES urls(id),
    checkpoint_h  INTEGER NOT NULL,           -- scheduled checkpoint (0, 6, 12, 24, 48, 72)
    checked_at    TEXT NOT NULL,              -- actual query time (UTC)
    elapsed_h     REAL NOT NULL,              -- actual hours since t0 (runs can be late)
    listed        INTEGER NOT NULL,           -- 1 if Safe Browsing matched ANY threat type
    phishing      INTEGER NOT NULL,           -- 1 if matched SOCIAL_ENGINEERING specifically
    threat_types  TEXT,
    PRIMARY KEY (url_id, checkpoint_h)
);
CREATE TABLE IF NOT EXISTS sources (
    name          TEXT PRIMARY KEY,
    first_polled  TEXT,
    last_polled   TEXT,
    last_status   TEXT
);
"""


# --------------------------------------------------------------------------- helpers

def now_utc():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def log(msg):
    print(f"[{iso(now_utc())}] {msg}", flush=True)


def connect(path=DB_PATH):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    return conn


def http_get(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def http_get_bytes(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def http_post_json(url, body, timeout=30, retries=3):
    data = json.dumps(body).encode("utf-8")
    for attempt in range(retries):
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                time.sleep(2 ** attempt * 5)
                continue
            raise
        except urllib.error.URLError:
            if attempt < retries - 1:
                time.sleep(2 ** attempt * 5)
                continue
            raise


def clean_url(u):
    u = (u or "").strip()
    if not u.lower().startswith(("http://", "https://")):
        return None
    return u


# --------------------------------------------------------------------------- feeds

def fetch_openphish():
    """Free community feed. Plain text, one URL per line, no timestamps."""
    text = http_get(OPENPHISH_FEED)
    return [(u, None) for u in map(clean_url, text.splitlines()) if u]


def fetch_phishstats():
    """Most recent ~100 PhishStats entries, with PhishStats' own first-seen date."""
    headers = {}
    key = os.environ.get("PHISHSTATS_API_KEY")
    if key:
        headers["X-API-Key"] = key
    rows = json.loads(http_get(PHISHSTATS_API, headers=headers))
    out = []
    for r in rows if isinstance(rows, list) else []:
        u = clean_url(r.get("url"))
        if u:
            out.append((u, r.get("date")))
    return out


HN_NEW = "https://hacker-news.firebaseio.com/v0/newstories.json"
HN_ITEM = "https://hacker-news.firebaseio.com/v0/item/{id}.json"
HN_PER_RUN = 40  # newest stories checked per run (~40 small requests)


def fetch_hn_benign():
    """Fresh LEGITIMATE URLs: links just submitted to Hacker News.

    Real sites with real paths, newly shared, so they match the phishing URLs
    in timing. Not guaranteed clean: any of these that Safe Browsing lists
    should be inspected by hand before counting it as a false positive.
    """
    ids = json.loads(http_get(HN_NEW))[:HN_PER_RUN]
    out = []
    for i in ids:
        try:
            item = json.loads(http_get(HN_ITEM.format(id=i), timeout=15)) or {}
        except Exception:
            continue
        u = clean_url(item.get("url"))
        if u:
            out.append((u, None))
    return out


GDELT_LAST = "http://data.gdeltproject.org/gdeltv2/lastupdate.txt"
GDELT_PER_RUN = 40  # legitimate URLs sampled per run, at most one per domain


def fetch_gdelt_benign():
    """Fresh LEGITIMATE URLs: news articles from GDELT's latest 15-minute export.

    A second benign source that is independent of Hacker News (which the ML
    models were trained on), so the false-positive test is source-disjoint.
    Tens of thousands of news sites worldwide; one URL per domain per run so
    no single outlet dominates. Not guaranteed clean: inspect any that Safe
    Browsing lists.
    """
    lines = http_get(GDELT_LAST).splitlines()
    export = next(l.split()[-1] for l in lines if l.strip().endswith(".export.CSV.zip"))
    with zipfile.ZipFile(io.BytesIO(http_get_bytes(export))) as z:
        text = z.read(z.namelist()[0]).decode("utf-8", errors="replace")
    by_domain = {}
    for row in text.splitlines():
        u = clean_url(row.split("\t")[-1])  # SOURCEURL is the last column
        if not u:
            continue
        host = (urllib.parse.urlsplit(u).hostname or "").lower()
        domain = host[4:] if host.startswith("www.") else host
        by_domain.setdefault(domain, u)
    urls = list(by_domain.values())
    random.shuffle(urls)
    return [(u, None) for u in urls[:GDELT_PER_RUN]]


FEEDS = {
    "openphish": fetch_openphish,
    "phishstats": fetch_phishstats,
    "hn": fetch_hn_benign,
    "gdelt": fetch_gdelt_benign,
}
FEED_LABEL = {"hn": "benign", "gdelt": "benign"}  # everything else is phishing


def collect(conn, feeds, t):
    """Insert URLs we have not seen before. Returns ids of newly inserted rows.

    The first time a feed is ever polled, everything already in it is marked
    'baseline' instead of 'fresh': those URLs may be days old, so their T0
    would be meaningless. Only URLs that appear AFTER the first poll count
    toward the freshness experiment.
    """
    new_ids = []
    for name in feeds:
        row = conn.execute("SELECT first_polled FROM sources WHERE name=?", (name,)).fetchone()
        first_poll = row is None or row[0] is None
        try:
            items = FEEDS[name]()
            status = f"ok ({len(items)} urls)"
        except Exception as e:  # a feed being down should not stop the run
            log(f"{name}: fetch failed: {e}")
            conn.execute(
                "INSERT INTO sources(name, last_polled, last_status) VALUES(?,?,?) "
                "ON CONFLICT(name) DO UPDATE SET last_polled=excluded.last_polled, last_status=excluded.last_status",
                (name, iso(t), f"error: {e}"),
            )
            continue

        label = FEED_LABEL.get(name, "phish")
        # Benign URLs are always usable; only phishing needs a trustworthy T0.
        cohort = "baseline" if (first_poll and label == "phish") else "fresh"
        added = 0
        for url, src_seen in items:
            cur = conn.execute(
                "INSERT OR IGNORE INTO urls(url, label, source, cohort, source_first_seen, t0) "
                "VALUES(?, ?, ?, ?, ?, ?)",
                (url, label, name, cohort, src_seen, iso(t)),
            )
            if cur.rowcount:
                new_ids.append(cur.lastrowid)
                added += 1
        conn.execute(
            "INSERT INTO sources(name, first_polled, last_polled, last_status) VALUES(?,?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET last_polled=excluded.last_polled, last_status=excluded.last_status, "
            "first_polled=COALESCE(sources.first_polled, excluded.first_polled)",
            (name, iso(t), iso(t), status),
        )
        log(f"{name}: {len(items)} in feed, {added} new ({cohort})")
    conn.commit()
    return new_ids


# --------------------------------------------------------------------------- Safe Browsing

def gsb_lookup(urls, key):
    """Return {url: set(threat types)} for every URL Safe Browsing lists."""
    hits = {}
    endpoint = GSB_ENDPOINT.format(key=key)
    for i in range(0, len(urls), GSB_BATCH):
        batch = urls[i:i + GSB_BATCH]
        body = {
            "client": {"clientId": "csit561-phish-study", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": GSB_THREAT_TYPES,
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in batch],
            },
        }
        resp = http_post_json(endpoint, body)
        for m in resp.get("matches", []):
            hits.setdefault(m["threat"]["url"], set()).add(m["threatType"])
    return hits


def due_checks(conn, t):
    """(url_id, url, checkpoint_h, t0) for every checkpoint that is now due."""
    rows = conn.execute(
        "SELECT u.id, u.url, u.t0, GROUP_CONCAT(c.checkpoint_h) "
        "FROM urls u LEFT JOIN checks c ON c.url_id = u.id GROUP BY u.id"
    ).fetchall()
    due = []
    for uid, url, t0, done in rows:
        done_set = {int(x) for x in done.split(",")} if done else set()
        if len(done_set) == len(CHECKPOINTS_H):
            continue
        age_h = (t - parse_iso(t0)).total_seconds() / 3600
        for cp in CHECKPOINTS_H:
            if cp not in done_set and age_h >= cp:
                due.append((uid, url, cp, t0))
    return due


def run_checks(conn, key, t, lookup=gsb_lookup):
    due = due_checks(conn, t)
    if not due:
        log("no checks due")
        return 0
    # One query per distinct URL per run, even if several checkpoints are overdue
    # (e.g. after a missed run). elapsed_h records the true timing either way.
    urls = sorted({d[1] for d in due})
    hits = lookup(urls, key)
    checked_at = iso(t)
    for uid, url, cp, t0 in due:
        types = hits.get(url, set())
        elapsed = round((t - parse_iso(t0)).total_seconds() / 3600, 2)
        conn.execute(
            "INSERT OR IGNORE INTO checks(url_id, checkpoint_h, checked_at, elapsed_h, listed, phishing, threat_types) "
            "VALUES(?,?,?,?,?,?,?)",
            (uid, cp, checked_at, elapsed, int(bool(types)),
             int("SOCIAL_ENGINEERING" in types), ",".join(sorted(types)) or None),
        )
    conn.commit()
    log(f"recorded {len(due)} checks across {len(urls)} urls ({len(hits)} listed)")
    return len(due)


# --------------------------------------------------------------------------- commands

def cmd_run(args):
    key = os.environ.get("GSB_API_KEY")
    if not key and not args.dry_run:
        sys.exit("GSB_API_KEY is not set. (Use --dry-run to test without querying Google.)")
    lookup = (lambda urls, k: {}) if args.dry_run else gsb_lookup
    conn = connect(args.db)
    t = now_utc()
    feeds = [f for f in FEEDS if f not in (args.skip or [])]
    collect(conn, feeds, t)
    run_checks(conn, key, t, lookup=lookup)


def cmd_add_benign(args):
    conn = connect(args.db)
    t = now_utc()
    added = 0
    with open(args.file) as fh:
        for line in fh:
            u = clean_url(line)
            if not u:
                continue
            cur = conn.execute(
                "INSERT OR IGNORE INTO urls(url, label, source, cohort, t0) VALUES(?, 'benign', ?, 'fresh', ?)",
                (u, args.source, iso(t)),
            )
            added += cur.rowcount
    conn.commit()
    log(f"added {added} benign urls from {args.file} (they get checked on the next run)")


def cmd_report(args):
    conn = connect(args.db)
    print(f"Database: {args.db}")
    for name, first, last, status in conn.execute("SELECT * FROM sources ORDER BY name"):
        print(f"  source {name:<11} first polled {first}  last {last}  [{status}]")
    print()
    benign_sources = [r[0] for r in conn.execute(
        "SELECT DISTINCT source FROM urls WHERE label='benign' ORDER BY source")]
    groups = [("phish", "fresh", None), ("phish", "baseline", None)]
    groups += [("benign", "fresh", src) for src in benign_sources]
    for label, cohort, src in groups:
        where = "u.label=? AND u.cohort=?" + (" AND u.source=?" if src else "")
        params = (label, cohort) + ((src,) if src else ())
        n = conn.execute("SELECT COUNT(*) FROM urls u WHERE " + where, params).fetchone()[0]
        if not n:
            continue
        print(f"{label} / {cohort}{' / ' + src if src else ''}: {n} urls")
        print(f"  {'checkpoint':>10}  {'checked':>8}  {'listed':>7}  {'rate':>7}  {'phishing-list rate':>18}")
        for cp in CHECKPOINTS_H:
            checked, listed, phish = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(c.listed),0), COALESCE(SUM(c.phishing),0) "
                "FROM checks c JOIN urls u ON u.id=c.url_id "
                "WHERE " + where + " AND c.checkpoint_h=?",
                params + (cp,),
            ).fetchone()
            if checked:
                print(f"  {('+' + str(cp) + 'h'):>10}  {checked:>8}  {listed:>7}  "
                      f"{listed / checked:>6.1%}  {phish / checked:>17.1%}")
        print()


def cmd_export(args):
    conn = connect(args.db)
    cols = ["url_id", "url", "label", "source", "cohort", "source_first_seen", "t0"]
    for cp in CHECKPOINTS_H:
        cols += [f"listed_{cp}h", f"phishing_{cp}h", f"elapsed_{cp}h"]
    checks = {}
    for uid, cp, el, listed, phish in conn.execute(
            "SELECT url_id, checkpoint_h, elapsed_h, listed, phishing FROM checks"):
        checks[(uid, cp)] = (listed, phish, el)
    with open(args.out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        n = 0
        for row in conn.execute(
                "SELECT id, url, label, source, cohort, source_first_seen, t0 FROM urls ORDER BY id"):
            out = list(row)
            for cp in CHECKPOINTS_H:
                out += list(checks.get((row[0], cp), ("", "", "")))
            w.writerow(out)
            n += 1
    log(f"wrote {n} rows to {args.out}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--db", default=DB_PATH)
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="collect new URLs and run all due Safe Browsing checks")
    r.add_argument("--skip", nargs="*", choices=list(FEEDS), help="feeds to skip this run")
    r.add_argument("--dry-run", action="store_true", help="don't call Safe Browsing (pipeline test)")
    r.set_defaults(func=cmd_run)

    b = sub.add_parser("add-benign", help="add legitimate URLs from a text file")
    b.add_argument("file")
    b.add_argument("--source", default="manual", help="label for where these came from")
    b.set_defaults(func=cmd_add_benign)

    sub.add_parser("report", help="detection rate per checkpoint").set_defaults(func=cmd_report)

    e = sub.add_parser("export", help="export one row per URL to CSV")
    e.add_argument("out")
    e.set_defaults(func=cmd_export)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
