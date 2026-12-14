# Phishing tracker ver 0.01

Collects newly reported phishing URLs, checks each against Google Safe Browsing
at T0, then re-checks at +6h, +12h, +24h, +48h and +72h. URLs are handled as
text only; nothing ever visits them.

## general config

1. **Safe Browsing key:** in Google Cloud Console, create a project, enable the
   *Safe Browsing API*, create an API key, and restrict it to that API.
2. **PhishStats key (optional but recommended):** register free at
   phishstats.info and create a key under Settings → API keys. Without one,
   anonymous requests share a small per-IP daily cap, and GitHub's runner IPs
   are shared with everyone else.
3. **this repo:** push `phish_tracker.py`, `README.md` and
   `.github/workflows/collect.yml`. Keep it private: the database will hold
   live phishing URLs.
4. **Secrets:** Settings → Secrets and variables → Actions → add `GSB_API_KEY`
   (and `PHISHSTATS_API_KEY` if you have one).
5. **Start it:** Actions tab → `collect` → *Run workflow*. After that it runs
   hourly on its own.

## How "pulling at T0" actually works. 

The first poll of each feed is stored as `baseline`. Those URLs were already in
the feed, so their age is unknown. Only URLs that appear on later polls are
`fresh` and count for the freshness experiment. `t0` is when we first saw a
URL; `source_first_seen` is the feed's own timestamp when it provides one.

## Daily commands

```
python phish_tracker.py report               # detection rate per checkpoint
python phish_tracker.py export urls.csv      # one row per URL (for Berke / Noel)
python phish_tracker.py add-benign FILE --source tranco   # fresh legitimate URLs
```

`run --dry-run` tests the pipeline without calling Google.

## some glaring limitations to be taken note of while i do this project. 

- OpenPhish's free community feed updates about every 12 hours, so a URL's T0
  can be up to ~12h after OpenPhish detected it.
- PhishStats aggregates from several sources, reportedly including Google's own
  data. PhishStats URLs may therefore look "already listed" at T0. Report the
  two sources separately (the `source` column).
- PhishTank is not used: it has not accepted new accounts since 2020.
- Results are for the Safe Browsing Lookup API, not Chrome's real-time checks.
