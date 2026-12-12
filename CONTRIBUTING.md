# Contributing

An incident submission should modify `data/incidents.json` with a concise summary, not copy an article. Use only a first-party organization statement, official regulator or public agency, or applicable public filing. Include organization, country or region if established, reported or detected incident date (YYYY-MM-DD or YYYY-MM), distinct source publication date (or null if unavailable), an HTTPS source link, confirmed impact, and source-linked defensive steps. Keep uncertainty explicit rather than inventing dates or attributing the attacker. Exclude personal information, leaked datasets, proof-of-concept code, exploit instructions, stolen materials, and rumor.

Regenerate the offline snapshot with `python3 scripts/update_feed.py --offline`, run the tests, and open a pull request. To propose a new automated source, describe who publishes it, its geographic and subject coverage, the terms for reuse, safe fields, and how to detect stale or invalid data.
