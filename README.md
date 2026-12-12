# Cyber Incident Watch

**[Open the live demo](https://alihadi-11.github.io/cyber-incident-watch/)**

A mobile-friendly dashboard for confirmed cyber incidents, public breach catalog entries, and government advisories. It is a starting point for research, not an exhaustive global feed or a real-time warning service.

| Record | How it gets here | Meaning of the dates |
| --- | --- | --- |
| **Confirmed incident** | A contributor verifies a public statement from the organization, regulator, or relevant authority and summarizes impact and defensive action. | Incident reported or detected date (month if that is all the source supports), and date the linked source was published. |
| **Public breach catalog** | Filtered metadata from [Have I Been Pwned's public Breaches API](https://haveibeenpwned.com/API/v3#AllBreaches). Does not query anyone's account or contain leaked records. | Reported breach date and date indexed by HIBP, which may be much later. |
| **Official advisory** | A title, publication date, and official link from [CERT-FR alerts](https://www.cert.cyber.gouv.fr/alerte/feed/) and [CERT-FR advisories](https://www.cert.cyber.gouv.fr/avis/feed/). | Publication date only. An advisory does not establish that a specific organization was breached. |

## Run locally

Open `index.html` to browse the bundled incidents without internet, or use `python3 -m http.server 8000` and open `http://localhost:8000`. The static site requires no API keys, database, or third-party JavaScript. Run `python3 scripts/update_feed.py` to update your local snapshot; a failed check of all sources leaves the existing snapshot unchanged. To reset to curated incidents only run the same command with `--offline`. Use `python3 -m unittest discover -s tests` and `node --check app.js` before sending changes.

## Publish and refresh

For this public GitHub repository: **Settings → Pages → Build and deployment → Source → GitHub Actions**. Then open **Actions → Refresh Cyber Incident Watch → Run workflow** and verify the deployed Pages link. The workflow runs at minute 23 each hour on GitHub's hosted runner, even when the maintainer's PC is off. GitHub can delay scheduled runs or disable them if the public repo has had no activity for 60 days. The site shows the last published check and flags feeds that were unavailable. If every feed fails on a scheduled/manual run, the published snapshot is kept. On a code push with all feeds unavailable, the site can still deploy its bundled curated snapshot.

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md). Good first contributions include verifying another country or industry, improving accessibility, or testing a public source's format. No personal records, exploit instructions, or links to leaked material.

## Attribution

Public breach catalog data: [Have I Been Pwned](https://haveibeenpwned.com/), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Entries are filtered and reformatted; original breach descriptions and records are not republished. CERT-FR advisory titles and dates link directly to their publishers. Original repository code is MIT licensed; that license does not apply to third-party source data.
