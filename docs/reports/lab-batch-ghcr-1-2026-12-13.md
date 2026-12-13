# Lab batch: ghcr.io, batch 1 (2026-12-13)

The third hold-out, after the two in `gap-2026-12-13.md`, section 3. It used 18 self-hosted application images from
ghcr.io: the LinuxServer.io builds and the projects' own images. None had a Tephra rule.

Each image was pulled, run with its defaults on a loopback port, and scanned the same way by Hinterland 3.3.0 (with its
packs, `-IdentifyPaths -VersionPaths`) and by Tephra (`tools/sidebyside/tephra_scan.py`). The image digests are in the
evidence of each rule and in the 20 conformance cases `lab-2026-12-13-ghcr1-*`. Afterwards the containers, images
and volumes were deleted.

## Before

| | Primary product named | Other detections only this tool made |
|---|---|---|
| Hinterland | 2 of 18 (SABnzbd and Transmission, both from a Recog server rule) | 10 built-in false positives (Cisco ASA, Ivanti, AD FS, Exchange, RD Web on catch-all pages), HSTS twice, CherryPy, Ext JS, Pure CSS, Socket.IO, Font Awesome |
| Tephra | 0 of 18 | the PHP, Python and Bootstrap stack underneath |

Neither tool knew Sonarr, Radarr, Prowlarr, Jackett, Bazarr, Tautulli, Heimdall, FreshRSS, Grocy, qBittorrent,
Deluge, Audiobookshelf, Navidrome, changedetection.io, LLDAP or Mealie. The two hold-outs before this one found 6
unknown products in 15. This batch found 16 in 18, all of them common in home and small-office self-hosting.

## Added

**From the lab runs: 18 products.**
- Sonarr, Radarr, Prowlarr, Jackett, Bazarr, Tautulli, Heimdall (the dashboard, ID `heimdall-dashboard`, kept apart
  from Dadrus Heimdall's CPE), FreshRSS, Grocy, SABnzbd, qBittorrent, Transmission, Deluge, Audiobookshelf,
  Navidrome, changedetection.io, LLDAP and Mealie.
- Versions come from:
  - asset tags: Tautulli, Heimdall (checked against the image's own `app.blade.php` and `config/app.php`), Grocy and
    SABnzbd;
  - page text: the title for Deluge, `window.__NUXT__` for Audiobookshelf, the meta description for Navidrome and the
    sidebar for changedetection.io;
  - Mealie's public `/api/app/about`, as a version probe.

**From source: Lidarr and Readarr.** Their `frontend/src/index.ejs` is the same template as the three Servarr apps
captured in the lab.

**From the libraries Hinterland found:**
- Ext JS: its file names, on Deluge.
- Tautulli's `Server: CherryPy/unknown`.
- File-name rules from the npm packages for Socket.IO, Pure.css and Font Awesome.

**Behaviours worth knowing:**
- Behind a port mapping, qBittorrent answers 401 `Unauthorized`, because the Host header's port isn't its own. It
  shows the login page only when the port matches. A rule covers each case.
- Jackett answers `/` with a redirect to `/UI/Dashboard`. The rule reads that Location from the redirect chain.

**Not probed, on purpose:**
- The Servarr apps' version is only in `/initialize.json`. With authentication off, that response also returns the
  API key, so Tephra does not request it.
- Bazarr's page and SABnzbd's setup wizard carry the API key the same way. Bazarr's rule stops before the key's value.
- The conformance cases zero every key and token and redact cookie values.
- For the vulnerability-management side, these are exposures worth a finding in their own right: an unauthenticated
  Servarr, Bazarr or unconfigured SABnzbd hands out its API key.

## After

| | Primary product named | Only Hinterland, by a rule |
|---|---|---|
| Tephra | 18 of 18 | 10 built-in false positives and HSTS twice |

**Versions:**
- 32 the same in both tools, 1 only from Tephra.
- 3 only from Hinterland, none of them right:
  - "Bootstrap 5.1.3" on SABnzbd is SABnzbd's own version;
  - "Flask 3.1.9" is Werkzeug's;
  - "Bootstrap 3" on Tautulli is a folder name.

These 18 are now training data. They count toward coverage, not toward a fair measure.

**Name checklist** (Overlap run on 5c3a2c2, against the run on a67cd87): webappanalyzer 654 → 655, Recog 277 → 283 (of
1,947 vendor and product names), nuclei-templates 191 → 194, WhatWeb 165 → 168. These products are rarer in the
upstream web sets than in Recog.

**Overlap:** the 9 findings on the new rules (`overlap-review-6-2026-12-13.md`) were each checked against the lab
capture and confirmed: titles, the Server values of Transmission and Kestrel, Navidrome's meta description and
qBittorrent's 401 response.

## Harness and lab notes

- **Scanner fix.** `tools/sidebyside/tephra_scan.py` now passes the Location values and headers of the redirects it
  follows, as `spec/vocabulary.json` defines `location` and `header:<name>`. Before, only the final response
  counted, which hid Jackett. The earlier reports' numbers came from the old scanner; on those targets the change
  can only add detections.
- **IPv4-only lab.** The lab has no IPv6. LinuxServer.io's nginx-based images and LLDAP needed their IPv6 listeners
  removed (`listen [::]`, `LLDAP_HTTP_HOST=0.0.0.0`) to start. That doesn't change their responses.
- **Pulls.** ghcr.io pulls had no rate-limit trouble, so 18 images came down in about two minutes. More batches
  from ghcr.io are cheap.
