# Lab batch: ghcr.io, batch 2 (2026-12-14)

The second ghcr.io batch: 20 more images from the LinuxServer.io catalogue, none of them with a Tephra rule. The
method is the same as batch 1 (`lab-batch-ghcr-1-2026-12-13.md`):
- each image was pulled and run with its defaults on a loopback port;
- Hinterland 3.3.0 with its packs (`-IdentifyPaths -VersionPaths`) and Tephra (`tools/sidebyside/tephra_scan.py`)
  scanned the same targets;
- every rule cites its image digest, and there are 20 conformance cases (`lab-2026-12-14-ghcr2-*`);
- the containers, images and volumes were deleted afterwards.

SickChill was in the plan, but LinuxServer.io no longer publishes it for amd64, so SyncLounge took its place.

## Before

| | Primary product named | Other detections only this tool made |
|---|---|---|
| Hinterland | 0 of 20 | 31 built-in false positives (catch-all pages), HSTS, Basic auth, Underscore, Prototype, script.aculo.us, DataTables (3), Modernizr, Highcharts, ZeroClipboard (as Clipboard.js), Bootstrap on Medusa |
| Tephra | 0 of 20 | the framework underneath (Flask, Kestrel, Express, Next.js) and some libraries |

Neither tool knew any of the 20: Calibre-Web, SmokePing, LibreSpeed, Healthchecks, Ombi, Overseerr, Mylar3,
LazyLibrarian, Medusa, SyncLounge, SickGear, NZBGet, NZBHydra 2, pyLoad, The Lounge, Tvheadend, PairDrop, Duplicati,
Airsonic-Advanced and Domoticz. Across the two ghcr.io batches, the primary product was unknown to both tools on 36
of 38 images.

## Added

**20 products from the lab runs.**

Versions:
- from the page: SmokePing's footer, Healthchecks' footer, Mylar3's footer, PairDrop's about dialog, and Duplicati's
  `oem.js?v=`;
- from a header: NZBGet's and pyLoad's `Server`;
- from a public endpoint, as a version probe:
  - Ombi's `/api/v1/Status/info`;
  - Overseerr's `/api/v1/status`;
  - Medusa's `X-Medusa-Server` header, which even its 401 API response carries.

Rules for less obvious cases:
- **Airsonic-Advanced** answers `/` with Spring Security's generic `401 Basic realm="Realm"`. An identify probe of
  `/login` finds its login page.
- **Healthchecks'** title carries the configurable site name, so it is identified from its footer and its own
  `tom-select.hc.css`.

**Highcharts:** a new product from its npm files, seen on Domoticz.

**Libraries Hinterland found that Tephra missed:**
- Underscore's `underscore-umd-min.js` (npm).
- DataTables' `jquery.dataTables.js` and `dataTables.js` (npm, 1.x and 2.x), and a versioned file name seen on Mylar3.
- Modernizr's `modernizr-<version>.min.js`.
- Prototype and script.aculo.us. SmokePing serves both; the image's own files carry versions 1.7.3 and 1.9.0.

The new DataTables rule also detects it on the Jackett case from batch 1, which loads it.

**Redacted:** every conformance case has cookie values, CSRF tokens and Mylar3's server-sent-events key replaced.
Overseerr's 220 KB page is cut after `</head>`.

## After

| | Primary product named | Only Hinterland, by a rule |
|---|---|---|
| Tephra | 20 of 20 (12 with a version) | 31 built-in false positives, HSTS twice, Basic auth, Bootstrap on Medusa (its page loads only Bootstrap Form Helpers), ZeroClipboard named as Clipboard.js |

**Versions:**
- 52 the same in both tools, 2 only from Tephra.
- 2 only from Hinterland:
  - "Bootstrap 154" on SickGear is a cache-buster;
  - "Bootstrap 3.3.7" on LazyLibrarian comes from a Bootswatch theme on the Bootstrap CDN. Tephra has no Bootswatch
    rule.

**Name checklist** (Overlap run on 060de14, against the run after batch 1): Recog 283 → 285 of 1,947 vendor and product
names, nuclei-templates 194 → 196, WhatWeb 168 → 169, webappanalyzer 655 → 656. Most of these apps are in none of
the upstream sets, so the count barely moves.

**Overlap:** the 4 findings on the new rules (`overlap-review-7-2026-12-14.md`) were each checked against the lab
capture and confirmed. Two are LibreSpeed's title, one is a generic version pattern on Medusa's header, and one is
the Vue CLI template sentence on SyncLounge's page.

## Lab notes

- **IPv4-only lab.**
  - LibreSpeed needed its nginx `listen [::]` lines removed.
  - Healthchecks needed `LISTEN_IPV6=false`, and refuses to start without `SITE_ROOT`.
  - Duplicati refuses to start without `SETTINGS_ENCRYPTION_KEY`.
- **Platform.** SickChill's LinuxServer.io image no longer has an amd64 build, so the pull failed even with `--platform linux/amd64`.
