# Lab batches: the rest of the LinuxServer.io catalogue (2026-12-14)

This picks up after ghcr.io batches 1 and 2 (`lab-batch-ghcr-1-2026-12-13.md`, `lab-batch-ghcr-2-2026-12-14.md`) and
works through the rest of the catalogue until nothing with a web interface is left. The catalogue is the image list in
`linuxserver/docker-documentation` at 138ca70: 231 live images.

Each batch uses the same method:
- every image runs with its defaults on a loopback port;
- Hinterland 3.3.0 with its packs and Tephra (`tools/sidebyside/tephra_scan.py`) scan the same targets;
- captures follow redirects on our own host only;
- conformance cases have keys, CSRF tokens and cookie values redacted;
- afterwards the containers, images, volumes and networks are deleted.

## The catalogue, sorted

| Group | Images | What it means for Tephra |
|---|---|---|
| Web desktop apps on Selkies | 100 | Desktop applications (browsers, editors, emulators, office suites) streamed to the browser by Selkies. The web surface is Selkies, whatever the app, so one product covers them: see the last batch. |
| Web desktop apps on KasmVNC | 4 | The same for KasmVNC (the base image, Kasm Workspaces, Series Troxide, SteamOS). |
| Base images and build tools | 13 | `baseimage-*`, `ci`, `ci-debug`, `build-agent`, `d2-builder`, `jenkins-builder`: no service. |
| Command-line tools and internal services | 8 | `ffmpeg`, `python`, `qemu-static`, `unrar`, `yq`, `kometa` (nothing listens), `modmanager` (a Docker mod cache) and `lsio-api` (LinuxServer.io's own API, not for public use). |
| Services that don't speak HTTP | 16 | `openssh-server` (Tephra reads the SSH banner), `mariadb` (MySQL banner), `rdesktop` (RDP), `wireguard`, `syslog-ng`, `fail2ban`, `ddclient`, `duckdns`, `rsnapshot`, `webgrabplus`, `doplarr`, `doplarr_rs` (Discord bots), `faster-whisper`, `piper` (Wyoming protocol), `ngircd` and `luanti` (IRC and a game server). |
| Web apps already in Tephra | 50 | Covered before, or by batches 1 and 2. |
| Web apps left | 40 | Batches 3 and 4. |

## Batch 3: 18 standalone web apps

**Images:** Apprise API, AudioSilo, Baby Buddy, beets, COPS, davos, FlexGet, Folding@home, HA Bridge, hiSHtory server,
HTPC Manager, Kavita, ldap-auth (nginx-ldap-auth), minisatip, mStream, OpenVSCode Server, OSCam and pwndrop. code-server
was also run, as a reference.

**Dropped:**
- netboot.xyz: its image has no amd64 build.
- Limnoria: its web server only starts after an interactive setup wizard.

**Before:** neither tool named the primary product on any of the 18. Tephra mistook OpenVSCode Server for code-server,
because the old `code-server:1` rule matched the VS Code workbench meta tag, which every VS Code web server shares.

**Added:** 18 products from the lab runs, and code-server's rules made specific. Notes on the less obvious ones:
- **Versions:**
  - from the title: OSCam;
  - from the Server header: minisatip;
  - from an asset tag: Apprise API;
  - from code-server's workbench settings (`codeServerVersion`);
  - from hiSHtory's download endpoint.
- **hiSHtory server** shows only Go's bare 404 at `/`. An identify probe of `/api/v1/download` finds it, with its
  version, from its own release URLs.
- **pwndrop** redirects everything to a decoy URL by default. An identify probe of its default admin path, `/pwndrop`,
  finds the cookie it sets there. A changed `SECRET_PATH` hides it, which is the point.
- **AudioSilo** answers plain HTTP with a redirect to HTTPS on the same port. Its page was fetched verifying the
  container's own self-signed certificate, and that certificate's subject (`CN=AudioSilo`) is a rule too.
- **Folding@home's** client answers `/` with a redirect to the vendor's web control for its release series. The rule
  reads that Location. The redirect was not followed.
- **`code-server:1`** now matches code-server's own `codeServerVersion` setting, with lab evidence. Before, it matched
  the shared workbench tag on a docs basis. OpenVSCode Server matches that tag only together with its `/stable-<commit>/`
  resource paths, at confidence 75, because Microsoft's own `code serve-web` serves the same page.

From the libraries Hinterland found: FullCalendar (new, npm) and SweetAlert2's file names (npm).

**After:** Tephra names all 18, 4 of them with a version, and names code-server with its version. What only Hinterland finds:
- its 26 built-in false positives;
- HSTS;
- Flask on beets (Tephra reports Werkzeug, the server it can see);
- PHP on HTPC Manager, which is Python;
- ZURB Foundation on mStream, which isn't in the page.

## Batch 4: the last 19 web apps, 8 of them with a database

**Images:**
- standalone: AdGuardHome Sync, Raneto, Resilio Sync, socket-proxy, Speedtest Tracker, Ubooquity, XBackBone, ZNC,
  Pydio Cells, Lychee and ProjectSend;
- on a private network with MariaDB 11.8, PostgreSQL 16, Redis 7, Elasticsearch 8.19 or MongoDB 7: Manyfold,
  HedgeDoc, Kimai, Monica, PLANKA, NetBox, diskover and Your Spotify.

**Dropped:**
- Snapdrop: no amd64 build.
- modmanager: no web interface.
- lsio-api: LinuxServer.io's internal API, "not meant for public consumption". Both go with the tools above.

**Before:** Hinterland named 2 of the 19 primary products (Raneto from its Wappalyzer pack, ZNC from Recog). Tephra
named none. On socket-proxy, Tephra found the Docker Engine API behind it, from its `/version` probe.

**Added:** 16 products from the lab runs.
- Versions:
  - NetBox's `data-netbox-version`;
  - HedgeDoc's footer link to its release tag;
  - diskover's login page;
  - ZNC's `Server` header.
- **Ubooquity** answers `/` on its admin port with Jetty's 500. An identify probe of `/ubooquity/admin` finds its admin
  page.
- **Pydio Cells** serves only HTTPS on its port. Its installer page was fetched verifying the container's own
  certificate, through the name in its SAN.
- **HAProxy:** its built-in 403 page is now a rule. It is what socket-proxy shows at `/`.
- File-name rules for jQuery UI component builds (`jquery-ui-sortable.1.11.4.min.css`, from ZNC). They also find
  jQuery UI 1.10.4 on the Medusa case from batch 2. There is also a rule for Resilio Sync's dated Bootstrap file.

**Not covered:**
- **AdGuardHome Sync** answers every path with `401 Basic realm="Authorization Required"`, which is generic.
- **Manyfold**, before setup, redirects between its sign-in and dashboard pages without serving either. Its only page
  is a bare green `/health`.

Neither has a signal that could be tied to the product.

**After:** Tephra names 16 of the 19 primary products, plus HAProxy and the Docker API on socket-proxy. What only
Hinterland finds:
- its 11 built-in false positives;
- HSTS and HTTP/3;
- Basic auth on AdGuardHome Sync;
- Google Tag Manager on diskover, which Tephra reports as Google Analytics because it is the same `gtag/js` tag;
- PayPal on Lychee's installer;
- ZNC's version as Recog reports it.

## Batch 5: the web desktops

**Images:**
- Selkies: Webtop and Firefox, as samples of the 100 Selkies images;
- KasmVNC: Series Troxide, as a sample of the 4 KasmVNC images;
- Kasm Workspaces.

**Before:** neither tool named the web front end of any of them. On Kasm's setup page, Hinterland's built-in pack gave
its usual 5 false positives.

**Added:**
- **Selkies:** `selkies-core.js` and `window.__SELKIES_DEFER_INITIALIZATION`. Webtop's and Firefox's pages are
  byte-identical, so one product covers all 100 Selkies images. The app's name is only in `/manifest.json`.
- **KClient:** LinuxServer.io's web client for its KasmVNC images, from its `public/css/kclient.css`. Its title is the
  app's name.
- **Kasm Workspaces:** only its first-run setup wizard was observed, over HTTPS on port 3000 with
  `KASM_SETUP=true`. The page was fetched verifying the container's own certificate. The setup token in the log was
  neither used nor kept. The Workspaces interface itself needs the installer to pull its service images, and that
  wasn't run.

## The catalogue is exhausted

Every one of the 231 images is accounted for:

| | Images |
|---|---|
| Web apps now in Tephra | 85 (50 before batch 3, ghcr.io batches 1 and 2 included; 18 in batch 3; 17 in batch 4, socket-proxy counted through HAProxy and the Docker API) |
| Web apps with no signal tied to the product | 2 (AdGuardHome Sync, Manyfold) |
| Web apps that couldn't be run | 3 (netboot.xyz and Snapdrop have no amd64 build; Limnoria needs an interactive wizard) |
| Web desktops, covered by their front end | 104 (100 Selkies, 4 KasmVNC through KClient, with Kasm Workspaces' wizard) |
| Base images, tools, internal services and non-HTTP services | 37 |

Across the four batches of LinuxServer.io web apps (ghcr.io batches 1 and 2, batches 3 and 4), neither tool named the
primary product on 71 of 75 before. Hinterland had 4 of them: SABnzbd, Transmission and ZNC from Recog server rules,
and Raneto from its Wappalyzer pack. Tephra had none.

## Lab notes

- **IPv4-only lab.** mStream needed `"address": "0.0.0.0"` in its config. socket-proxy needed `DISABLE_IPV6=1`, and NetBox's uWSGI needed binding to `0.0.0.0`. Kimai needs `APP_SECRET`, or it answers 500. The batch script removes nginx's
  `listen [::]` lines automatically when an image doesn't answer.
- **Redirects.** Two first captures in batch 3 followed redirects off to the vendors' sites (Folding@home and YouTube)
  before the capture step was limited to our own host. Nothing from those responses was used.
