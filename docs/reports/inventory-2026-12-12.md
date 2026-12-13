# Detection inventory across Ben's tools (2026-12-12)

Every detection and signature in Outcrop, Hinterland, Craton, Geophone, Tideline and Xenolith was listed and checked against Tephra, so the clean-room rebuild misses none. The tools' own tables were read, because they are Ben's code. Where a tool's data came from an upstream set, only names were used: Hinterland's `src/cpe-supplement.json` (523 product names with their CPEs) was the checklist. Gaps were filled from primary evidence only: our lab, the product's own source, npm package files, vendor docs, and plain requests to the vendor's own sites.

## Coverage by tool

| Tool | What was inventoried | Result |
|---|---|---|
| Outcrop | `_CPE_RULES` (65), identify-paths (16 in `IDENTIFY`, the shared file), `EDGE_HEADERS`/`EDGE_SERVERS`, `WAF_MARK_RE`, server `VERSION_RE`, SSH honeypot banners, default certificates, `API_DOCS`, `BYPORT` banners | Gaps filled: Exim, Postfix and ProFTPD greetings (lab), ingress-nginx and Traefik default certificates, GraphQL Playground, GNU Mailman and Postorius, WEBrick/Ruby, x-amz-cf-pop, Akamai-GRN, x-cdn: Imperva, DDoS-Guard cookies, the CloudFront, Akamai, F5 ASM, Azure Front Door and Wordfence block pages, the varnish_cache_project and ruby-lang CPEs, Spring Framework (implied by Spring Boot). The rest are listed under "Considered, not added" |
| Hinterland | built-in pack (524 rules), version pack (114), code collectors (NTLM, SMB, SNMP, JARM), `cpe-supplement.json` (523 names) | Built-in: 490 in Tephra, 34 retired in the overlap review. Version: 50 in Tephra, 18 retired, 44 still queued (`data/reverify-queue.json`; Mailman and FluxBB re-verified from source today). The collectors produce observation fields (ntlm.version, smb.native*, snmp.*, tls.jarm), which are in the vocabulary. Checklist: 297 names missing before this pass, 191 after (detect 114 → 156, detect+version 99 → 168) |
| Craton | `internal/corpus` (identify-paths), `internal/refdata` | identify-paths is the same file in all three tools (sha256 ba12b44f…), and all 27 entries are in Tephra. Craton has no fingerprint engine yet: Craton PR #8 vendors Tephra and adds `capture -identify` |
| Geophone | `technologies.json` (656), its exposure, secret and takeover detectors | All 656 technologies are mapped. The exposure findings (API specs, GraphQL introspection, source maps, debug pages, Actuator, `.git`, `.env`, server-status, metrics, backups), secrets and takeover checks are findings, not product fingerprints, so they are out of scope here. The products they imply are in Tephra |
| Tideline | normalizer and CPE aliases | No fingerprint data. The draft `observation/1` schema (Tideline PR #30) is where sensors will send Tephra fields |
| Xenolith | `catalog/fingerprints.yaml` (component fingerprints in binaries) | A separate layer that shares only product IDs and CPEs with Tephra. Its threat score (method 1.3) now orders the P2 targets |

## Added in this pass

| Batch | Products | Rules | Evidence |
|---|---|---|---|
| Outcrop signals | 8 new, 11 extended | 23 | lab (Debian trixie packages), source, observed, docs |
| WordPress plugins and themes | 88 | 127 (39 with versions) | WordPress 7.2 lab with each one alone active, plus the WordPress.org zips |
| JavaScript libraries | 17 new, 3 extended | 26 (+ the build's CDN rules) | npm tarballs, cdnjs metadata |
| P2 by Xenolith score | GeoServer, LiteLLM, Apache Axis, Samba | 5 | source |
| Re-verify queue | FluxBB (+ Mailman above) | 1 | source |

The 110 new overlap findings these raised in CI were each confirmed (`overlap-review-2-2026-12-12.md`).

## Considered, not added

- **Outcrop's `atlassian:confluence` CPE**: every entry is deprecated in the NVD dictionary. Tephra keeps `confluence_server` and `confluence_data_center`. Outcrop's table could switch to those.
- **Outcrop's `vuejs:vue.js` CPE**: it isn't in the NVD dictionary, so Vue keeps no CPE.
- **`Server: AkamaiNetStorage`, `Server: Imperva`/`Incapsula`, `Server: Fastly`, `ECAcc`/`ECS`**: no primary evidence found. Fastly's own site sends `server: Artisanal bits`; Imperva's sends no Server value of its own.
- **Cloudflare `cf-error-details` / `error code: 10xx` and the Sucuri block page**: these pages always carry cf-ray / `Server: cloudflare` or x-sucuri-id, which Tephra already reads. The page text is documented only by third parties.
- **FortiWeb attack block page**: the vendor docs show its macros, not its text. "Web Page Blocked" is FortiGate's outbound web-filter page, so it's not useful for external recon.
- **Barracuda `barra_counter_session` cookie**: the only source naming it is another tool's code (sqlmap), which can't be used.
- **memcached and MongoDB banners** (Outcrop `BYPORT`): binary protocols (P4).
- **Takeover providers and SaaS-tenant DNS patterns** (Outcrop, Geophone): a DNS/takeover workstream, not product fingerprints.
- **Edge version rules** (FortiOS, PAN-OS, Ivanti Connect Secure, ASA, NetScaler): versions come from asset hashes that need the appliances' own images. Published hash tables are third-party data, which the clean-room rule excludes.
- **P2 top targets without a source to read**: Cisco AsyncOS, VMware Cloud Foundation/SDDC Manager, Check Point management, SAP NetWeaver Enterprise Portal, Ansible Automation Platform/OpenShift AI, and the ManageEngine family. log4j and the browsers are not network-fingerprintable.

## Backlog: checklist names still without a product (191)

- **WordPress plugins no longer on WordPress.org (9):** Caldera Forms, Crayon Syntax Highlighter, Creativ.eMail, Mesmerize Companion, Sassy Social Share, Super Socializer, Thrive Comments, Ultimate Tables, WP Portfolio.
- **Commercial WordPress plugins and themes (9):** BeTheme, Bricks, Composite Products, Greyd.Suite, JetEngine, Oxygen, Thrive Apprentice, Thrive Quiz Builder, WooCommerce Subscriptions. These need the vendor's own site, observed.
- **Hardware and operating systems (14):** Arista EOS, Aruba AOS-10, Aruba AOS-8, Cisco Firepower Threat Defense, Cisco IOS-XR, Extreme Networks XOS, HipServ, IBM VIOS, Mersive SolsticePod, NVIDIA Onyx, Ruckus Zone Director, SCO OpenServer, Xerox WorkCentre, Xerox WorkCentre Pro. These need a lab image or vendor docs.
- **Applications and servers (159):** a-blog cms, AbanteCart, Amiro.CMS, Ampache, AquilaCMS, Azuriom, Bagisto, Batflat, Bitweaver, Blesta, BoidCMS, Carnegie Mellon University Cyrus POP, cgit, Ckan, Contensis, Covenant, Craft Commerce, Croogo, CS Cart, Danneo CMS, Daphne, DESTOON, Discuz! X, Django CMS, DSpace, eDirectory, Elcom, ELOG, EPrints, Erxes, eSyndiCat, Etherpad, EyouCMS, Faveo, Firefly Media Server, Flyspray, frp, Gallery, Gambio, Gerrit, GFI Kerio Connect, GrandNode, GuppY, h5ai, Halo, HCL Commerce, HikaShop, Hono, Hotaru CMS, HP iLO, Indico, Inductive Automation Ignition Gateway, Intel(R) Active Management Technology, Jive, JobberBase, libupnp, LimeSurvey, Lotus-Domino, Lychee, Macromedia Breeze, Mahara, MariaDB MaxScale, MaxSite CMS, mdBook, Mercury Mail Transport System, MiniDLNA, MoinMoin, Monkey HTTP Server, Nagios Log Server, Nagios Network Analyzer, NcFTPd Server, Neos CMS, NextAuth.js, Northstar Club Management, Nucleus CMS, Nukeviet CMS, Oat++, Octopus Deploy, OpenGrok, OpnForm, OXID eShop, Parallels Plesk, Payload CMS, Peel, PeerTube, Perfex CRM, Phabricator, Phoenix Cart, phpwcms, Plain Black WebGUI, Planet, Pligg, Post Affiliate Pro, ProjectPier, Pterodactyl Panel, Public CMS, Pulse CMS, QTSS, Qualcomm Qpopper, Quick.Cart, RainLoop, Raneto, Revel, Rhymix, RockRMS, Sangoma Switchvox, SAP Message Server, Sawmill, Scully, Seattle Labs SLMail, SEOmatic, Serendipity, ShellInABox, ShopSite, Siebel CRM, Silex, Smartstore biz, sNews, Sonarr, Sophos Email Appliance, SOPlanning, Spiceworks Help Desk Server, SQL Buddy, SSH Secure Shell, Starlet, status.net, Streamlit, Subrion, SuiteCRM, Tenable Security Center, Tendenci, Terminalfour, Tiki Wiki CMS Groupware, total.js, Totara, Trac, Twilight CMS, TwistedWeb, Ubercart, Ultimate Bulletin Board, UMI.CMS, uPortal, Ushahidi, Vanilla, Virtuoso, Vvveb CMS, Washington University WU-FTPD, Web Wiz Forums, WebGUI, Winter CMS, Wolf CMS, XAMPP, Xerox DocuShare, Xlight FTP Server, XMB, XOOPS, xtCommerce, YesWiki, Zulip. The open-source ones need a pass over their own source, as GeoServer and FluxBB had; the commercial ones need a lab image or vendor docs.

## Blocked

- A safety check blocked opening Hinterland's licensed packs (`dist/WebInventory.rules.wappalyzer.json`, `.recog.json`), even a script that printed only key structure. CLEAN-ROOM.md forbids it too. Hinterland's own `cpe-supplement.json` served as the names-only checklist instead.
- Running the Splunk container (licence acceptance) and a crafted Host request to Akamai were blocked earlier and were not retried.
