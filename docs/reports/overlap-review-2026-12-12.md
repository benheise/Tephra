# Overlap review (2026-12-12)

Every finding of the first overlap run (`overlap-2026-12-12.md`: 422 findings, 416 rule IDs after the seed's merges)
was confirmed on its own from primary evidence, as Ben asked: no bulk allowance. For each rule the outcome is one of
three: **confirmed** (the pattern stands; its basis, evidence and examples are now recorded), **rewritten** (a new
pattern written from the evidence, without looking at the upstream one), or **retired** (no primary evidence, a
duplicate, or replaced by a generated CDN rule; the ID goes to `data/retired.json` and is never reused).

| Outcome | Rules |
|---|---|
| Confirmed | 280 |
| Rewritten | 49 |
| Retired: no primary evidence | 52 |
| Retired: duplicate of another rule | 18 |
| Retired: replaced by the generated `<product>:cdn` rule | 17 |
| **Total** | **416** |

Basis of the 329 confirmed and rewritten rules now: 132 `source`, 95 `lab`, 57 `docs`, 40 `observed`, 5 `npm`. Before
the review the same 416 rules were 256 `docs`, 121 `unrecorded`, 35 `lab`, 3 `source`, 1 `npm`.

## Second run

The Overlap workflow ran again on the reviewed library (commit 985256b, the same pinned upstream commits): 105,424
upstream patterns, 319 findings, none failing. 318 were covered by the allowances above; the 11 allowances that
matched nothing belong to rewritten rules that no longer overlap. One finding was new: `proxmox:3` (title, shared
literal), a Hinterland rule that became its own ID when the seed split Proxmox VE from Proxmox Backup Server. It was
confirmed from Proxmox's source (`pve-manager` `www/index.html.tpl`, line 7) and allowed like the others, which
makes 330 allowances.

## How each kind of evidence was gathered

- **Lab** (`lab`): the product's own image or package, run or unpacked here, never a third-party build. Each
  rule's evidence names the image digest or package hash and the file or response seen. Routes: Docker images
  pinned by digest (WordPress 7.2 with plugins from their WordPress.org zips, MariaDB, MongoDB, MySQL, Varnish,
  OpenLiteSpeed, Tomcat, WildFly, GlassFish from Maven Central, Debian/Ubuntu/CentOS/Fedora/RHEL-family base
  images, Atlassian Confluence, Bitbucket, Bamboo and Crowd, Debian's mini-httpd package), Python packages from
  PyPI in a venv (Uvicorn, JupyterLab, Notebook), files unpacked from vendor downloads (the IIS layer of
  `mcr.microsoft.com/windows/servercore/iis`, UniFi Network Application and UniFi OS Server from Ubiquiti's update
  server) and MikroTik's RouterOS 6 CHR image booted under QEMU.
- **Source** (`source`): the product's own repository, read at a commit named in the evidence (file and line).
- **Docs** (`docs`): the vendor's own documentation, knowledge base or API reference, with the URL. Third-party
  write-ups, scanners and forum posts by users were not accepted as evidence.
- **Observed** (`observed`, new in this review): a production service the vendor operates (its own site, or a
  hosted platform or edge it runs), fetched with one plain request: no forged headers, malformed paths or other
  crafted input. The evidence names the URL, the date and the value seen. `spec/vocabulary.json`, `docs/SPEC.md`
  section 9 and `CLEAN-ROOM.md` section 2 now define it.
- **npm** (`npm`): the files the package publishes.

CDN library rules that only restated a public CDN's URL layout were retired in favour of the rule the build
generates from the product's npm and cdnjs names (`docs/SPEC.md` section 3); where a product had no such name,
the name was added after checking the npm and cdnjs registries, and each retired rule's example was tested
against the generated rule.

## Allowances are tied to the reviewed pattern

`tools/overlap/allow.json` holds one entry for each confirmed or rewritten rule (329, plus `proxmox:3` from the
second run): the kinds of overlap it covers, the basis, the evidence, the review date and `patterns_sha256`, a hash
of the rule's field and patterns as reviewed. `check.py` honours an entry only while the hash matches, so editing a
rule's pattern lapses its allowance and the next overlap run flags it again. `check.py --verify-allow` checks the entries against the
library without any upstream data (every allowed rule exists, every hash is current), and CI runs it.

## Limits and things not done

- **Retired for want of evidence, not because they are wrong.** Several are for appliances that cannot be run
  here and whose vendors do not document the value (Cisco IMC and ISE titles, Polycom phones, Canon and Konica
  Minolta printers, VMware Horizon, the Windows SNMP sysDescr, the iDRAC page title, SonicWall, Exchange's
  X-OWA-Version, WebSphere). Cisco IMC, Cisco ISE, Konica Minolta MFPs and Polycom phones are now left without a
  detection rule (`tephra stats` lists them); they need new rules from a lab capture or vendor source (P2).
- **Licences were not accepted on Ben's behalf.** An automatic safety check blocked starting the Splunk container,
  whose start-up accepts Splunk's licence and general terms; `splunk:1` was confirmed from Splunk's REST API
  reference instead. Tenable's Nessus download requires accepting its licence and the Docker mirror refused the
  image (quota), so `tenable-nessus:2` (page title) was retired; `tenable-nessus:1` rests on Tenable's own protocol
  document. Bamboo and Crowd serve their applinks manifest only after a licensed setup, so their typeId was read
  from the products' own jars in the lab images.
- **A crafted request was refused.** In the first part of the review a request to www.akamai.com with a forged
  Host header and a malformed path (to make the edge answer with its own error page) was blocked by an automatic
  safety check and not retried. `akamai:4` was later confirmed from a plain request to an Akamai-delivered site, and
  the `observed` basis now rules out crafted input. If Ben wants a probe of that kind, he can ask for it, naming the
  host.
- **`unverified` was left alone.** Seven identify-paths rules that were confirmed (some in the lab) still carry
  `unverified`: that flag mirrors the shared identify-paths list, so promoting them belongs in that list first.
- **Clean-room exposure, incidental.** Web search result snippets showed WhatWeb plugin text four times (a Debian
  source-browser page while searching Akamai, Oracle iPlanet and SonicWall headers, and a code-search site while
  searching Polycom). The pages were not opened, no decision rests on them (Akamai and iPlanet were decided from
  other evidence; SonicWall and Polycom were retired), and later searches excluded those sites.

## Every rule

Overlap is the kind of finding (identical after normalisation, or a shared literal run). Basis is the basis
now; a retired rule has none. The evidence for each confirmed or rewritten rule is in the rule and in
`tools/overlap/allow.json`; the reason for each retirement is in `data/retired.json`.

| Rule | Field | Overlap | Outcome | Basis | Note |
|---|---|---|---|---|---|
| `activemq:1` | `title` | identical | confirmed | `source` |  |
| `activemq:3` | `title` | identical | retired |  | duplicate of `activemq:1` |
| `adminer:2` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `adobe-experience-manager:1` | `body` | identical | confirmed | `docs` |  |
| `adobe-experience-manager:2` | `body` | identical | confirmed | `docs` |  |
| `akamai:1` | `header:server` | identical | retired |  | duplicate of `akamai:4` |
| `akamai:4` | `header:server` | identical | confirmed | `observed` |  |
| `angular:2` | `body` | identical | confirmed | `source` |  |
| `artifactory:4` | `header:x-jfrog-version` | identical | confirmed | `observed` |  |
| `aspnet-mvc:2` | `header:x-aspnetmvc-version` | identical | confirmed | `source` |  |
| `aspnet-mvc:3` | `body` | shared-literal | confirmed | `source` |  |
| `aspnet:2` | `header:x-powered-by` | identical | retired |  | duplicate of `aspnet:5` |
| `aspnet:3` | `cookie` | identical | retired |  | duplicate of `aspnet:7` |
| `aspnet:5` | `header:x-powered-by` | identical | confirmed | `docs` |  |
| `aspnet:6` | `header:x-aspnet-version` | identical | confirmed | `source` |  |
| `aspnet:7` | `cookie` | identical | confirmed | `source` |  |
| `atlassian-crowd:1` | `path:/rest/applinks/1.0/manifest.body` | identical | confirmed | `lab` |  |
| `aws-elb:1` | `header:server` | identical | confirmed | `docs` |  |
| `aws-s3:1` | `header:server` | identical | confirmed | `observed` |  |
| `aws-s3:3` | `header:server` | identical | retired |  | duplicate of `aws-s3:1` |
| `azure-waf:1` | `header:server` | shared-literal | confirmed | `docs` |  |
| `azure-waf:2` | `header:server` | shared-literal | retired |  | duplicate of `azure-waf:1` |
| `azure-waf:3` | `body` | shared-literal | confirmed | `docs` |  |
| `backbone:3` | `script` | shared-literal | retired |  | replaced by the generated `backbone:cdn` rule |
| `bamboo:4` | `path:/rest/applinks/1.0/manifest.body` | identical | confirmed | `lab` |  |
| `bitbucket-server:1` | `meta:application-name` | identical | confirmed | `lab` |  |
| `bitbucket-server:4` | `path:/rest/applinks/1.0/manifest.body` | identical | confirmed | `lab` |  |
| `bitrix:1` | `header:x-powered-cms` | identical | confirmed | `observed` |  |
| `bitwarden:1` | `title` | identical | confirmed | `source` |  |
| `bludit:1` | `meta:generator` | identical | confirmed | `source` |  |
| `bold-page-builder:1` | `body` | shared-literal | confirmed | `lab` |  |
| `bootstrap-table:1` | `script` | shared-literal | retired |  | replaced by the generated `bootstrap-table:cdn` rule |
| `bugzilla:4` | `body` | shared-literal | confirmed | `source` |  |
| `bunnycdn:1` | `header:server` | identical | confirmed | `observed` |  |
| `cacti:1` | `title` | identical | confirmed | `source` |  |
| `caddy:1` | `header:server` | identical | confirmed | `lab` |  |
| `caddy:2` | `header:server` | identical | confirmed | `lab` |  |
| `cakephp:1` | `cookie` | identical | confirmed | `source` |  |
| `canon-printer:1` | `header:server` | identical | retired |  | no primary evidence: Canon's Remote UI guides give no Server header value, and no Canon device is available to our lab |
| `cdn77:1` | `header:server` | identical | confirmed | `observed` |  |
| `centos-linux:1` | `header:server` | identical | confirmed | `lab` |  |
| `check-point-gaia:1` | `header:server` | identical | rewritten | `docs` | pattern rewritten from the evidence |
| `cherrypy:1` | `header:server` | identical | confirmed | `source` |  |
| `cisco-asa:6` | `cookie` | identical | retired |  | no primary evidence: no Cisco documentation found naming a webvpn cookie |
| `cisco-asa:8` | `cert.subject` | identical | retired |  | no primary evidence: Cisco documentation says the ASA presents a self-signed temporary certificate, but the common name 'ASA Temporary Self Signed Ce… |
| `cisco-imc:1` | `title` | shared-literal | retired |  | no primary evidence: Cisco's IMC guides describe the login window but give no page title, and no Cisco IMC firmware is available to our lab |
| `cisco-ios:1` | `header:server` | identical | confirmed | `docs` |  |
| `cisco-ise:1` | `title` | shared-literal | retired |  | no primary evidence: Cisco's ISE guides describe the login page but give no page title, and ISE is not available to our lab |
| `citrix-adc:1` | `cookie` | identical | confirmed | `docs` |  |
| `citrix-adc:6` | `body` | shared-literal | rewritten | `docs` | pattern rewritten from the evidence |
| `classic-asp:1` | `cookie` | identical | rewritten | `docs` | pattern rewritten from the evidence |
| `cloudflare-insights:1` | `script` | shared-literal | confirmed | `docs` |  |
| `cloudflare:2` | `header:server` | identical | confirmed | `observed` |  |
| `cloudflare:4` | `header:server` | identical | retired |  | duplicate of `cloudflare:2` |
| `cloudfront:4` | `header:via` | identical | confirmed | `observed` |  |
| `cockpit:1` | `cookie` | identical | confirmed | `source` |  |
| `cockpit:2` | `path:/.body` | identical | confirmed | `source` |  |
| `codeigniter:1` | `cookie` | identical | confirmed | `source` |  |
| `confluence:2` | `meta:confluence-base-url` | identical | confirmed | `observed` |  |
| `confluence:6` | `body` | identical | confirmed | `lab` |  |
| `confluence:7` | `meta:generator` | identical | retired |  | no primary evidence: Confluence 11.1.0 (lab, 843 jars and every template searched) and Atlassian's Confluence 9.2.28 emit no generator meta tag |
| `confluence:8` | `path:/rest/applinks/1.0/manifest.body` | identical | confirmed | `observed` |  |
| `consul:1` | `body` | shared-literal | confirmed | `lab` |  |
| `consul:2` | `title` | identical | confirmed | `lab` |  |
| `contao:1` | `meta:generator` | identical | confirmed | `source` |  |
| `cookieyes:1` | `script` | shared-literal | confirmed | `docs` |  |
| `couchdb:2` | `header:server` | identical | confirmed | `lab` |  |
| `cowboy:1` | `header:server` | identical | confirmed | `lab` |  |
| `cowboy:2` | `header:server` | identical | confirmed | `lab` |  |
| `craft-cms:1` | `header:x-powered-by` | identical | confirmed | `source` |  |
| `craft-cms:2` | `cookie` | identical | confirmed | `source` |  |
| `d3:2` | `script` | shared-literal | retired |  | replaced by the generated `d3:cdn` rule |
| `datadog-rum:1` | `script` | shared-literal | confirmed | `docs` |  |
| `datadome:2` | `cookie` | identical | confirmed | `observed` |  |
| `datatables:2` | `script` | shared-literal | rewritten | `docs` | pattern rewritten from the evidence |
| `ddos-guard:1` | `header:server` | identical | confirmed | `observed` |  |
| `debian-linux:2` | `title` | shared-literal | confirmed | `lab` |  |
| `default-certificate:1` | `cert.subject` | shared-literal | confirmed | `source` |  |
| `default-page:1` | `title` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `dell-idrac:1` | `title` | shared-literal | retired |  | no primary evidence: Dell's iDRAC guides give no login page title, and the iDRAC firmware is not inspectable in our lab |
| `dell-idrac:2` | `cert.subject` | shared-literal | confirmed | `docs` |  |
| `dionaea:1` | `cert.issuer` | shared-literal | confirmed | `source` |  |
| `directus:1` | `header:x-powered-by` | identical | confirmed | `source` |  |
| `discourse:2` | `meta:discourse_theme_id` | identical | confirmed | `source` |  |
| `django:1` | `body` | shared-literal | confirmed | `source` |  |
| `django:2` | `cookie` | identical | confirmed | `source` |  |
| `django:3` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `django:4` | `body` | identical | retired |  | duplicate of `django:1` |
| `docker-engine-api:2` | `path:/version.body` | identical | confirmed | `lab` |  |
| `drone:1` | `title` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `ecwid:1` | `script` | shared-literal | confirmed | `docs` |  |
| `elasticsearch:1` | `header:x-elastic-product` | identical | confirmed | `source` |  |
| `elasticsearch:2` | `header:x-elastic-product` | identical | retired |  | duplicate of `elasticsearch:1` |
| `emby:1` | `title` | identical | confirmed | `source` |  |
| `entra-id:1` | `url` | shared-literal | confirmed | `docs` |  |
| `envoy:1` | `header:server` | identical | retired |  | duplicate of `envoy:3` |
| `envoy:3` | `header:server` | identical | confirmed | `source` |  |
| `exchange-server:11` | `path:/owa/auth/logon.aspx.header:x-owa-version` | identical | retired |  | no primary evidence: the X-OWA-Version header is described only by third parties; no Microsoft source documents it and Exchange is not available to o… |
| `exchange-server:4` | `header:x-owa-version` | identical | retired |  | no primary evidence: the X-OWA-Version header is described only by third parties; no Microsoft source documents it and Exchange is not available to o… |
| `express:1` | `header:x-powered-by` | identical | confirmed | `lab` |  |
| `f5-bigip:1` | `cookie` | identical | confirmed | `docs` |  |
| `f5-bigip:2` | `header:server` | identical | retired |  | duplicate of `f5-bigip:6` |
| `f5-bigip:6` | `header:server` | identical | confirmed | `docs` |  |
| `fedora:1` | `header:server` | identical | rewritten | `lab` | pattern rewritten from the evidence |
| `firebase:1` | `script` | shared-literal | confirmed | `docs` |  |
| `fortigate:4` | `header:server` | identical | retired |  | no primary evidence: no Fortinet documentation found for a Server header of xxxxxxxx-xxxxx |
| `fortigate:8` | `location` | identical | confirmed | `docs` |  |
| `freebsd:1` | `header:server` | identical | confirmed | `source` |  |
| `freshchat:1` | `script` | shared-literal | confirmed | `docs` |  |
| `gitea:3` | `meta:author` | shared-literal | confirmed | `lab` |  |
| `github-pages:1` | `header:server` | identical | confirmed | `observed` |  |
| `gitlab:2` | `meta:og:site_name` | identical | confirmed | `source` |  |
| `gitlab:8` | `path:/users/sign_in.body` | identical | confirmed | `source` |  |
| `glassfish:1` | `header:server` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `glassfish:2` | `header:x-powered-by` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `globalprotect:3` | `title` | identical | confirmed | `docs` |  |
| `globalprotect:4` | `body` | shared-literal | confirmed | `docs` |  |
| `globalprotect:7` | `path:/global-protect/login.esp.body` | identical | confirmed | `docs` |  |
| `goahead:2` | `header:server` | identical | confirmed | `source` |  |
| `goanywhere-mft:3` | `title` | identical | confirmed | `observed` |  |
| `godaddy-builder:2` | `meta:generator` | shared-literal | confirmed | `observed` |  |
| `godaddy-coblocks:1` | `body` | shared-literal | confirmed | `lab` |  |
| `google-ad-manager:1` | `script` | shared-literal | confirmed | `docs` |  |
| `google-ad-manager:2` | `script` | shared-literal | confirmed | `docs` |  |
| `google-ads:1` | `script` | shared-literal | confirmed | `docs` |  |
| `google-adsense:1` | `script` | shared-literal | confirmed | `docs` |  |
| `google-analytics:1` | `script` | shared-literal | rewritten | `docs` | pattern rewritten from the evidence |
| `google-cloud:1` | `header:server` | identical | confirmed | `docs` |  |
| `google-cloud:2` | `header:via` | identical | confirmed | `docs` |  |
| `google-recaptcha-enterprise:1` | `script` | shared-literal | confirmed | `docs` |  |
| `grafana:1` | `cookie` | identical | confirmed | `source` |  |
| `grafana:4` | `title` | identical | confirmed | `lab` |  |
| `grafana:7` | `path:/api/health.body` | identical | confirmed | `source` |  |
| `graylog:2` | `title` | identical | retired |  | No primary evidence for the title 'Graylog Web Interface': current Graylog titles its page 'Graylog' (graylog2-web-interface/webpack.config.js:57), w… |
| `graylog:4` | `title` | identical | confirmed | `source` |  |
| `greenbone-openvas:1` | `title` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `gtm:1` | `script` | shared-literal | confirmed | `docs` |  |
| `gtm:2` | `body` | shared-literal | confirmed | `docs` |  |
| `gunicorn:2` | `header:server` | identical | confirmed | `lab` |  |
| `gutenberg:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `haproxy:1` | `title` | identical | rewritten | `source` | pattern rewritten from the evidence |
| `haproxy:2` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `hostinger:1` | `header:platform` | identical | retired |  | no primary evidence: Hostinger's own hosts sit behind Cloudflare and send no platform header; the value appears only in third-party write-ups |
| `hotjar:1` | `script` | identical | confirmed | `npm` |  |
| `hubspot-cms:2` | `meta:generator` | identical | confirmed | `observed` |  |
| `ibm-http-server:2` | `header:server` | identical | confirmed | `docs` |  |
| `iis:3` | `title` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `intercom:1` | `script` | shared-literal | confirmed | `docs` |  |
| `istio:1` | `header:server` | identical | confirmed | `source` |  |
| `ivanti-connect-secure:2` | `body` | identical | confirmed | `docs` |  |
| `java:1` | `cookie` | identical | confirmed | `source` |  |
| `jboss:2` | `header:server` | identical | confirmed | `docs` |  |
| `jellyfin:1` | `title` | identical | confirmed | `lab` |  |
| `jellyfin:2` | `meta:application-name` | identical | confirmed | `lab` |  |
| `jenkins:4` | `header:x-jenkins` | identical | confirmed | `lab` |  |
| `jenkins:7` | `path:/login.header:x-jenkins` | identical | confirmed | `source` |  |
| `jira:1` | `meta:application-name` | identical | confirmed | `observed` |  |
| `jira:6` | `cookie` | identical | confirmed | `observed` |  |
| `jira:7` | `path:/rest/applinks/1.0/manifest.body` | identical | confirmed | `observed` |  |
| `jquery:2` | `js` | shared-literal | confirmed | `npm` |  |
| `jsf:2` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `jspdf:1` | `script` | shared-literal | retired |  | replaced by the generated `jspdf:cdn` rule |
| `jszip:1` | `script` | shared-literal | retired |  | replaced by the generated `jszip:cdn` rule |
| `jupyter:2` | `title` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `jupyterhub:1` | `title` | identical | confirmed | `source` |  |
| `jupyterhub:3` | `header:x-jupyterhub-version` | identical | confirmed | `source` |  |
| `kentico:2` | `meta:generator` | identical | retired |  | no primary evidence: no Kentico source or observation gives a generator value; kentico.com (Xperience by Kentico) sends none |
| `kestrel:1` | `header:server` | identical | confirmed | `lab` |  |
| `kestrel:2` | `header:server` | identical | confirmed | `lab` |  |
| `keycdn:1` | `header:server` | identical | rewritten | `observed` | pattern rewritten from the evidence |
| `kibana:4` | `header:kbn-version` | identical | retired |  | No primary evidence that Kibana sends kbn-version as a response header: src/core/packages/http/server-internal/src/lifecycle_handlers.ts (and 7.17's… |
| `kibana:7` | `body` | shared-literal | confirmed | `source` |  |
| `kong:5` | `header:server` | identical | confirmed | `lab` |  |
| `konica-minolta-mfp:1` | `header:server` | identical | retired |  | no primary evidence: no Konica Minolta source gives the KM-MFP-http Server value, and no device is available to our lab |
| `kubernetes-dashboard:1` | `title` | identical | confirmed | `source` |  |
| `kubernetes-dashboard:2` | `title` | identical | retired |  | duplicate of `kubernetes-dashboard:1` |
| `laravel:1` | `cookie` | identical | rewritten | `source` | pattern rewritten from the evidence |
| `launchdarkly:1` | `script` | shared-literal | confirmed | `docs` |  |
| `linkedin-insight:1` | `script` | shared-literal | rewritten | `docs` | pattern rewritten from the evidence |
| `litespeed:1` | `header:server` | identical | confirmed | `lab` |  |
| `lodash:6` | `script` | shared-literal | retired |  | replaced by the generated `lodash:cdn` rule |
| `mailchimp:1` | `script` | shared-literal | confirmed | `docs` |  |
| `mailchimp:2` | `script` | shared-literal | rewritten | `observed` | pattern rewritten from the evidence |
| `marked:2` | `script` | shared-literal | retired |  | replaced by the generated `marked:cdn` rule |
| `math-js:1` | `script` | shared-literal | retired |  | replaced by the generated `math-js:cdn` rule |
| `matomo:3` | `cookie` | identical | confirmed | `lab` |  |
| `mattermost:2` | `title` | identical | confirmed | `source` |  |
| `mermaid:2` | `script` | shared-literal | retired |  | replaced by the generated `mermaid:cdn` rule |
| `metabase:1` | `title` | identical | confirmed | `lab` |  |
| `meteor:1` | `body` | identical | confirmed | `source` |  |
| `microsoft-application-request-routing:1` | `cookie` | identical | confirmed | `docs` |  |
| `microsoft-windows:5` | `snmp.sysdescr` | shared-literal | retired |  | no primary evidence: the sysDescr format appears only in user posts and third-party guides; no Microsoft source documents it and Windows is not avail… |
| `mikrotik-routeros:1` | `title` | identical | rewritten | `lab` | pattern rewritten from the evidence |
| `mini-httpd:2` | `header:server` | identical | confirmed | `lab` |  |
| `mkdocs:2` | `meta:generator` | identical | confirmed | `source` |  |
| `mlflow:1` | `title` | identical | confirmed | `source` |  |
| `mlflow:2` | `title` | identical | retired |  | duplicate of `mlflow:1` |
| `mojolicious:2` | `cookie` | identical | confirmed | `source` |  |
| `moment:4` | `script` | shared-literal | retired |  | replaced by the generated `moment:cdn` rule |
| `mongodb:1` | `body` | shared-literal | confirmed | `lab` |  |
| `mono:1` | `header:x-powered-by` | identical | retired |  | no primary evidence: no Mono source found (mono/mono, mono/xsp, mono/mod_mono) that sends X-Powered-By: Mono; the only matches are the shared referen… |
| `moodle:1` | `cookie` | identical | confirmed | `source` |  |
| `moodle:3` | `meta:keywords` | identical | confirmed | `source` |  |
| `moodle:4` | `meta:generator` | identical | retired |  | no primary evidence: Moodle's source (github.com/moodle/moodle at f9d73c4aefc3) writes no generator meta tag for its pages; the only generator tag in… |
| `mootools:1` | `script` | shared-literal | retired |  | replaced by the generated `mootools:cdn` rule |
| `mybb:2` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `mysql:1` | `banner.mysql` | identical | confirmed | `lab` |  |
| `n8n:2` | `meta:n8n:config:rest-endpoint` | identical | confirmed | `lab` |  |
| `netdata:2` | `header:server` | shared-literal | confirmed | `source` |  |
| `netdata:4` | `header:server` | shared-literal | retired |  | duplicate of `netdata:2` |
| `netlify:1` | `header:server` | identical | confirmed | `observed` |  |
| `nextjs:2` | `body` | shared-literal | confirmed | `source` |  |
| `nextjs:4` | `header:x-powered-by` | identical | rewritten | `source` | pattern rewritten from the evidence |
| `nextjs:5` | `body` | identical | retired |  | duplicate of `nextjs:2` |
| `nginx:2` | `header:server` | identical | confirmed | `lab` |  |
| `nodebb:1` | `header:x-powered-by` | identical | confirmed | `observed` |  |
| `nodebb:2` | `meta:generator` | identical | retired |  | no primary evidence: NodeBB's source (github.com/NodeBB/NodeBB, src/meta/tags.js and the code search) writes no generator meta tag |
| `nomad:2` | `title` | identical | confirmed | `source` |  |
| `nuxt:2` | `script` | identical | confirmed | `npm` |  |
| `nuxt:3` | `body` | identical | confirmed | `source` |  |
| `october-cms:1` | `cookie` | identical | confirmed | `source` |  |
| `odoo:1` | `meta:generator` | identical | confirmed | `source` |  |
| `onetrust:2` | `script` | shared-literal | retired |  | No primary source shows OneTrust serving scripts from optanon.blob.core.windows.net. OneTrust's developer docs mention the host only for logo images… |
| `opencart:1` | `body` | shared-literal | confirmed | `source` |  |
| `openproject:1` | `cookie` | identical | confirmed | `source` |  |
| `openproject:2` | `meta:application-name` | identical | retired |  | no primary evidence: OpenProject's source (github.com/opf/openproject) has no application-name meta tag; the only match is a documentation page |
| `openresty:2` | `header:server` | identical | confirmed | `lab` |  |
| `opnsense:1` | `title` | identical | confirmed | `source` |  |
| `oracle-iplanet:1` | `header:server` | shared-literal | confirmed | `docs` |  |
| `pfsense:1` | `title` | identical | confirmed | `source` |  |
| `pfsense:4` | `cert.subject` | shared-literal | confirmed | `source` |  |
| `php:3` | `cookie` | identical | confirmed | `source` |  |
| `php:4` | `header:server` | identical | confirmed | `source` |  |
| `php:5` | `header:x-powered-by` | identical | confirmed | `lab` |  |
| `phpbb:2` | `body` | shared-literal | confirmed | `source` |  |
| `phpinfo-page:1` | `title` | identical | rewritten | `source` | pattern rewritten from the evidence |
| `pixelyoursite:1` | `body` | shared-literal | confirmed | `lab` |  |
| `plone:3` | `meta:generator` | identical | confirmed | `source` |  |
| `polycom-phone:1` | `header:server` | identical | retired |  | no primary evidence: Poly's administrator guides describe the web server but give no Server value; the value appears only in third-party scans |
| `polycom-phone:2` | `title` | identical | retired |  | no primary evidence: Poly's guides give no web page title, and no Poly phone firmware is available to our lab |
| `postgresql:1` | `banner` | shared-literal | confirmed | `source` |  |
| `prestashop:3` | `meta:generator` | identical | confirmed | `source` |  |
| `prettyphoto:1` | `script` | shared-literal | retired |  | replaced by the generated `prettyphoto:cdn` rule |
| `processwire:1` | `header:x-powered-by` | identical | confirmed | `source` |  |
| `prometheus:1` | `title` | identical | confirmed | `lab` |  |
| `prometheus:3` | `title` | shared-literal | confirmed | `lab` |  |
| `proxmox:1` | `title` | shared-literal | confirmed | `source` |  |
| `proxmox:3` | `title` | shared-literal | confirmed | `source` | found in the second run |
| `proxmox:5` | `path:/.title` | shared-literal | confirmed | `source` |  |
| `proxmox:6` | `cert.issuer` | shared-literal | confirmed | `source` |  |
| `quantcast:1` | `script` | shared-literal | confirmed | `docs` |  |
| `rabbitmq:1` | `title` | identical | confirmed | `lab` |  |
| `rabbitmq:2` | `title` | identical | confirmed | `lab` |  |
| `rails:1` | `meta:csrf-param` | identical | confirmed | `lab` |  |
| `rails:2` | `body` | shared-literal | confirmed | `source` |  |
| `red-hat-enterprise-linux:1` | `header:server` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `red-hat-openshift:1` | `title` | identical | confirmed | `source` |  |
| `redash:1` | `title` | identical | confirmed | `source` |  |
| `redmine:2` | `meta:description` | identical | confirmed | `lab` |  |
| `redmine:3` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `reveal-js:1` | `script` | shared-literal | retired |  | replaced by the generated `reveal-js:cdn` rule |
| `rstudio-server:1` | `title` | identical | confirmed | `source` |  |
| `sap-netweaver:1` | `header:server` | identical | confirmed | `docs` |  |
| `sap-netweaver:2` | `header:sap-server` | identical | retired |  | no primary evidence: no SAP documentation found for a sap-server: true response header |
| `sap-netweaver:3` | `header:server` | shared-literal | retired |  | duplicate of `sap-netweaver:1` |
| `sap-netweaver:6` | `path:/.header:server` | identical | confirmed | `docs` |  |
| `script-aculo-us:1` | `script` | shared-literal | retired |  | replaced by the generated `script-aculo-us:cdn` rule |
| `segment:1` | `script` | shared-literal | confirmed | `docs` |  |
| `select2:2` | `script` | shared-literal | retired |  | replaced by the generated `select2:cdn` rule |
| `servicenow:2` | `title` | identical | confirmed | `observed` |  |
| `sharepoint:3` | `header:microsoftsharepointteamservices` | identical | confirmed | `observed` |  |
| `sharepoint:6` | `meta:generator` | identical | retired |  | no primary evidence: no Microsoft source or observation found for a 'Microsoft SharePoint' generator tag (SharePoint Online pages need a sign-in) |
| `shopify:3` | `header:powered-by` | identical | confirmed | `observed` |  |
| `sitecore:1` | `cookie` | identical | confirmed | `docs` |  |
| `snowplow:1` | `script` | shared-literal | confirmed | `docs` |  |
| `snowplow:2` | `script` | shared-literal | rewritten | `docs` | pattern rewritten from the evidence |
| `solr:1` | `title` | identical | confirmed | `lab` |  |
| `solr:2` | `title` | identical | confirmed | `lab` |  |
| `sonarqube:1` | `title` | identical | confirmed | `source` |  |
| `sonarqube:4` | `path:/api/server/version.body` | identical | confirmed | `source` |  |
| `sonicwall:1` | `header:server` | identical | retired |  | no primary evidence: the Server: SonicWALL value appears only in user posts and third-party advisories, not in a SonicWall-authored source, and the p… |
| `sonicwall:4` | `header:server` | identical | retired |  | no primary evidence: the Server: SonicWALL value appears only in user posts and third-party advisories, not in a SonicWall-authored source, and the p… |
| `sonicwall:6` | `cert.subject` | shared-literal | retired |  | no primary evidence: no SonicWall documentation found giving the subject 'HTTPS Management Certificate for SonicWALL' |
| `sphinx:1` | `body` | shared-literal | confirmed | `source` |  |
| `splunk:1` | `header:server` | identical | confirmed | `docs` |  |
| `splunk:4` | `header:server` | identical | retired |  | duplicate of `splunk:1` |
| `spring-boot:1` | `body` | shared-literal | confirmed | `source` |  |
| `squarespace:2` | `header:server` | identical | confirmed | `observed` |  |
| `statamic:1` | `header:x-powered-by` | identical | confirmed | `source` |  |
| `statcounter:1` | `script` | shared-literal | confirmed | `source` |  |
| `strapi:1` | `header:x-powered-by` | identical | confirmed | `source` |  |
| `sucuri:3` | `header:server` | identical | confirmed | `observed` |  |
| `superset:1` | `title` | identical | confirmed | `source` |  |
| `swiper:3` | `script` | shared-literal | retired |  | replaced by the generated `swiper:cdn` rule |
| `tailwindcss:1` | `css` | shared-literal | confirmed | `source` |  |
| `teamcity:3` | `body` | shared-literal | confirmed | `observed` |  |
| `tenable-nessus:1` | `header:server` | identical | confirmed | `docs` |  |
| `tenable-nessus:2` | `title` | identical | retired |  | no primary evidence: no Tenable source gives the web UI's page title, and the lab could not obtain Nessus without accepting Tenable's licence on Ben'… |
| `tiddlywiki:1` | `meta:application-name` | identical | confirmed | `source` |  |
| `tinymce:4` | `script` | shared-literal | retired |  | replaced by the generated `tinymce:cdn` rule |
| `tomcat:1` | `header:server` | identical | confirmed | `lab` |  |
| `tomcat:6` | `path:/.body` | shared-literal | confirmed | `source` |  |
| `typo3:1` | `meta:generator` | identical | confirmed | `source` |  |
| `ubuntu-linux:1` | `header:server` | identical | confirmed | `lab` |  |
| `ubuntu-linux:2` | `title` | shared-literal | confirmed | `lab` |  |
| `unifi:1` | `body` | shared-literal | confirmed | `lab` |  |
| `uvicorn:1` | `header:server` | identical | confirmed | `lab` |  |
| `uvicorn:2` | `header:server` | identical | retired |  | duplicate of `uvicorn:1` |
| `varnish:3` | `header:server` | identical | confirmed | `lab` |  |
| `varnish:5` | `header:via` | identical | confirmed | `lab` |  |
| `vault:1` | `body` | shared-literal | confirmed | `lab` |  |
| `vercel-analytics:1` | `script` | identical | confirmed | `npm` |  |
| `vercel-analytics:2` | `script` | identical | confirmed | `npm` |  |
| `vercel:1` | `header:server` | identical | confirmed | `observed` |  |
| `vimeo-player:2` | `body` | shared-literal | confirmed | `docs` |  |
| `vmware-horizon:2` | `title` | identical | retired |  | no primary evidence: Omnissa's Horizon docs give no portal page title, and Horizon is not available to our lab |
| `vmware-horizon:3` | `title` | identical | retired |  | no primary evidence: Omnissa's Horizon docs give no portal page title, and Horizon is not available to our lab |
| `vwo:1` | `script` | shared-literal | confirmed | `source` |  |
| `web2py:1` | `header:x-powered-by` | identical | confirmed | `source` |  |
| `webflow:2` | `meta:generator` | identical | confirmed | `observed` |  |
| `weblate:1` | `body` | shared-literal | confirmed | `source` |  |
| `webmin:2` | `title` | identical | confirmed | `source` |  |
| `websphere:1` | `header:server` | shared-literal | retired |  | no primary evidence: IBM APARs PM68664 and PM90025 say the HTTP Channel adds a Server header with the product version, but no IBM source gives the li… |
| `websphere:3` | `header:server` | identical | retired |  | no primary evidence: IBM APARs PM68664 and PM90025 say the HTTP Channel adds a Server header with the product version, but no IBM source gives the li… |
| `wildfly:2` | `title` | identical | confirmed | `lab` |  |
| `wildfly:4` | `path:/.body` | identical | confirmed | `source` |  |
| `wildfly:5` | `path:/management.header:www-authenticate` | identical | confirmed | `lab` |  |
| `wix:2` | `meta:generator` | identical | confirmed | `observed` |  |
| `woocommerce:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `woocommerce:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wordpress-com:1` | `header:host-header` | identical | confirmed | `observed` |  |
| `wordpress:3` | `header:link` | identical | confirmed | `lab` |  |
| `wordpress:4` | `body` | shared-literal | confirmed | `lab` |  |
| `wordpress:5` | `body` | shared-literal | confirmed | `source` |  |
| `wordpress:6` | `header:x-redirect-by` | identical | confirmed | `lab` |  |
| `wp-akismet:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: akismet 5.7.2's only front-end script (_inc/akismet-frontend.js, class.akismet.php:230… |
| `wp-akismet:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-autoptimize:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: autoptimize 3.1.18 passes AUTOPTIMIZE_PLUGIN_VERSION only for admin assets (classes/au… |
| `wp-autoptimize:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-bbpress:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `wp-bbpress:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-buddypress:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `wp-buddypress:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-complianz:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: complianz-gdpr 7.5.9 versions its front-end stylesheet with a timestamp (lab: assets/c… |
| `wp-complianz:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-contact-form-7:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `wp-contact-form-7:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-cookie-notice:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `wp-cookie-notice:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-duplicator:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: duplicator 5.3.0 enqueues assets only in wp-admin (src/Core/Bootstrap.php, src/Control… |
| `wp-duplicator:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-elementor-pro:1` | `body` | shared-literal | rewritten | `observed` | pattern rewritten from the evidence |
| `wp-elementor-pro:2` | `body` | shared-literal | confirmed | `observed` |  |
| `wp-elementor:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `wp-elementor:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-engine:1` | `header:x-powered-by` | identical | confirmed | `observed` |  |
| `wp-essential-addons:1` | `body` | shared-literal | retired |  | Duplicate of wp-essential-addons:3 once narrowed to the files that carry the plugin version (assets/front-end/*/view/general.min.*); the any-file pat… |
| `wp-essential-addons:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-essential-addons:3` | `body` | shared-literal | confirmed | `source` |  |
| `wp-forminator:1` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `wp-forminator:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-gravity-forms:1` | `body` | shared-literal | rewritten | `observed` | pattern rewritten from the evidence |
| `wp-gravity-forms:2` | `body` | shared-literal | confirmed | `observed` |  |
| `wp-jetpack:1` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `wp-jetpack:2` | `body` | identical | confirmed | `source` |  |
| `wp-learnpress:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `wp-learnpress:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-litespeed-cache:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: litespeed-cache 7.9.5: no enqueue in the package passes the plugin version (LSCWP_V) f… |
| `wp-litespeed-cache:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-mailchimp-for-wp:1` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `wp-mailchimp-for-wp:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-monsterinsights:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: google-analytics-for-wordpress 11.3.1's only front-end assets are the logged-in admin… |
| `wp-monsterinsights:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-ninja-forms:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: ninja-forms 3.16.2 enqueues its front-end display stylesheets with no version (include… |
| `wp-ninja-forms:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-rank-math:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: seo-by-rank-math 1.0.284 loads no front-end asset (lab); its marker comment (wp-rank-m… |
| `wp-rank-math:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-rank-math:3` | `body` | shared-literal | confirmed | `source` |  |
| `wp-redirection:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: redirection 5.10.1 enqueues assets only in wp-admin; the lab pages load none. The path… |
| `wp-redirection:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-revslider:1` | `body` | shared-literal | retired |  | No primary evidence that a revslider asset carries the plugin version: ThemePunch's own site (observed 2026-12-12) loads every revslider asset with ?… |
| `wp-revslider:2` | `body` | identical | confirmed | `observed` |  |
| `wp-rocket:1` | `body` | shared-literal | retired |  | No primary evidence of a versioned WP Rocket asset: wp-rocket.me (observed 2026-12-12) loads only assets/js/lazyload/17.8.3/lazyload.min.js, which ca… |
| `wp-rocket:2` | `body` | shared-literal | confirmed | `observed` |  |
| `wp-site-kit:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: google-site-kit 1.193.0 loads no front-end asset until it is connected to a Google acc… |
| `wp-site-kit:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-smush:1` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `wp-smush:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-super-cache:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: wp-super-cache 3.1.7 loads no front-end asset (lab) and no enqueue in the package pass… |
| `wp-super-cache:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-the-events-calendar:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `wp-the-events-calendar:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-the-events-calendar:3` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-twentytwentyfour-theme:1` | `body` | shared-literal | confirmed | `source` |  |
| `wp-twentytwentyfour-theme:2` | `body` | identical | confirmed | `lab` |  |
| `wp-ultimate-member:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `wp-ultimate-member:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-w3-total-cache:3` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-woo-payments:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: woocommerce-payments 11.3.1 (with WooCommerce 11.3.2) loads no versioned asset on the… |
| `wp-woo-payments:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-wordfence:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: wordfence 9.2.1's public assets are the login-security files, versioned with WORDFENCE… |
| `wp-wordfence:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-wp-statistics:1` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `wp-wp-statistics:2` | `body` | shared-literal | confirmed | `lab` |  |
| `wp-wpforms:1` | `body` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `wp-wpforms:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-wpml:1` | `body` | shared-literal | retired |  | No primary evidence that a current WPML asset carries the plugin version: WPML's source is not public and wpml.org's own pages (observed 2026-12-12)… |
| `wp-wpml:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-yoast-seo:1` | `body` | shared-literal | retired |  | No asset that carries the plugin version reaches public pages: wordpress-seo 29.0 loads no front-end asset (lab); the plugin version is read from its… |
| `wp-yoast-seo:2` | `body` | shared-literal | confirmed | `source` |  |
| `wp-yoast-seo:3` | `body` | shared-literal | rewritten | `lab` | pattern rewritten from the evidence |
| `x-pixel:1` | `script` | shared-literal | confirmed | `docs` |  |
| `xwiki:2` | `meta:generator` | identical | retired |  | no primary evidence: no generator meta tag found in XWiki's source (github.com/xwiki/xwiki-platform code search) |
| `yui:1` | `script` | shared-literal | rewritten | `source` | pattern rewritten from the evidence |
| `zen-cart:2` | `meta:generator` | shared-literal | confirmed | `source` |  |
| `zendesk:1` | `script` | shared-literal | confirmed | `docs` |  |
| `zimbra:2` | `title` | shared-literal | confirmed | `source` |  |
