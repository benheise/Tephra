# Lab batches: the Docker Official Images catalogue (2026-12-15)

The earlier official-image sweep and the two hold-outs (`gap-2026-12-13.md`) used about 50 of Docker's official
images. These batches work through the rest of the catalogue until nothing with a web interface or a greeting is
left. The catalogue is `docker-library/official-images` at 3ac5c41: 141 entries in `library/`.

The method is the one the LinuxServer.io batches used (`lab-batches-linuxserver-2026-12-14.md`):
- each image is the product's own official image, pulled through mirror.gcr.io (or Docker Hub when the mirror's
  per-minute quota refused), and run with its defaults on a loopback port. Where it can't start alone it gets the
  documented settings and a dependency on a private Docker network; the evidence names every setting;
- Hinterland 3.3.0 with its packs and Tephra (`tools/sidebyside/tephra_scan.py`) scan the same targets;
- captures follow redirects on our own host only;
- for a server-first service, the capture connects and reads what the server sends, without writing anything. The
  text is written as Hinterland's `Util.BannerText` and Craton's `inventory.BannerText` give it;
- conformance cases have keys, CSRF tokens and cookie values redacted;
- afterwards the containers, images, volumes and networks are deleted.

The lab containers have no route out. Rocket.Chat's own call to Rocket.Chat Cloud failed, and Eggdrop was pointed at
127.0.0.1 instead of an IRC network.

## The catalogue, sorted

| Group | Images | What it means for Tephra |
|---|---|---|
| Run before | 49 | adminer, arangodb, backdrop, bonita, caddy, chronograf, couchbase, couchdb, crate, drupal, elasticsearch, emqx, friendica, ghost, httpd, influxdb, jetty, joomla, kong, lightstreamer, matomo, mediawiki, mongo-express, monica, nats, neo4j, nextcloud, nginx, odoo, open-liberty, orientdb, phpmyadmin, plone, python, rabbitmq, redmine, registry, rethinkdb, solr, tomcat, tomee, traefik, varnish, websphere-liberty, wordpress, xwiki, yourls, znc, zookeeper: the 2026-12-13 sweep and hold-outs, the WordPress lab and the Python server lab. |
| Run in these batches | 24 | Batches O1 and O2 below; GeoNetwork, SonarQube and Storm had failed or shown nothing in the earlier sweep. |
| Checked: nothing to read | 11 | Client-first protocols, or nothing listening by default. Run once and confirmed in O3: aerospike (Community Edition), cassandra, memcached, postgres, redis, eclipse-mosquitto, and fluentd (its default config opens only the `forward` input). Not run: telegraf (an agent with no listener by default), hitch (a TLS terminator that needs a certificate and a backend), spiped (answers nothing without the key), irssi (an IRC client). |
| Not run | 3 | teamspeak (starting it needs `TS3SERVER_LICENSE=accept`, a licence acceptance that is Ben's to make); php-zendserver and gazebo (the catalogue publishes no tags for them any more). |
| No network service | 54 | Base OS images, language runtimes, build tools and CLIs: almalinux, alpine, alt, amazoncorretto, amazonlinux, archlinux, azul-zulu, bash, buildpack-deps, busybox, cirros, clearlinux, clojure, composer, dart, debian, eclipse-temurin, elixir, erlang, fedora, gcc, golang, gradle, groovy, haskell, haxe, hello-world, hylang, ibm-semeru-runtimes, ibmjava, jruby, julia, liquibase, mageia, maven, neurodebian, nim, node, openjdk, oraclelinux, perl, photon, php, pypy, r-base, rakudo-star, rockylinux, ros, ruby, rust, sapmachine, swift, swipl, ubuntu. `php:apache` serves the stock Apache httpd 403 page, which Tephra already names (Apache 2.4.71, checked in O3). |

## The primary product, before and after

24 images, one primary product each. "Before" is Tephra at 0a27af3 and Hinterland 3.3.0 with its packs; "after" is
Tephra at the end of these batches.

| | Tephra before | Hinterland | Tephra after | With a version after |
|---|---|---|---|---|
| Named | 9 | 10 | 23 | 17 |

- **Neither tool named 14 of the 24 before:** ClickHouse, Kapacitor, Logstash, KrakenD, Convertigo, MongoDB 9,
  Percona Server (both read its handshake as MySQL), Eggdrop, SATOSA, Wallarm API Firewall, Postfix Admin,
  Silverpeas, GeoNetwork and Apache Storm.
- **Hinterland's one extra was EspoCRM,** from its Wappalyzer pack. The rule here comes from the lab run, not from
  that pack.
- **The one image still not named is MongoDB 9.0.** It no longer answers an HTTP request on its driver port: it
  logs a protocol error and closes the connection. `mongodb:1` reads the "It looks like you are trying to access
  MongoDB over HTTP" reply that MongoDB 7 sends.
- **False positives:** Hinterland's built-in pack fired 15 times, 5 each on the Flink, Logstash and Storm pages: Cisco
  ASA, Ivanti Connect Secure, AD FS, Exchange and RD Web Access, the catch-all cause `gap-2026-12-13.md` describes.
  Tephra reported none.

## Batch O1: services that run alone

Run in two halves to fit the lab host's 7 GB.

| Image | Before (T / H) | After | How |
|---|---|---|---|
| clickhouse 26.11.16.15 | - / - | ClickHouse | `X-ClickHouse-Summary` on every HTTP response. The version is given only in answer to a SQL query, which an inventory doesn't send. |
| flink 2.3.1 (jobmanager) | Flink 2.3.1 / Flink | Flink 2.3.1 | Already covered; case added. |
| kapacitor 1.8.9 | - / - | Kapacitor 1.8.9 | `X-Kapacitor-Version`. Run with `KAPACITOR_INFLUXDB_0_ENABLED=false`: by default it waits for an InfluxDB before opening its API. |
| logstash 9.5.7 | - / - | Logstash 9.5.7 | The monitoring API's node metadata at `/` (port 9600). |
| krakend 3.0.3 | - / - | KrakenD 3.0.3 | `X-Krakend: Version 3.0.3` and `X-Krakend-Completed` on the default config's 404. |
| convertigo 8.4.8 | - / - | Convertigo 8.4.8 | The meta refresh to `/convertigo/index.html` at `/`; the version from the public OpenAPI document `/convertigo/api` (version probe). |
| spark 4.3.0 (standalone master) | Spark, no version / Spark | Spark 4.3.0 | 4.3 writes `<span class="version me-3">`, which `apache-spark:1` doesn't read; `apache-spark:3` does. |
| haproxy 3.5.0 | stats page / stats page | HAProxy | Stats page already covered; the built-in 503 page added (`haproxy:4`), beside the 403 page from LinuxServer.io batch 4. |
| mongo 9.0.9 | - / - | - | No HTTP reply any more (see above). |
| percona 9.7.4-4 | MySQL 9.7.4 / MySQL | Percona Server 9.7.4-4, and MySQL 9.7.4 | The handshake version with Percona's numeric build suffix. MySQL is still reported from the same value, on purpose, so MySQL's advisories apply. |
| mariadb 13.1.2 | MariaDB / MariaDB | MariaDB 13.1.2 | `mariadb:1`, imported from Hinterland's pack with no recorded evidence, now has lab evidence. |
| mysql 26.10.0 | MySQL / MySQL | MySQL 26.10.0 | Already covered (the new release numbering reads fine); case added. |
| eggdrop 1.10.2 | - / - | Eggdrop 1.10.2 | The telnet party line's greeting. |
| satosa 8.6.0 | gunicorn / gunicorn | SATOSA | Its 404 text at `/`, from `src/satosa/proxy_server.py:124`. No version shown. |
| api-firewall 0.9.6 | - / - | API Firewall 0.9.6 | The proxy port answers an empty 403 with no identifying header. The health API (9667) answers `/v1/liveness` with its build: identify probe with `ports_hint` 9667. |
| docker 29.10.2 (dind) | Docker / Docker | Docker 29.10.2 | Already covered through `/version`; case added. Docker 29's 404 at `/` carries no `Server` header, so `docker-engine-api:1` doesn't fire on `/`. |

Lab-only settings, all in the evidence: a smaller JVM heap for Logstash and Flink; ClickHouse without its
recommended `nofile` limit (the lab can't raise it; ClickHouse only warns); a minimal HAProxy config (a stats frontend,
and a frontend whose only server is down); a one-path OpenAPI file and the required validation settings for API
Firewall; `DOCKER_TLS_CERTDIR=` for Docker's documented plain-TCP API.

## Batch O2: services with a dependency, and the earlier failures

| Image | Before (T / H) | After | How |
|---|---|---|---|
| kibana 9.5.7 (with Elasticsearch 9.5.7) | Kibana 9.5.7 / Kibana | Kibana 9.5.7 | Already covered. `kibana:1` and `:3` (headers, docs basis) and `:6` (title, unrecorded) now have lab evidence. Kibana 9.5 sends no `kbn-version` header, so `kibana:2` doesn't fire on it. |
| espocrm 10.1.6 (with MariaDB) | - / EspoCRM | EspoCRM | The client loader's file name (`client/lib/espo-main.js`) and the title. The version needs a session. |
| postfixadmin 4.0.7 (SQLite) | - / - | Postfix Admin | The `postfixadmin_session` cookie and the login title. No version shown. |
| rocket.chat 9.1.0 (with a MongoDB 8 replica set) | Rocket.Chat / Rocket.Chat | Rocket.Chat 9.1 | The major.minor release from the public `/api/info` (version probe). Both title rules now have lab evidence. |
| storm 3.2.0 (UI, with ZooKeeper and Nimbus) | - / - | Apache Storm 3.2.0 | The UI title; the version from the public `/api/v1/cluster/summary` (version probe). The earlier sweep couldn't pull the image. |
| silverpeas 6.4.8 (with PostgreSQL) | - / - | Silverpeas | `/` is WildFly's 404, so an identify probe of `/silverpeas/` follows its one redirect to the login page, whose title names it. Its asset names end in a dot-less version (`648`), ambiguous once a part has two digits, so no version is read. |
| geonetwork 4.4.13 (with Elasticsearch 8.19.26) | Tomcat / Tomcat | GeoNetwork 4.4.13 | `/` is Tomcat's 404. The public site information service, `/geonetwork/srv/eng/info?type=site`, names the platform and its version (identify probe). The earlier sweep had found nothing on the 404. |
| sonarqube 26.12.0.136340 (Community Build) | SonarQube / SonarQube | SonarQube 26.12.0.136340 | It didn't start in the earlier sweep; it ran with `SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true`. `sonarqube:4` reads `/api/server/version` without capturing it; `sonarqube:5` takes the version. `sonarqube:3` (title, unrecorded) now has lab evidence. The page no longer sets `window.serverStatus` (`sonarqube:2`). |

## What changed in the library

- **14 products:** ClickHouse, Kapacitor, Logstash, KrakenD, Convertigo, SATOSA, Wallarm API Firewall, Percona
  Server for MySQL, Eggdrop, EspoCRM, Postfix Admin, Apache Storm, Silverpeas and GeoNetwork. 12 CPEs, all in the
  NVD dictionary; `yandex:clickhouse` and `elasticsearch:logstash` are NVD's deprecated names, kept beside their
  successors. Kapacitor and Eggdrop have CPEs only for their Docker images, which are not the products, so none.
- **4 rules on existing products:** HAProxy's 503 page, Spark 4.3's version markup, Rocket.Chat's version and
  SonarQube's version.
- **7 rules now have lab evidence** with their patterns unchanged, so their overlap allowances stand: `mariadb:1`,
  `kibana:6`, `rocketchat:2` and `sonarqube:3` were `unrecorded`; `kibana:1`, `kibana:3` and `rocketchat:1` were
  `docs`. The earlier basis is kept at the end of the evidence.
- **24 conformance cases** (4 of them banner observations). Kibana's page is 274 KB, nearly all of it one element's
  data attribute, so its case keeps the head and the first 300 characters of that element, where the version is.
- **Library:** 1,144 products, 2,144 rules (2,290 built), 689 CPEs; 389 conformance cases (358 + 31 engine cases).
  Basis: 563 `lab`, 249 `source`, 198 `npm`, 713 `docs`, 44 `observed`, 377 `unrecorded`.

## Rules that the new releases no longer meet

These rules stay. They match the releases they were written from, but they don't fire on the current one:

- `mongodb:1`: MongoDB 9.0 no longer replies to HTTP on the driver port.
- `docker-engine-api:1` (`header:server`, unrecorded): Docker 29 sends `Server` on API routes such as `/version`
  but not on the 404 at `/`.
- `kibana:2` (`kbn-version`): Kibana 9.5 doesn't send the header.
- `sonarqube:2` (`window.serverStatus`): not in SonarQube 26.12's page.

## The catalogue is exhausted

All 141 entries are accounted for: 49 run before, 24 run here, 11 with nothing to read (7 of them run once to confirm
it), 3 not run, and 54 with no network service. Of the 24 run here, Tephra now names 23, 17 with a version.

Cassandra's reply is one lead for the consumers rather than for Tephra. It sends nothing first, but it answers any
non-CQL bytes with a protocol error naming the CQL versions it supports. A consumer-side protocol probe could use
that, as `gap-2026-12-13.md` says of fingerprintx's protocols; Tephra has no field it could go into.

## Lab notes

- **Aerospike:** the catalogue's first tag is the Enterprise Edition. It was started for about two minutes before its
  documentation was checked (EE needs a feature key file; it loaded one bundled in the image). It was then removed
  and replaced by the Community Edition, the documented free option. No result comes from EE.
- **Pulls:** mirror.gcr.io's per-minute quota refused some pulls; those went to Docker Hub, which answered. The
  digests in the evidence are the same either way.
- **Banners:** captured by connecting and reading for up to 10 seconds, with nothing written.
