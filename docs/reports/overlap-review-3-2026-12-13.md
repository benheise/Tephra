# Overlap review, third pass (2026-12-13)

The Overlap run on 613ec8f (PR #2) reported 446 findings: every earlier one still allowed, and 17 on new rules (14 identical,
3 shared-literal). Each was checked against the rule's own evidence without opening upstream data and confirmed: the overlapping
text is a product fact.

| Rule | Kinds | Upstream set | Basis | The overlapping text is |
|---|---|---|---|---|
| `apache-flink:2` | identical | recog | source | the dashboard's own <title> in Flink's source (web-dashboard/src/index.html:25) |
| `bold-page-builder:2` | identical | webappanalyzer | source | the install folder, the top-level folder of the plugin's WordPress.org zip |
| `daphne:1` | identical | webappanalyzer | lab | the Server value Daphne sends, as captured from the Debian package in the lab |
| `fasthttp:1` | identical | recog | source | fasthttp's default Server name in its source (strings.go:4) |
| `fluxbb:1` | shared-literal | webappanalyzer | source | FluxBB's own footer link in its source (footer.php:119) |
| `flyspray:1` | shared-literal | whatweb | source | Flyspray's own footer link in its source (themes/CleanFS/templates/footer.tpl:7) |
| `godaddy-coblocks:2` | identical | webappanalyzer | source | the install folder, the top-level folder of the plugin's WordPress.org zip |
| `gutenberg:2` | identical | webappanalyzer | source | the install folder, the top-level folder of the plugin's WordPress.org zip |
| `influxdb:1` | identical | fingerprintx | lab | the X-Influxdb-Version header InfluxDB sends, as captured from its image in the lab |
| `influxdb:3` | identical | nuclei-templates | lab | InfluxDB's UI title, as captured from its image in the lab |
| `mailhog:1` | identical | nuclei-templates | lab | MailHog's UI title, as captured from its image in the lab |
| `osticket:1` | shared-literal | whatweb | source | osTicket's own footer link in its source (include/client/footer.inc.php:6) |
| `pixelyoursite:2` | identical | webappanalyzer | source | the install folder, the top-level folder of the plugin's WordPress.org zip |
| `rundeck:1` | identical | recog | lab | Rundeck's login-page title, as captured from its image in the lab |
| `rundeck:3` | identical | recog | lab | the MD5 of Rundeck's own favicon as served by its image in the lab; any list hashing the same file gets the same value |
| `shellinabox:1` | identical | recog | source | Shell In A Box's page title in its source (shellinabox/root_page.html:51) |
| `syncthing:1` | identical | nuclei-templates | lab | the X-Syncthing-Version header Syncthing sends, as captured from its image in the lab |
