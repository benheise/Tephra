# Overlap review, sixth pass (2026-12-13)

The Overlap run on 5c3a2c2 (PR #4) reported 469 findings: every earlier one still allowed, and 9 on new rules (8 identical,
1 shared-literal). Each was checked against the rule's own evidence without opening upstream data and confirmed: the overlapping
text is a product fact.

| Rule | Kinds | Upstream set | Basis | The overlapping text is |
|---|---|---|---|---|
| `heimdall-dashboard:1` | identical | nuclei-templates | lab | Heimdall's page title, as captured from its image in the lab |
| `heimdall-dashboard:3` | identical | nuclei-templates | lab | Heimdall's page title (the rule's title condition), as captured from its image in the lab |
| `jackett:1` | identical | webappanalyzer | lab | the Server value Kestrel, the rule's condition beside the /UI/Dashboard redirect, as captured from Jackett's image in the lab |
| `jackett:3` | identical | nuclei-templates | lab | Jackett's dashboard title, as captured from its image in the lab |
| `navidrome:1` | shared-literal | nuclei-templates | lab | Navidrome's meta description, which names the product and its version, as captured from its image in the lab |
| `navidrome:2` | identical | nuclei-templates | lab | Navidrome's page title, as captured from its image in the lab |
| `qbittorrent:2` | identical | nuclei-templates | lab | qBittorrent's 401 response (the Unauthorized body and its Content-Security-Policy), as captured from its image in the lab |
| `transmission:1` | identical | recog | lab | the Server value Transmission sends, as captured from its image in the lab |
| `transmission:2` | identical | recog | lab | the Transmission web interface's title, as captured from its image in the lab |
