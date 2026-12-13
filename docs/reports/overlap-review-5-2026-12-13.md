# Overlap review, fifth pass (2026-12-13)

The Overlap run on a67cd87 (PR #3) reported 460 findings: every earlier one still allowed, and 7 on new rules (2 identical,
5 shared-literal). Each was checked against the rule's own evidence without opening upstream data and confirmed: the overlapping
text is a product fact.

| Rule | Kinds | Upstream set | Basis | The overlapping text is |
|---|---|---|---|---|
| `couchbase-server:1` | identical | recog | lab | the Server value Couchbase Server sends, as captured from its image in the lab |
| `couchbase-server:2` | identical | recog | lab | Couchbase Server's application-name meta value on its UI page, as captured from its image in the lab (the same product name as its Server value) |
| `google-hosted-libraries:1` | shared-literal | webappanalyzer | docs | the CDN's own URL prefix, ajax.googleapis.com/ajax/libs/, as Google's Hosted Libraries page documents it |
| `google-hosted-libraries:2` | shared-literal | webappanalyzer | docs | the CDN's own URL prefix, ajax.googleapis.com/ajax/libs/, as Google's Hosted Libraries page documents it |
| `rethinkdb:1` | shared-literal | nuclei-templates | lab | RethinkDB's console title, as captured from its image in the lab |
| `rethinkdb:2` | shared-literal | nuclei-templates | lab | RethinkDB's console title (the rule's title condition), as captured from its image in the lab |
| `yourls:2` | shared-literal | nuclei-templates | lab | YOURLS's generator meta tag on its admin page, as captured from its image in the lab |
