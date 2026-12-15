# Overlap review, ninth pass (2026-12-15)

The Overlap run on f8c9955 (PR #9, the Docker Official Images batches) reported 484 findings: every earlier one still
allowed, and 3 on new rules (2 identical, 1 shared-literal). Each was checked against the rule's own evidence without
opening upstream data, and confirmed. Two are the generic shape of a version value; the third is the product's own
redirect.

| Rule | Kinds | Upstream set | Basis | The overlapping text is |
|---|---|---|---|---|
| `convertigo:1` | shared-literal | nuclei-templates | lab | part of the meta refresh that Convertigo's / answers, <meta http-equiv="refresh" content="0; url=/convertigo/index.html" />, which the rule matches as captured from its image in the lab |
| `kapacitor:1` | identical | Recog | lab | the generic shape of a header whose whole value is a three-part version, which any version header shares; the field, X-Kapacitor-Version, and its value 1.8.9 are as captured from Kapacitor's image in the lab |
| `rocketchat:3` | identical | nuclei-templates | lab | the generic JSON key "version":"<major.minor[.patch]>", read here from the body of Rocket.Chat's /api/info with the condition "success":true, as captured from its image in the lab |

`tools/overlap/allow.json` now has 495 allowances, each tied to the hash of the pattern it reviewed.
