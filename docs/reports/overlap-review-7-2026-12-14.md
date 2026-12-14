# Overlap review, seventh pass (2026-12-14)

The Overlap run on 060de14 (PR #5) reported 473 findings: every earlier one still allowed, and 4 on new rules (3 identical,
1 shared-literal). Each was checked against the rule's own evidence without opening upstream data and confirmed: the overlapping
text is a product fact, or (for `medusa:3`) a generic version pattern applied to a header we observed.

| Rule | Kinds | Upstream set | Basis | The overlapping text is |
|---|---|---|---|---|
| `librespeed:1` | identical | nuclei-templates | lab | LibreSpeed's page title, as captured from its image in the lab |
| `librespeed:2` | identical | nuclei-templates | lab | LibreSpeed's page title (the rule's title condition beside design-switch.js), as captured from its image in the lab |
| `medusa:3` | identical | recog | lab | the generic dotted-version pattern ^(?P<v>[0-9]+\.[0-9]+\.[0-9]+)$; the rule applies it to Medusa's own X-Medusa-Server header, as captured from its image in the lab |
| `synclounge:1` | shared-literal | nuclei-templates | lab | the noscript sentence of Vue CLI's page template ("We're sorry but <app> doesn't work properly without JavaScript enabled"), with SyncLounge's name, as captured from its image in the lab |
