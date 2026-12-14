# Overlap review, eighth pass (2026-12-14)

The Overlap run on 759a305 (PR #6, LinuxServer.io batches 3 and 4) reported 481 findings: every earlier one still allowed, and 8 on new rules (4 identical,
4 shared-literal). Each was checked against the rule's own evidence without opening upstream data and confirmed: the overlapping
text is a product fact, or (for three rules) the generic `href="https://github.com/` prefix of a link to the product's own repository.

| Rule | Kinds | Upstream set | Basis | The overlapping text is |
|---|---|---|---|---|
| `ha-bridge:2` | shared-literal | nuclei-templates | lab | the generic link prefix href="https://github.com/; the rest of the rule is the product's own repository link, as captured from its image in the lab |
| `hedgedoc:2` | shared-literal | nuclei-templates | lab | the generic link prefix href="https://github.com/; the rest of the rule is the product's own repository link, as captured from its image in the lab |
| `kavita:1` | identical | webappanalyzer | lab | the Server value Kestrel, the rule's condition beside Kavita's title, as captured from its image in the lab |
| `kimai:1` | identical | nuclei-templates | lab | Kimai's application-name meta value, as captured from its image in the lab |
| `kimai:2` | identical | nuclei-templates | lab | Kimai's page title, as captured from its image in the lab |
| `mstream:2` | shared-literal | nuclei-templates | lab | the generic link prefix href="https://github.com/; the rest of the rule is the product's own repository link, as captured from its image in the lab |
| `planka:1` | shared-literal | nuclei-templates | lab | PLANKA's meta description, as captured from its image in the lab |
| `raneto:1` | identical | nuclei-templates | lab | Raneto's own stylesheet path, /styles/raneto.css, as captured from its image in the lab |
