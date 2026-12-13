# Overlap review, fourth pass (2026-12-13)

The Overlap run on 1b5ca25 (PR #3) reported 453 findings: every earlier one still allowed, and 7 on new rules (6 identical,
1 shared-literal). Each was checked against the rule's own evidence without opening upstream data and confirmed: the overlapping
text is a product fact.

| Rule | Kinds | Upstream set | Basis | The overlapping text is |
|---|---|---|---|---|
| `chronograf:1` | identical | recog | lab | Chronograf's UI title, as captured from its image in the lab |
| `drupal:11` | identical | recog | lab | the MD5 of Drupal's own favicon as served by its image in the lab; any list hashing the same file gets the same value |
| `jetty:3` | identical | recog | lab | the MD5 of Jetty's own favicon as served by its image in the lab; any list hashing the same file gets the same value |
| `nats:1` | shared-literal | nuclei-templates | lab | the favicon link in the NATS monitoring page, as captured from its image in the lab |
| `phpmyadmin:5` | identical | recog | lab | the MD5 of phpMyAdmin's own favicon as served by its image in the lab; any list hashing the same file gets the same value |
| `rabbitmq:3` | shared-literal | recog | lab | the MD5 of the RabbitMQ management plugin's own favicon as served by its image in the lab |
| `redmine:5` | identical | recog | lab | the MD5 of Redmine's own favicon as served by its image in the lab; any list hashing the same file gets the same value |
