# Provenance: data/verified-cpe.json

- Data set: CPE verification
- Built: 2026-12-12 by `tephra verify-cpe -feed nvdcpe-2.0-chunks`
- Build method: every product CPE stem is looked up in the NVD CPE dictionary feed; `names` counts its dictionary
  entries and `deprecated` means every entry is deprecated (`deprecated_by` names the successors).
- Sources:
  | Entries | Source | Retrieved | Notes |
  |---|---|---|---|
  | all | https://nvd.nist.gov/feeds/json/cpe/2.0/nvdcpe-2.0.tar.gz | 2026-12-12 | US government data, usable as is |
- Clean room: not applicable
- Reviewed by: (pending: Ben)
