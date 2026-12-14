One email block cites two DPOLens keys, `sample-data-protection:6.1` and `gdpr:art-32:para-1:pt-a`. Sluice stores the keys when it blocks. `sluice report` fetches the clause text afterwards from a DPOLens API on port 8080, using the block's date as `as_of`. The token stays in `DPOLENS_TOKEN`.

From the Sluice repository root, with DPOLens already up and the sample policy published:

```bash
export DPOLENS_TOKEN=dpol_...
python demo/dpolens/seed_block.py
sluice report --session demo-email --config demo/dpolens/config.yaml
```

A resolved report includes the clause text for both keys. Clause 6.1 reads: "Logs must not contain passwords, payment card numbers or government identity numbers. Email addresses and phone numbers in logs are masked." The GDPR line is whatever `gdpr:art-32:para-1:pt-a` said on the day of the block.

With no token, or with DPOLens down, the same command still finishes. The keys stay, marked `[unresolved: missing_token]` or `[unresolved: timeout]`, and the summary says `Citations resolved: 0 / 2`.
