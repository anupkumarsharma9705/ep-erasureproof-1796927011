# Canary Kitchen

A deliberately buggy food-delivery app used as ErasureProof's seeded benchmark.

It stores customer data in six places:

| Surface | Path | Erasure behaviour |
| --- | --- | --- |
| SQLite users/orders/tickets | `data/app.db` | **Bug**: user row is soft-deleted, PII retained |
| Application log | `data/logs/app.log` | **Bug**: raw email and phone logged |
| Session cache | `data/cache/session-*.json` | **Bug**: never purged |
| Search index | `data/search/orders.jsonl` | **Bug**: erased customers stay indexed |
| Invoice objects | `data/objects/invoices/*.json` | Lawful retention (declared in the manifest) |
| Nightly backups | `data/backups/nightly/*.json` | Unknown scope, flagged for humans |
| Error tracker payload | local capture server | **Bug**: raw PII sent to a third party |

The bugs are marked with `BUG` comments in `app.py`. The app's own tests pass:
they cover ordinary flows, not erasure completeness. That is the point.

Run it:

```bash
pip install -r requirements.txt
python app.py --data-dir ./data --tracker-url http://127.0.0.1:8091/collect
```

Then point ErasureProof at it: `ep run`.
