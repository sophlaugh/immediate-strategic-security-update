# Cryptographic inventory instructions

Record one dependency/use per row; use distinct IDs across purposes (e.g., APP01-KEX and APP01-SIG). Keep evidence references local and omit secrets, keys, credentials and sensitive endpoint names from shared results.

| Field | Required values or guidance |
|---|---|
| asset_id | Unique non-sensitive identifier |
| owner | Accountable role/team; empty if unknown |
| dependency | Component/library/device and version, if known |
| algorithm | One algorithm or hybrid group; use unknown when unverified |
| purpose | key-establishment, signature, encryption, hash, other, unknown |
| sensitivity | low, moderate, high, critical, unknown |
| exposure | isolated, internal, external, unknown |
| confidentiality_years | Whole number 0–200; blank if unknown |
| evidence | Date, source or local report reference; blank if no evidence |
| migration_status | Free text for progress: not started, planned, pilot, replacement in acceptance testing, replaced and validated, exception |
| evidence_state | unknown, candidate, documented, observed, validated. Any state except unknown needs an evidence entry. Leave blank to have it worked out from the evidence field |

The model categorizes exact known algorithm labels (examples RSA-2048, ECDSA, ML-KEM-768, X25519MLKEM768, AES-256); anything else goes into unknown review. The score prioritizes classical public-key, sensitivity, exposure and confidentiality retention. Missing evidence raises priority, not certainty. This is a screening heuristic; revisit scores with an accountable engineer. Keep signatures and key establishment separate, including both on a hybrid TLS connection. Explicitly review hardware trust roots and immutable firmware separately.
