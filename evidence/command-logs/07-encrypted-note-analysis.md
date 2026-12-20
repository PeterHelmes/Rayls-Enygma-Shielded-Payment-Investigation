# EncryptedNote payload analysis command

- Input: `evidence/raw/event-logs-api.json`
- Operation: local JSON parsing, hex decoding, byte-length calculation, SHA-256 fingerprinting.
- Network access: none.
- Blockchain modification: none.
- Expected EncryptedNote event count: 3
- Result: successful; see `../transactions/encrypted-note-events.md`.

## Reproducibility note

The original Python analysis script and its complete terminal transcript were not retained. The derived event details, ciphertext byte lengths, and SHA-256 fingerprints are preserved in `../transactions/encrypted-note-events.md`. The unchanged explorer API response is retained as the primary source evidence.
