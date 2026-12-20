# EncryptedNote event payload analysis

- Transaction: `0xc5f279fc1cd12709205aae77a480a8268e48b9a166375ca54bb3be63ea55aacc`
- Analysis time (UTC): `2026-12-20T11:56:42.280083+00:00`
- Source: `evidence/raw/event-logs-api.json`
- Source type: Rayls Testnet Blockscout API response; not raw JSON-RPC receipt data.
- Method: parse decoded EncryptedNote parameters and fingerprint their byte values.
- Original response is retained unchanged in the source JSON file.

## EncryptedNote events

### EncryptedNote event 1

- Log index: `5`
- Contract: `0x97b5d78DBe06D8c8c843f87b5Aa2d8587b890795`
- Vault ID: `1`
- Commitment: `2328312550309118807186101646454433670139578401305901732437569446845293432475`
- ciphertextI length: `1088 bytes`
- ciphertextI SHA-256: `b4fca20581e3b2dc6c904f4e561caed9e2922c927bb45388a136fdc6403a552e`
- ciphertextII length: `108 bytes`
- ciphertextII SHA-256: `f8a64895defe188b8e092f8967e96054cd637c979a253a11dd2960fefaf60fb9`
- Raw event data length: `1344 bytes`
- Raw event data SHA-256: `890804c9bef553f7388a16c952999c20fc465287351f1c259c33a307aab0130e`

### EncryptedNote event 2

- Log index: `6`
- Contract: `0x97b5d78DBe06D8c8c843f87b5Aa2d8587b890795`
- Vault ID: `1`
- Commitment: `4897816983790474998432481122487651624057654755101597839887955699215576541797`
- ciphertextI length: `1088 bytes`
- ciphertextI SHA-256: `0fa6150bd8ef280540da6a958a1141693b6040bad6f47551b323c135807622b2`
- ciphertextII length: `108 bytes`
- ciphertextII SHA-256: `5cc621a35923dd8192791a6b7fba2595d326c347a8aa80d2aff3492a0985d5ce`
- Raw event data length: `1344 bytes`
- Raw event data SHA-256: `7ee3ede3135d78d88185e224911840be368a88e9788818409db1b2e830140c02`

### EncryptedNote event 3

- Log index: `7`
- Contract: `0x97b5d78DBe06D8c8c843f87b5Aa2d8587b890795`
- Vault ID: `1`
- Commitment: `19742460688681028671228015423375596423552822979533002278142450068402057257367`
- ciphertextI length: `1088 bytes`
- ciphertextI SHA-256: `e8ffe2e7c68edae68f64c26f673d20cb8e72bfaab5178a357c47f611f3c2d343`
- ciphertextII length: `108 bytes`
- ciphertextII SHA-256: `9efe33eac6ad0592e60902a902e2af9172047b2d6f95dd87365bbdc9f3f81dd1`
- Raw event data length: `1344 bytes`
- Raw event data SHA-256: `ff5d7ab12dad164fe24b723aeb79eb9740be79bd434975664b0d25f76af22ec4`

## Interpretation boundary

The API response exposes three EncryptedNote events with decoded ciphertextI and ciphertextII values. This confirms payload availability through the explorer API.

It does not demonstrate successful decryption, recipient identification, auditor recovery, or validation of the underlying note contents.

The ciphertext fingerprints are derived values. The unchanged API response remains the primary preserved evidence.
