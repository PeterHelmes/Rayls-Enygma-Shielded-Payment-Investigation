# Shielded Payment 01 — Observed Transaction Evidence

## Transaction identity

- Network: Rayls Enygma Public Testnet
- Chain ID: 7295799
- Sender wallet label: @iconerrealms
- Recipient wallet label: @brainleo44
- Shielded payment amount: 10 RLS
- Transaction method shown by explorer: `relay`
- Status: Success
- Transaction hash:

`0xc5f279fc1cd12709205aae77a480a8268e48b9a166375ca54bb3be63ea55aacc`

- Explorer:

https://testnet-explorer.rayls.com/tx/0xc5f279fc1cd12709205aae77a480a8268e48b9a166375ca54bb3be63ea55aacc

## Explorer observations

- Block: 29,238,235
- Timestamp displayed: 19 December 2026, 09:22:57 (+01:00)
- Explorer confirmation display: <= 0.545 seconds
- Contract label: EnygmaRelay
- Gas used: 1,506,112
- Gas limit: 1,844,894
- Gas utilisation: 81.64%
- Gas price: 48 Gwei
- Explorer transaction fee: 0.072293376 USDr
- Native value: 0 USDr

## Wallet observations

- Wallet reported successful shielded payment.
- Displayed proof size: 256 bytes.
- Wallet displayed proof-generation time: 3.7 seconds ("in this tab").
- Independently measured proof-generation time: approximately 20 seconds.
- Independently measured overall transaction process: approximately 40 seconds.

These are separate timing observations and must not be treated as equivalent measurements.

## Wallet fee display

| Component | Amount |
|---|---:|
| Total | 88.32 RLS |
| Gas | 76.80 RLS |
| Rayls Foundation | 11.52 RLS |

Fee reconciliation:

76.80 + 11.52 = 88.32 RLS.

## Explorer token transfer

- Token transfer amount: 11.52 RLS
- From: `0xa5f0C684EB49866a9f62f901Cd85f98a19DA0Ac8`
- To: `0x71AF09966CBED4434ccA97c40Fa38B8083548B95`

This transfer matches the displayed 11.52 RLS Foundation fee component. It is not evidence that the 10 RLS shielded payment itself was publicly transferred as an ordinary ERC-20 transfer.

## Relevant decoded events

### Nullifier

Contract: `Erc20CoinVault`

- vaultId: 1
- treeNumber: 0
- nullifier:

`16226838688367935933682392248696595897055166411679746111991619565552880896058`

### Commitments

Contract: `Erc20CoinVault`

Three `Commitment` events were observed for vaultId 1:

1. `2328312550309118807186101646454433670139578401305901732437569446845293432475`
2. `4897816983790474998432481122487651624057654755101597839887955699215576541797`
3. `19742460688681028671228015423375596423552822979533002278142450068402057257367`

Do not assign recipient, change, or fee semantics to individual commitments until the source execution path is established.

### Encrypted notes

Three `EncryptedNote` events were observed from `Erc20CoinVault`.

Each event contains:
- vaultId
- commitment
- ciphertextI
- ciphertextII

The precise cryptographic meaning of each ciphertext field must be verified against the implementation.

### Fee settlement

Contract: `EnygmaRelay`

Event: `FeeSettled`

- action: `0xc78fb7b2e3c9e2c712beb3f0810da51cfd22c24f931002cf7b8fe9ec042de50c`
- token: `0x07e17E17e17E17e17e17e17e17e17e17e17e17EA`
- amount: 88.32 RLS
- relayerPart: 76.80 RLS
- treasuryPart: 11.52 RLS

The event reconciles with the wallet fee display.

## Interpretation boundaries

Directly observed:
- Relay transaction succeeded.
- One nullifier event was emitted.
- Three commitment events were emitted.
- Three encrypted-note events were emitted.
- Fee settlement was emitted.
- The fee components reconcile arithmetically.

Not yet established by this transaction alone:
- Cryptographic soundness of the proof.
- Exact semantic role of each commitment.
- Successful decryption by the intended recipient.
- Auditor decryption or visibility.
- Resistance to all double-spend or privacy attacks.
- Production readiness.

## Evidence preserved and still outstanding

Preserved:
- Complete explorer transaction API response in `../raw/transaction-api.json`.
- Complete explorer event-log API response in `../raw/event-logs-api.json`.
- API response hashes and capture details in `../command-logs/06-explorer-api-capture.md`.
- EncryptedNote payload lengths and SHA-256 fingerprints in `encrypted-note-events.md`.
- Failed direct JSON-RPC receipt retrieval attempt in `../command-logs/08-direct-rpc-receipt-attempt.md`.

Still outstanding:
- Wallet transaction-success screenshot.
- Wallet proof-size and timing screenshot.
- Deployed contract addresses and verified implementation metadata.

The direct JSON-RPC receipt request returned HTTP 403. The preserved explorer API responses are not represented as raw JSON-RPC receipt data.


## Explorer API evidence captured after initial transaction review

Two Rayls Testnet Blockscout API endpoints returned HTTP 200:

- Transaction endpoint: `/api/v2/transactions/{transaction_hash}`
- Event logs endpoint: `/api/v2/transactions/{transaction_hash}/logs`

The complete response bodies are preserved in:

- `../raw/transaction-api.json`
- `../raw/event-logs-api.json`

Capture details and response hashes are recorded in `../command-logs/06-explorer-api-capture.md`.

The event-log API response contains 10 entries:

- One `PriceUsed` event.
- One `Nullifier` event.
- Three `Commitment` events.
- Three `EncryptedNote` events.
- One `Transfer` event.
- One `FeeSettled` event.

Each `EncryptedNote` event contains `ciphertextI` and `ciphertextII`. The payload lengths, commitments, log indexes, and SHA-256 fingerprints are recorded separately in [EncryptedNote Event Payload Analysis](encrypted-note-events.md).

### Receipt retrieval limitation

A direct `eth_getTransactionReceipt` request to `https://testnet-rpc.rayls.com/` returned HTTP 403 with response body `error code: 1010`. The saved Blockscout API responses must therefore be described as explorer API evidence, not as a raw JSON-RPC receipt.

### Interpretation boundary

The API evidence establishes that the three encrypted-note payloads are publicly retrievable through the explorer API. It does not establish their plaintext contents, recipient identity, successful recipient decryption, or successful auditor recovery.
