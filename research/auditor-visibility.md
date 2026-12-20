# Auditor Visibility and Shielded-Transaction Disclosure

## Investigation objective

Determine whether an authorized auditor can view the details of a shielded transaction and establish the exact technical process through which that access is obtained.

The investigation must distinguish:
- Public blockchain visibility.
- Ordinary participant visibility.
- Authorized auditor visibility.
- Information that remains inaccessible or undisclosed.

## Questions to resolve

1. Does the Enygma architecture provide an auditor with access to shielded transaction information?
2. Is auditor access automatic, or must a participant authorize or attest to it?
3. What is the role of the auditor view key?
4. How is the auditor view key generated, distributed, stored, and used?
5. Does the auditor receive a participant's view key, a separate auditor-specific key, or another form of disclosure credential?
6. How does the auditor discover encrypted notes associated with a transaction?
7. How are encrypted notes decrypted?
8. What encryption and key-encapsulation mechanisms are used?
9. Can the auditor recover the transaction amount, token, sender, recipient, and note history?
10. Can the auditor independently verify the relationship between decrypted notes and on-chain commitments?
11. What permissions or attestations are required before auditor access is granted?
12. Can auditor access be revoked, and what happens to information already disclosed?
13. Does the auditor have read-only access, or can the auditor initiate or authorize transactions?
14. Which parts of the transaction remain publicly visible even without auditor authorization?

## Evidence to collect

- Exact source files and functions implementing auditor access.
- View-key generation and distribution code.
- Attestation and authorization mechanisms.
- Encrypted-note creation and decryption functions.
- Auditor note-scanning or retrieval workflow.
- Relevant tests and example configurations.
- Any documented limitations or trust assumptions.

## Verification approach

Trace the complete path:

Participant authorization or attestation
-> auditor key or disclosure credential
-> encrypted-note discovery
-> key derivation or decapsulation
-> note decryption
-> transaction information recovered by the auditor.

For each stage, record the source file, function, inputs, outputs, and relevant access controls.

Where possible, verify the workflow using an existing test or demonstration. Do not claim successful auditor decryption unless the decryption process is actually demonstrated.

## Evidence boundaries

A source-code description of auditor functionality does not prove that the deployed testnet implementation has the same functionality.

An emitted EncryptedNote event does not prove that an auditor can decrypt its ciphertext.

The existence of an auditor role or view key does not, by itself, establish what transaction information the auditor can recover.

Separate source-derived architectural findings from experimentally demonstrated auditor access.

## Source-verified auditor architecture

Inspected source revision:
`a2f3930b574609e384463b1510ef6755fcc4de03`

### 1. Auditor key generation

`enygma_retail_payments/src/core/auditor/auditor.go:40`

`NewAuditorKeyPair` generates an ML-KEM-768 key pair for auditor key encapsulation and a separate secp256k1 signing key.

### 2. Participant view-key disclosure

`auditor.go:68`

`EncryptViewKeyForAuditor` encapsulates a shared secret to the auditor's public key, derives an encryption key using HKDF-SHA256, and encrypts the participant's ML-KEM decapsulation key using AES-256-GCM.

The ML-KEM ciphertext is supplied as authenticated additional data.

### 3. Auditor recovery

`auditor.go:97`

`AuditorDecryptViewKey` reverses the process using the auditor's private decapsulation key. It derives the decryption key and attempts authenticated AES-GCM decryption.

### 4. Registration and note discovery

`enygma_retail_payments/shield_demo/engine/audit.go` implements a demonstration workflow:

- `recoverViewKeys` retrieves audit registrations.
- `sortAuditChecks` checks whether audit ciphertexts can be opened and whether recovered keys match registered keys.
- `auditOpen` tries recovered view keys against encrypted note events.
- `reconcile` performs the final audit reconciliation.

The workflow demonstrates a source-level mechanism for authorized auditor access. It is not evidence that the auditor opened the observed testnet transaction.

### 5. What the architecture implies

The inspected implementation provides a mechanism through which an auditor holding the corresponding private key can recover participant view-key material and use it to inspect notes.

This means shielded transaction data should not be described as necessarily inaccessible to an authorized auditor.

However, the exact transaction details recoverable depend on the note format, available events, key registration, and successful decryption and reconciliation.

### 6. What remains unverified

This investigation has not demonstrated:

- Successful auditor decryption of the specific observed transaction.
- The actual auditor key and registration state used by the testnet participants.
- That deployed testnet bytecode corresponds to the inspected source revision.
- The precise effect of revoking or changing auditor authorization on previously disclosed key material.



## 7. Transaction-specific encrypted-note evidence

The transaction's Blockscout event-log API response was retrieved successfully and preserved at `evidence/raw/event-logs-api.json`.

It contains three `EncryptedNote` events, each with:

- A vault ID and commitment.
- A `ciphertextI` field of 1,088 bytes.
- A `ciphertextII` field of 108 bytes.

The event indexes are 5, 6, and 7. Individual ciphertext SHA-256 fingerprints and raw event-data fingerprints are recorded in `evidence/transactions/encrypted-note-events.md`.

This resolves the earlier evidence gap concerning availability of the encrypted-note event payloads. It does not resolve the auditor-decryption question.

The remaining requirements for a transaction-specific recovery demonstration include:

- The authorized auditor's corresponding private key, kept securely by its owner.
- The relevant participant auditor-registration data, including the encrypted view-key material.
- The relevant participant spend public key.
- A reproducible execution of the source-defined recovery and note-scanning process against the preserved event payloads.

No unrelated demonstration key should be substituted for the testnet auditor key. Private keys or seed phrases must not be pasted into investigation logs or public repository files.

Until the required authorized material is available and the workflow is executed successfully, auditor decryption of this transaction remains unverified.

## Conclusion

The inspected source implements an auditor view-key recovery and note-discovery workflow. This is evidence of an auditor-access design in the source code, not proof of successful auditor access to the specific testnet payment.
