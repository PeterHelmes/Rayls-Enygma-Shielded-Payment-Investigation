# Source-Code Investigation Notes

## Initial source inspection

The following source locations were identified in the inspected checkout.

### Event definitions and emission sites

File:
`enygma_dvp/contracts/core/interfaces/vaults/IAbstractCoinVault.sol`

Defines:
- `Nullifier`
- `Commitment`
- `EncryptedNote`

File:
`enygma_dvp/contracts/core/contracts/vaults/AbstractCoinVault.sol`

Relevant emission locations:
- Line 202: Commitment
- Line 251: Nullifier
- Line 295: Commitment
- Line 343: Nullifier
- Line 367: Commitment

File:
`enygma_dvp/contracts/core/contracts/vaults/Erc20CoinVault.sol`

Relevant emission locations:
- Line 184: Commitment
- Line 222: Commitment
- Line 223: EncryptedNote
- Line 311: EncryptedNote
- Line 495: Commitment
- Line 503: EncryptedNote

### Candidate execution and validation functions

`AbstractCoinVault.sol`:
- `verifyRoot` around line 113
- `_insertCommitmentsFromReceipt` around line 179
- `_nullifyFromReceipt` around line 218

`Erc20CoinVault.sol`:
- `_requireCiphertextHash` around line 251
- `_paymentCircuit` around line 565
- `checkReceiptConditions` around line 648
- `_nullifyFromReceipt` around line 745
- `_insertCommitmentsFromReceipt` around line 760
- `verifyOwnership` around line 787

### Relay-related functions

`EnygmaDvp.sol`:
- `channelPaymentWithRelayerFee` around line 1363
- `paymentWithRelayerFee` around line 1464

These are candidate paths. The exact function called by the observed transaction still needs to be traced.

## Questions to resolve

1. Which relay entry point handled the observed transaction?
2. Which vault function was called?
3. Where is the proof verified?
4. Which public inputs are bound to the proof?
5. How are input nullifiers validated and recorded?
6. How are output commitments inserted?
7. How are ciphertexts associated with commitments?
8. What Merkle-tree root and membership checks are applied?
9. How are recipient view keys and auditor access implemented?
10. Can an authorized auditor recover transaction details, and through what exact key, attestation, note-discovery, and decryption workflow?
11. What information can the auditor recover, and what remains hidden?
12. Can auditor access be revoked, and what are the consequences of prior disclosure?
13. Does the inspected source correspond to deployed bytecode?

## Verified source findings

Inspected source revision:
`a2f3930b574609e384463b1510ef6755fcc4de03`

### Groth16 proof verification

File: `enygma_dvp/contracts/core/contracts/Verifier.sol`

- `verifyProof`: line 151.
- Accepts a verification-key index, a Groth16 proof, and public inputs.
- Rejects unregistered verification-key indices.
- Delegates verification to the configured `IGenericGroth16Verifier`.
- Returns the verifier's Boolean result.

This confirms the implementation in the inspected source. It does not establish independent verification of the proof associated with the observed testnet transaction.

### Auditor key management

File: `enygma_retail_payments/src/core/auditor/auditor.go`

- `NewAuditorKeyPair`: line 40.
- `EncryptViewKeyForAuditor`: line 68.
- `AuditorDecryptViewKey`: line 97.

The implementation uses ML-KEM-768 for auditor key encapsulation, HKDF-SHA256 for key derivation, and AES-256-GCM to protect the participant's view-key decapsulation key. A separate secp256k1 signing key supports auditor registration attestations.

### Auditor recovery and note discovery

File: `enygma_retail_payments/shield_demo/engine/audit.go`

- `recoverViewKeys`: line 95.
- `sortAuditChecks`: line 120.
- `auditOpen`: line 398.
- `reconcile`: line 526.

The demonstration workflow retrieves audit registrations, attempts to recover authorized view keys, checks registration consistency, tries recovered keys against note events, and performs reconciliation.

### Recipient note scanning

File: `enygma_dvp/src/core/scan.go`

- `ScanForErc20NotesWithRejected`: line 230.

The scanner's documented processing path includes ML-KEM decapsulation, HKDF key derivation, AES-GCM decryption, Poseidon commitment recomputation, and commitment comparison.

### Evidence qualification

These findings describe the inspected source checkout. They do not establish deployed-bytecode correspondence or prove that the described auditor and recipient workflows were executed successfully for the observed transaction.
