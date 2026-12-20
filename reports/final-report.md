# Independent Technical Investigation of a Rayls Enygma Shielded Payment

**Investigation type:** Independent source-code and transaction-evidence review
**Network:** Rayls Enygma Public Testnet
**Transaction:** `0xc5f279fc1cd12709205aae77a480a8268e48b9a166375ca54bb3be63ea55aacc`
**Status:** Final report — single-transaction investigation; evidence limitations stated

## 1. Executive Summary

This investigation examines one successful 10 RLS shielded payment on the Rayls Enygma Public Testnet. The observed transaction emitted commitment, nullifier, encrypted-note, and fee-settlement events.

The inspected Enygma source revision implements Groth16 proof verification, encrypted note scanning, and an auditor view-key recovery workflow. In particular, the auditor implementation uses ML-KEM-768, HKDF-SHA256, and AES-256-GCM to support authorized recovery of participant view-key material.

The evidence supports the existence of these mechanisms in the inspected source. It does not demonstrate that an auditor decrypted this specific payment, that the deployed contracts match the inspected source, or that the transaction's proof was independently verified during this investigation.

The result is therefore a transaction-level observation supported by source-code analysis, not a comprehensive security assessment or production-readiness certification.

## 2. Scope and Method

The practical investigation is limited to one shielded payment on the Rayls Enygma Public Testnet:

- Network: Rayls Enygma Public Testnet.
- Chain ID: 7295799.
- Shielded amount: 10 RLS.
- Sender label: @iconerrealms.
- Recipient label: @brainleo44.
- Transaction hash: `0xc5f279fc1cd12709205aae77a480a8268e48b9a166375ca54bb3be63ea55aacc`.

The investigation combines transaction-explorer observations, wallet-reported measurements, decoded transaction events, and targeted inspection of the official Enygma source repository.

The source checkout was clean at commit `a2f3930b574609e384463b1510ef6755fcc4de03`. Source findings are attributed to that revision only. No claim is made that this revision is identical to the deployed testnet contracts.

The work is an evidence-based examination of one transaction and selected implementation paths. It is not a cryptographic audit, formal verification, or assessment of all possible protocol states.

## 3. Transaction Execution Evidence

The observed transaction was successfully executed on Rayls Enygma Public Testnet.

- Transaction hash: `0xc5f279fc1cd12709205aae77a480a8268e48b9a166375ca54bb3be63ea55aacc`
- Block: 29,238,235.
- Timestamp: 19 December 2026, 09:22:57 (+01:00).
- Explorer method: `relay`.
- Status: Success.
- Contract label: EnygmaRelay.
- Native transaction value: 0 USDr.

The explorer recorded gas usage of 1,506,112 against a limit of 1,844,894, approximately 81.64%, at a displayed gas price of 48 Gwei. Its displayed transaction fee was 0.072293376 USDr.

The wallet separately displayed a total fee of 88.32 RLS, comprising 76.80 RLS in gas charges and 11.52 RLS for the Rayls Foundation. The FeeSettled event records the same 88.32 RLS total and the same two components.

A separate token Transfer event records 11.52 RLS from the fee-settlement address to the Foundation address. This corresponds to the Foundation component; it is not evidence that the 10 RLS shielded payment was publicly transferred as an ordinary token transfer.

The transaction emitted:
- One Nullifier event.
- Three Commitment events.
- Three EncryptedNote events.
- One FeeSettled event.

These observations establish successful relay execution and the presence of the listed event records. Their cryptographic meaning and privacy properties require separate interpretation against the inspected source code.

## 4. Zero-Knowledge Proof Generation and Verification

The wallet reported successful proof generation for the shielded payment and displayed a proof size of 256 bytes.

Timing observations must be distinguished:
- Wallet display: 3.7 seconds, described as occurring in the current tab.
- User stopwatch: approximately 20 seconds for proof generation.
- User stopwatch: approximately 40 seconds for the overall transaction process.

These are separate measurements and should not be treated as equivalent benchmarks.

The inspected source contains a Groth16 verification entry point in `enygma_dvp/contracts/core/contracts/Verifier.sol`, function `verifyProof` at line 151. It checks that the verification-key index is registered, then delegates the proof and public inputs to the configured `IGenericGroth16Verifier`.

The source also contains a demonstration workflow that constructs a verification call using proof elements and public inputs. This establishes an implementation path, not independent confirmation that the specific testnet transaction's proof was verified during this investigation.

The successful relay transaction is consistent with the network accepting the submitted transaction. It does not, by itself, establish the exact verification steps performed by the deployed contracts or prove that their bytecode matches the inspected source revision.

## 5. Commitments, Nullifiers, and Merkle-Tree Processing

### Transaction observations

The transaction receipt contains three `Commitment` events and one `Nullifier` event. The observed nullifier identifies vault 1 and tree number 0. These records show that the transaction emitted output-commitment records and an input-nullifier record. They do not disclose the underlying note amounts or establish which commitment corresponds to a particular recipient or change output.

### Source-verified processing

In `AbstractCoinVault.sol`, `_insertCommitmentsFromReceipt` reads the output commitment slots from the proof receipt, skips zero-valued slots, emits a `Commitment` event for each nonzero value, and passes the resulting commitments to `insertLeaves`.

The corresponding input path reads each input's tree number, Merkle root, and nullifier. It calls `_spendNullifier` only when the corresponding root is nonzero. `_spendNullifier` rejects locked notes, records the nullifier, and emits the `Nullifier` event. The Merkle implementation rejects zero or previously recorded nullifiers.

In `Merkle.sol`, `insertLeaves` processes commitments as leaves, combines hashes using `hashLeftRight`, uses precomputed zero hashes for missing right-hand positions, updates the filled-subtree state, and records the resulting root in the root history. The contract exposes root-history and nullifier-state lookup functions. It also supports tree rollover when a batch would reach the reserved final leaf position.

### Evidence boundary

The inspected source explains how the observed event types fit the receipt-processing design. This investigation did not independently query the testnet's resulting Merkle root, leaf indices, root history, or nullifier storage after this transaction. It therefore does not claim direct observation of those state changes, independent proof of Merkle membership, or identification of the private meaning of each commitment.

## 6. Encrypted Notes and View-Key Architecture

The observed transaction emitted three `EncryptedNote` events. Each event contained a vault identifier, a commitment, and two ciphertext fields (`ciphertextI` and `ciphertextII`). These events establish that encrypted-note data was published as part of the transaction. They do not, by themselves, reveal the plaintext note amount or establish which note belongs to the recipient.

The inspected source provides a mechanism for creating and processing encrypted notes. The ERC-20 vault implementation uses an ML-KEM-derived shared secret, HKDF key derivation, and AES-GCM encryption. The commitment is computed using relevant note values, including the spend public key, salt, amount, and token identifier.

The recipient scanning implementation in `enygma_dvp/src/core/scan.go`, function `ScanForErc20NotesWithRejected`, describes a process that:

1. Uses ML-KEM decapsulation to recover a shared secret.
2. Derives decryption material through HKDF.
3. Decrypts encrypted note data using AES-GCM.
4. Recomputes the Poseidon commitment from the recovered note data.
5. Compares the recomputed commitment with the on-chain commitment.

This establishes that the inspected source contains a recipient note-discovery and decryption implementation. The subsequent Blockscout API capture also preserved all three EncryptedNote event payloads, including ciphertextI and ciphertextII. Their byte lengths and SHA-256 fingerprints are documented in `evidence/transactions/encrypted-note-events.md`. However, this investigation did not execute the recipient scanning and decryption process against those payloads. Successful recipient decryption of this specific payment therefore remains unverified.

## 7. Auditor Visibility and Shielded-Transaction Disclosure

The inspected source contains an auditor view-key recovery mechanism. In `enygma_retail_payments/src/core/auditor/auditor.go`, `NewAuditorKeyPair` creates an ML-KEM-768 key pair and a separate secp256k1 signing key.

The `EncryptViewKeyForAuditor` function encapsulates a shared secret to the auditor's public key, derives encryption material using HKDF-SHA256, and protects the participant's ML-KEM decapsulation key with AES-256-GCM. The ML-KEM ciphertext is used as authenticated additional data. `AuditorDecryptViewKey` implements the corresponding recovery operation using the auditor's private key.

The demonstration workflow in `enygma_retail_payments/shield_demo/engine/audit.go` includes:

- `recoverViewKeys`, which retrieves audit registrations.
- `sortAuditChecks`, which checks registration consistency and recovered keys.
- `auditOpen`, which tries recovered view keys against encrypted note events.
- `reconcile`, which performs audit reconciliation.

These functions establish that the inspected source contains an intended mechanism for auditor recovery of participant view-key material and subsequent encrypted-note discovery. They do not establish that an auditor automatically sees every participant's transactions or has unrestricted access.

The investigation obtained the three EncryptedNote ciphertext payloads through the Blockscout API and preserved them locally. However, it did not obtain the testnet participants' actual auditor registrations, the corresponding authorized auditor private key, or the relevant participant spend public key. It therefore could not execute the complete recovery and note-scanning workflow against this payment or demonstrate successful decryption and reconciliation. The exact information recoverable for this transaction is consequently not experimentally established. The effect of revoking auditor authorization on previously disclosed key material is also unresolved.

**Finding:** The inspected source implements an auditor-access design. It is therefore inaccurate to describe the architecture as necessarily hiding all transaction details from an authorized auditor. However, successful auditor access to this particular testnet payment has not been demonstrated.

## 8. Public Observability and Privacy Boundaries

The public transaction record exposes conventional blockchain metadata, including the transaction hash, block, timestamp, method, status, gas consumption, gas price, and displayed transaction fee. The decoded logs also expose a nullifier, three commitments, three encrypted-note records, and a fee-settlement event.

The observed transaction did not appear as a conventional public ERC-20 transfer of the 10 RLS shielded payment amount. A separate 11.52 RLS token transfer was observed and matches the Foundation component of the wallet's displayed fee. That fee transfer must not be mistaken for the shielded payment itself.

The Blockscout API response exposes all three EncryptedNote events, including their ciphertext fields and associated commitments, rather than the plaintext note contents. The complete API response is preserved in `evidence/raw/event-logs-api.json`; its capture metadata and SHA-256 fingerprint are recorded in `evidence/command-logs/06-explorer-api-capture.md`. The investigation did not recover the payment amount or recipient identity by decrypting those event fields. The amount and recipient label in this report come from the wallet observation, not from independently decrypting the public event data.

Public metadata can still reveal transaction activity and timing, the relevant vault and tree identifiers, event counts, and fee-related information. Such metadata may permit correlation in some circumstances. This investigation did not test traffic analysis, transaction graph analysis, or resistance to metadata correlation.

The evidence supports a distinction between public observability and authorized disclosure. A useful description of the intended design is: **"shielded from the public, not necessarily from the auditor."** This describes the source-level auditor mechanism; it is not a claim that auditor decryption was demonstrated for the observed transaction.

## 9. Performance and Fee Analysis

The wallet displayed a proof size of 256 bytes and a proof-generation time of 3.7 seconds, labelled "in this tab." The investigator separately measured approximately 20 seconds for proof generation and approximately 40 seconds for the overall transaction process.

These are different observations with different measurement boundaries. They should not be combined into a single benchmark or used to claim a reproducible proving time. No controlled performance benchmark was conducted.

The explorer reported:

- Gas used: 1,506,112.
- Gas limit: 1,844,894.
- Gas utilisation: approximately 81.64%.
- Gas price: 48 Gwei.
- Displayed transaction fee: 0.072293376 USDr.
- Native transaction value: 0 USDr.

The wallet separately displayed a total fee of 88.32 RLS, comprising 76.80 RLS in gas charges and 11.52 RLS for the Rayls Foundation. These components reconcile arithmetically to 88.32 RLS. The `FeeSettled` event reported the same total and component amounts.

The explorer also showed a separate 11.52 RLS token transfer to the Foundation address. This is consistent with the Foundation fee component. The explorer's USDr-denominated transaction fee and the wallet's RLS-denominated fee display are different reported values and should not be treated as interchangeable without an independently established conversion and accounting basis.

The explorer's displayed confirmation interval is also distinct from the investigator's approximately 40-second end-to-end measurement. None of these observations constitutes a controlled latency or throughput benchmark.

## 10. Limitations and Security Assumptions

This investigation concerns one successful testnet transaction. It is not a comprehensive security audit, formal verification, cryptographic review, or production-readiness assessment.

The principal limitations are:

1. **Single-transaction scope:** One transaction cannot establish system-wide behaviour, performance, or security.
2. **Source-to-deployment correspondence:** The inspected Enygma repository revision is `a2f3930b574609e384463b1510ef6755fcc4de03`. The investigation did not establish that the deployed testnet contracts correspond exactly to this revision.
3. **Proof verification:** The source implements Groth16 proof verification. The investigation did not independently reproduce or verify the proof for this transaction.
4. **Recipient decryption:** The explorer API exposed and preserved all three encrypted-note payloads. The investigator did not demonstrate successful recipient decryption of this transaction's notes.
5. **Auditor decryption:** The source contains an auditor view-key recovery workflow, and the encrypted-note payloads are now preserved. The investigator did not obtain the corresponding authorized auditor key and registration material or demonstrate successful auditor recovery, decryption, or reconciliation for this transaction.
6. **Merkle state:** The emitted commitment and nullifier events were observed. The investigation did not independently query and verify the corresponding deployed Merkle roots, leaf positions, root history, or nullifier storage after execution.
7. **Trace interpretation:** A supplied execution-trace excerpt appeared to show calls involving address `0x97b5d78dbe06d8c8c843f87b5aa2d8587b890795`. The explorer identified that address as an EOA. A separate attempt to query its runtime bytecode using `cast` could not run because `cast` was unavailable; a Python JSON-RPC request received HTTP 403. The address and trace interpretation discrepancy therefore remains unresolved. The trace should not be treated as conclusive proof of the deployed call path.
8. **Fee implementation:** The observed `FeeSettled` event and fee amounts are documented. The investigation did not identify a matching Solidity event-emission implementation in the inspected Enygma Solidity tree, so the exact deployed fee-settlement implementation remains unresolved.
9. **Cryptographic assurance:** The presence of ML-KEM, HKDF, AES-GCM, Poseidon, and Groth16 in source code does not independently establish their correct deployment, configuration, implementation security, or resistance to all attacks.
10. **Revocation and historical disclosure:** The investigation did not establish how revocation affects previously recovered view-key material or information already decrypted by an auditor.

These limitations constrain the conclusions below. They do not negate the transaction observations or the source-code findings; they define what those findings can support.

## 11. Findings and Conclusion

The investigation observed one successful 10 RLS shielded payment on the Rayls Enygma Public Testnet. The transaction emitted one nullifier event, three commitment events, three encrypted-note events, and a fee-settlement event. The wallet's displayed fee components reconcile to 88.32 RLS, and the separate 11.52 RLS token transfer is consistent with the Foundation fee component rather than the shielded payment amount.

The inspected Enygma source revision contains:

- A Groth16 proof-verification implementation.
- Encrypted-note creation and recipient note-scanning mechanisms.
- An auditor view-key recovery and note-discovery workflow.

The public transaction evidence exposes metadata, commitments, a nullifier, ciphertext fields, and fee-related information. The investigation did not recover the plaintext note contents from the public event data. The source-level auditor workflow means that the architecture should not be described as necessarily preventing an authorized auditor from accessing shielded note information.

The investigation did not demonstrate recipient decryption or auditor decryption of this specific payment. It also did not establish deployed-bytecode correspondence, independently verify the transaction's proof, or resolve the execution-trace address discrepancy.

**Overall conclusion:** The observed transaction provides evidence that a shielded payment completed successfully on the Enygma Public Testnet and generated the expected categories of shielded-transaction events. The inspected source provides implementation evidence for proof verification, encrypted-note scanning, and auditor view-key recovery. The available evidence does not justify claims of independently verified cryptographic soundness, proven deployed-source equivalence, or demonstrated auditor access to this particular transaction.

This report is an independent, single-transaction technical investigation with explicitly stated evidence boundaries. It should not be interpreted as a comprehensive security audit or a certification of production readiness.


## Appendix A — Transaction Evidence

[Shielded Payment 01 — Observed Transaction Evidence](../evidence/transactions/shielded-payment-01.md)

## Appendix B — Source References

[Enygma Source Repository and Inspected Revision](../references/enygma-source.md)

[Source-Code Investigation Notes](../research/source-trace.md)


## Appendix C — Explorer API and Encrypted-Note Evidence

The Blockscout API returned HTTP 200 for both the transaction endpoint and the transaction logs endpoint. The complete response bodies were saved without reformatting:

- `evidence/raw/transaction-api.json`
- `evidence/raw/event-logs-api.json`

The event-log response contains 10 entries, including one Nullifier, three Commitment, three EncryptedNote, one PriceUsed, one Transfer, and one FeeSettled event.

The three EncryptedNote events expose `ciphertextI` and `ciphertextII`. Their individual lengths and SHA-256 fingerprints are documented in [EncryptedNote Event Payload Analysis](../evidence/transactions/encrypted-note-events.md).

The API response is explorer-provided JSON. It is not a raw JSON-RPC transaction receipt. A separate `eth_getTransactionReceipt` request to `https://testnet-rpc.rayls.com/` returned HTTP 403 with response body `error code: 1010`. This endpoint restriction prevented direct receipt retrieval through that RPC request; it does not indicate transaction failure.

The preserved API response and ciphertext fingerprints establish payload availability and reproducibility of the recorded evidence. They do not establish successful recipient or auditor decryption.

## Appendix D. Command and transcript preservation limitation

The original Python scripts and complete terminal transcripts for the Blockscout API capture and encrypted-note fingerprint analysis were not retained. The investigation preserves the unchanged API response bodies, recorded HTTP results, response sizes, SHA-256 hashes, and derived encrypted-note analysis. The absence of those original scripts and transcripts limits exact reproduction of the original command executions, but does not alter the preserved response data or its recorded integrity checks.
