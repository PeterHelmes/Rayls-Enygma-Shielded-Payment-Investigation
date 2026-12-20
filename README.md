# Rayls Enygma Shielded Payment Investigation

An independent technical investigation of a shielded payment executed on the Rayls Enygma Public Testnet.

## Investigation objective

Examine the observable transaction evidence and the corresponding Enygma source implementation to understand:

- Zero-knowledge proof generation and verification
- Commitments and nullifiers
- Merkle-tree insertion and membership verification
- Encrypted notes and recipient view-key mechanisms
- Auditor visibility, view-key authorization, and shielded-transaction disclosure
- Public transaction metadata and fee settlement
- Transaction execution and proof-generation performance

## Evidence boundary

This investigation examines one shielded payment on a public testnet. A successful transaction is not, by itself, proof of cryptographic soundness, anonymity, production readiness, or the security of every protocol component.

Observed facts, source-code findings, architectural descriptions, and interpretations will be clearly distinguished.

## Final report

[Read the independent technical investigation](reports/final-report.md)

## Repository structure

- `evidence/` — transaction observations, preserved explorer API responses, encrypted-note payload fingerprints, and command records
- `research/` — source-code analysis, technical notes, and auditor-visibility investigation
- `reports/` — final investigation report
- `references/` — source repositories and documentation references

## Network

Rayls Enygma Public Testnet

## Status

The single-transaction investigation report and supporting evidence have been prepared. The findings are limited to the observed testnet transaction and the inspected source revision.
