# Direct JSON-RPC receipt retrieval attempt

- Endpoint: `https://testnet-rpc.rayls.com/`
- Method: `eth_getTransactionReceipt`
- Transaction: `0xc5f279fc1cd12709205aae77a480a8268e48b9a166375ca54bb3be63ea55aacc`
- Result: HTTP 403
- Response body: `error code: 1010`

## Interpretation

The RPC endpoint refused this receipt request. This is an endpoint-access limitation, not evidence that the transaction failed.

The later successful Blockscout API retrieval is recorded separately in `06-explorer-api-capture.md`. Its response bodies are explorer API data and must not be described as raw JSON-RPC receipt data.
