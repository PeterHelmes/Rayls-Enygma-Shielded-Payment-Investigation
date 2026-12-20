# Payment Entry-Point Source Inspection

Source: EnygmaDvp.sol
Inspection date: 2026-12-19

## Command
```bash
sed -n "1265,1365p" enygma_dvp/contracts/core/contracts/EnygmaDvp.sol
```

## Actual output
```text
    //
    // Both commitments are inserted atomically into the Merkle tree.
    // Only Bob's ciphertext is published onchain. Alice stores no salt for her
    // change: enygma_retail_payments' Payment-family circuits require this
    // saltA, and she rebuilds Commitment_A with core.WithdrawChangeNote from
    // her spend key, nf0 (its Nullifier event) and amount_A, which her wallet
    // keeps (no event carries it).
    // A single Payment event is emitted for Bob's commitment (output 0).
    function payment(
        ProofReceipt memory receipt,
        uint256 vaultId,
        bytes calldata ctxt,
        bytes calldata encTxData
    ) public returns (bool) {
        // Only Payment and Payment2in receipts settle here, as in
        // channelPayment: each fee-carrying shape has its own entry point,
        // with its fee checks.
        if (!_isPaymentShape(receipt)) revert InvalidStatementSize();
        if (_coinVaults[vaultId] == address(0)) revert InvalidVaultId();

        // NEW-3 fix: ERC20 JoinSplit circuit does not constrain StMessage in-circuit.
        // Enforce here that retail payment proofs carry message == 0, preventing a
        // prover from embedding arbitrary data in the message which could confuse
        // future protocol features that interpret that slot.
        if (receipt.statement[Psl.PAYMENT_MESSAGE_OFFSET] != 0) revert InvalidPaymentMessage();

        IAbstractCoinVault vault = IAbstractCoinVault(_coinVaults[vaultId]);

        // Verify ZK proof and check nullifier/root validity.
        vault.checkReceiptConditions(receipt);
        _requireCiphertextHash(receipt, ctxt, encTxData);

        // MEDIUM-5 fix: nullify inputs BEFORE inserting outputs — same order as
        // _settleOnGroupPair. Inputs are permanently spent before outputs are
        // created, preventing any double-spend window between the two calls.
        vault.nullifyFromReceipt(receipt);

        // Insert all output commitments into the Merkle tree.
        vault.insertCommitmentsFromReceipt(receipt);

        // Emit a Payment event for Bob's output (index 0) so he can scan and claim his note.
        uint256 commitmentOut = receipt.statement[_commitmentsOutOffset(receipt)];
        emit Payment(vaultId, commitmentOut, ctxt, encTxData);

        return true;
    }

    // How many blocks after its tag's block a channel payment may still land.
    uint256 public constant CHANNEL_PAYMENT_WINDOW = 100;

    // channelPayment settles a payment over a tag channel as one authorised
    // payload p = (t, C_dest, C_chg, ctxt, nf, π) (#451). There is no
    // per-payment ML-KEM capsule: the payer chose the payee's salt and sealed
    // the note's opening in ctxt under the tag channel's key for blockNumber,
    // and the proof's StCiphertextHash binds blockNumber, tag and ctxt, so the
    // payment settles with exactly those or not at all.
    //
    // The proof is made before its block is known, so the payer tags it for
    // a block blockNumber and it settles only in blocks
    // blockNumber … blockNumber + CHANNEL_PAYMENT_WINDOW; the event carries
    // blockNumber, which the payee's per-block scan computes tags for.
    //
    // Only Payment and Payment2in receipts settle here; each fee-carrying
    // shape has its own channel form below, with its variant's fee checks.
    function channelPayment(
        ProofReceipt memory receipt,
        uint256 vaultId,
        uint256 blockNumber,
        bytes32 tag,
        bytes calldata ctxt
    ) public returns (bool) {
        if (!_isPaymentShape(receipt)) revert InvalidStatementSize();
        _settleChannelPayment(receipt, vaultId, blockNumber, tag, ctxt);
        return true;
    }

    // channelPaymentWithFee is paymentWithFee's channel form (#452): a
    // PaymentFee receipt whose fee must equal protocolFee, the caller's
    // expectation as in paymentWithFee, bound to blockNumber, tag and ctxt as
    // in channelPayment. A PaymentRelayerFee receipt settles over a channel
    // through channelPaymentWithRelayerFee.
    function channelPaymentWithFee(
        ProofReceipt memory receipt,
        uint256 vaultId,
        uint256 protocolFee,
        uint256 blockNumber,
        bytes32 tag,
        bytes calldata ctxt
    ) public returns (bool) {
        require(_paymentFeeOf(receipt) == protocolFee, "EnygmaDvp: fee mismatch");
        _settleChannelPayment(receipt, vaultId, blockNumber, tag, ctxt);
        return true;
    }

    // channelPaymentWithRelayerFee is paymentWithRelayerFee's channel form
    // (#452): a PaymentRelayerFee receipt whose fee note (output 2) must hold
    // relayerFixedFeeAmount, bound to blockNumber, tag and ctxt as in
    // channelPayment.
    function channelPaymentWithRelayerFee(
        ProofReceipt memory receipt,
        uint256 vaultId,
```

## Fee-bearing payment entry points
```bash
sed -n "1460,1605p" enygma_dvp/contracts/core/contracts/EnygmaDvp.sol
```
```text
    // PaymentRelayerFee receipt. It is not a protocol-wide fee: a sender can
    // pay a relayer any amount as output 0 of a plain payment, or pay none.
    //
    // ctxt / encTxData are Bob's note discovery data (ML-KEM capsule / AEAD ciphertext).
    function paymentWithRelayerFee(
        ProofReceipt memory receipt,
        uint256 vaultId,
        bytes calldata ctxt,
        bytes calldata encTxData
    ) public returns (bool) {
        uint256 fee = _relayerFeeOf(receipt);
        if (_coinVaults[vaultId] == address(0)) revert InvalidVaultId();
        if (receipt.statement[Psl.PAYMENT_RELAYER_FEE_MESSAGE_OFFSET] != 0) revert InvalidPaymentMessage();

        // Without this check any fee the prover claims in the proof would pass
        // verification — the circuit only proves valOut[2] == StFee, not that
        // StFee matches any protocol-configured value.
        if (fee != relayerFixedFeeAmount) revert InvalidRelayerFee();

        IAbstractCoinVault vault = IAbstractCoinVault(_coinVaults[vaultId]);

        vault.checkReceiptConditions(receipt);
        _requireCiphertextHash(receipt, ctxt, encTxData);
        vault.nullifyFromReceipt(receipt);
        vault.insertCommitmentsFromReceipt(receipt);

        uint256 commitmentBob = receipt.statement[_commitmentsOutOffset(receipt)];
        emit Payment(vaultId, commitmentBob, ctxt, encTxData);

        return true;
    }

    // paymentWithUsdrFee settles two proofs in one call: a payment (a
    // Payment or Payment2in receipt, the shapes payment() takes) against
    // `vaultId`, and its USDr fee leg, a UsdrFeeCircuit proof — a second,
    // independent relayer-fee asset with its own vault/token — against
    // `usdrVaultId`. Within the call both settle or neither does.
    //
    // Unlike paymentWithRelayerFee (fee note is a 3rd output of the SAME
    // proof, same token), USDr is a genuinely separate asset: its own ERC20,
    // its own Erc20CoinVault, its own circuit. The two proofs spend notes of
    // different vaults, so nothing either one spends ties it to the other;
    // the fee leg carries the binding instead: its StCiphertextHash must be
    // CiphertextHash.ofUsdrFeeLeg of the payment's statement and the fee
    // note's ciphertexts. A fee leg therefore settles only in the same call
    // as the payment it was proved for (here, or in channelPaymentWithUsdrFee
    // for a channel payment): not on its own through payment(),
    // paymentWithFee() or a vault's transfer, and not next to another
    // payment, where the payer would lose the fee while the payment never
    // settles. The payment carries no such binding and can still settle
    // alone, through payment() or channelPayment(), leaving the relayer
    // unpaid.
    //
    // usdrReceipt is a UsdrFee proof: output[0] is the relayer's fee note,
    // output[1] the sender's change. Its fee is checked against
    // usdrFixedFeeAmount and its token id against usdrTokenId (config
    // hygiene, see that state var's doc comment — not security-critical).
    // usdrVaultId must equal usdrFeeVaultId (set by setUsdrFeeVaultId).
    //
    // ctxt/encTxData are the main payment's Bob note-discovery data;
    // usdrCtxt/usdrEncTxData are the USDr fee note's (typically the relayer's
    // own — it built the proof and already knows its own note's contents,
    // but the data is threaded through uniformly with the main leg anyway).
    function paymentWithUsdrFee(
        ProofReceipt memory receipt,
        uint256 vaultId,
        bytes calldata ctxt,
        bytes calldata encTxData,
        ProofReceipt memory usdrReceipt,
        uint256 usdrVaultId,
        bytes calldata usdrCtxt,
        bytes calldata usdrEncTxData
    ) external returns (bool) {
        _requireUsdrFeeLeg(usdrReceipt, usdrVaultId);

        // ── main leg — identical checks/settlement to payment() ──
        if (!_isPaymentShape(receipt)) revert InvalidStatementSize();
        if (_coinVaults[vaultId] == address(0)) revert InvalidVaultId();
        if (receipt.statement[Psl.PAYMENT_MESSAGE_OFFSET] != 0) revert InvalidPaymentMessage();

        IAbstractCoinVault vault = IAbstractCoinVault(_coinVaults[vaultId]);
        vault.checkReceiptConditions(receipt);
        _requireCiphertextHash(receipt, ctxt, encTxData);
        vault.nullifyFromReceipt(receipt);
        vault.insertCommitmentsFromReceipt(receipt);

        emit Payment(vaultId, receipt.statement[_commitmentsOutOffset(receipt)], ctxt, encTxData);

        _settleUsdrFeeLeg(receipt.statement, usdrReceipt, usdrVaultId, usdrCtxt, usdrEncTxData);

        return true;
    }

    // channelPaymentWithUsdrFee is paymentWithUsdrFee's channel form (#452):
    // the main leg, a Payment or Payment2in receipt, settles as channelPayment
    // settles it, bound to blockNumber, tag and ctxt; the USDr fee leg is
    // checked and settled exactly as in paymentWithUsdrFee, bound to the
    // main leg's statement and its own ciphertexts. Within the call both
    // settle or neither does.
    function channelPaymentWithUsdrFee(
        ProofReceipt memory receipt,
        uint256 vaultId,
        uint256 blockNumber,
        bytes32 tag,
        bytes calldata ctxt,
        ProofReceipt memory usdrReceipt,
        uint256 usdrVaultId,
        bytes calldata usdrCtxt,
        bytes calldata usdrEncTxData
    ) external returns (bool) {
        _requireUsdrFeeLeg(usdrReceipt, usdrVaultId);
        if (!_isPaymentShape(receipt)) revert InvalidStatementSize();
        _settleChannelPayment(receipt, vaultId, blockNumber, tag, ctxt);
        _settleUsdrFeeLeg(receipt.statement, usdrReceipt, usdrVaultId, usdrCtxt, usdrEncTxData);
        return true;
    }

    // The USDr leg of paymentWithUsdrFee or channelPaymentWithUsdrFee, checked
    // before its main leg settles.
    function _requireUsdrFeeLeg(ProofReceipt memory usdrReceipt, uint256 usdrVaultId) internal view {
        // The USDr leg must settle in the configured USDr vault, not one the
        // caller picks — see usdrFeeVaultId.
        if (!usdrFeeVaultSet || usdrVaultId != usdrFeeVaultId) revert InvalidUsdrVault();
        // _settleUsdrFeeLeg reads it as a UsdrFee statement; any other length
        // is another circuit's receipt, refused before anything is read.
        if (usdrReceipt.statement.length != USDR_FEE_LEN) revert InvalidStatementSize();
    }

    // Settles the USDr leg _requireUsdrFeeLeg let through, after its main
    // leg, whose statement is mainStatement.
    function _settleUsdrFeeLeg(
        uint256[] memory mainStatement,
        ProofReceipt memory usdrReceipt,
        uint256 usdrVaultId,
        bytes calldata usdrCtxt,
        bytes calldata usdrEncTxData
    ) internal {
        // ── USDr leg — checked against relayerFixedFeeAmount's USDr counterpart ──
        if (usdrReceipt.numberOfOutputs != 2) revert InvalidNumberOfOutputs();
        if (_coinVaults[usdrVaultId] == address(0)) revert InvalidVaultId();
        if (usdrReceipt.statement[Psl.USDR_FEE_MESSAGE_OFFSET] != 0) revert InvalidPaymentMessage();

        if (usdrReceipt.statement[Psl.USDR_FEE_FEE_OFFSET] != usdrFixedFeeAmount) revert InvalidUsdrFee();
        if (usdrReceipt.statement[Psl.USDR_FEE_TOKEN_ID_OFFSET] != usdrTokenId) revert InvalidUsdrFee();

        IAbstractCoinVault usdrVault = IAbstractCoinVault(_coinVaults[usdrVaultId]);
```

## Fee settlement implementation
```bash
grep -nE "FeeSettled|relayerPart|treasuryPart|_settleRelayer|_relayerFeeOf" enygma_dvp/contracts/core/contracts/EnygmaDvp.sol
```
```text
708:    function _relayerFeeOf(ProofReceipt memory receipt) internal pure returns (uint256) {
1370:        if (_relayerFeeOf(receipt) != relayerFixedFeeAmount) revert InvalidRelayerFee();
1470:        uint256 fee = _relayerFeeOf(receipt);
```

## FeeSettled event emitter search
```bash
grep -RniE "event FeeSettled|emit FeeSettled" enygma_dvp/contracts --include="*.sol"
```
```text
```

## Repository-wide FeeSettled search
```bash
grep -RniE "FeeSettled|EnygmaRelay" . --include="*.sol"
```
```text
```

## Relay filenames and FeeSettled text search
```bash
find . -type f -iname "*relay*"
grep -Rni "FeeSettled" . --exclude-dir=.git
```
```text
./enygma_dvp/contracts/core/contracts/SwapRelayer.sol
./enygma_dvp/contracts/test/SwapRelayerDvpMock.sol
./enygma_dvp/test/17_v2_swaprelayer_closed_swap_test.go
./enygma_dvp/test/27_v2_relayer_partial_withdraw_test.go
./enygma_dvp/test/18_v2_swaprelayer_onchain_test.go
./enygma_dvp/test/25_v2_relayer_fee_note_store_test.go
./enygma_dvp/test/10_v2_dvp_relayer_test.go
./enygma_dvp/test/31_v2_dvp_relayer_lock_test.go
./enygma_payments/go_client/enygma_test/relay_stack_helper_test.go
./enygma_payments/go_client/enygma_test/relayer_gas_headroom_test.go
./enygma_payments/test/relayer_fee_slot_test.go
./enygma_payments/test/relayer_tier2_repro_test.go
./enygma_payments/test/relayer_handler_test.go
./enygma_payments/test/relayer_inflight_claims_test.go
./enygma_payments/test/relayer_integration_test.go
./enygma_payments/test/relayer_mocks_test.go
./enygma_payments/relayer/server/relay_gas_and_fee_test.go
./enygma_retail_payments/shield_demo/engine/relay_outcome_test.go
./enygma_retail_payments/shield_demo/engine/relayer.go
./enygma_retail_payments/gnark_circuits/templates/PaymentRelayerFeePublic.go
./enygma_retail_payments/gnark_circuits/scripts/keys/PaymentRelayerFeePublicVK.key
./enygma_retail_payments/gnark_circuits/scripts/keys/PaymentRelayerFeePublicPK.key
./enygma_retail_payments/private_tags/test/relayer_test.go
./enygma_retail_payments/private_tags/test/payment_relayer_fee_tag_test.go
./enygma_retail_payments/private_tags/test/payment_tag_relayer_test.go
./enygma_retail_payments/test/10_usdr_relayer_fee_onchain_test.go
./enygma_retail_payments/test/05_auditor_relayer_test.go
./enygma_retail_payments/test/09_payment_relayer_fee_onchain_test.go
./enygma_retail_payments/test/08_payment_relayer_fee_public_test.go
./enygma_retail_payments/test/03_relayer_payment_test.go
./enygma_retail_payments/shield_demo/engine/pending.go:177:// leg's notes, the USDr note spent and its change added. feeSettled says
./enygma_retail_payments/shield_demo/engine/pending.go:181:func (e *Engine) recordSettled(ctx context.Context, a *Actor, p *payment, receipt *ethtypes.Receipt) (change *note, feeSettled bool, err error) {
./enygma_retail_payments/shield_demo/engine/pending.go:194:		feeSettled = hasCommitmentLog(receipt.Logs, c.usdrVaultAddr, f.feeNote) && hasCommitmentLog(receipt.Logs, c.usdrVaultAddr, f.change.commitment)
./enygma_retail_payments/shield_demo/engine/pending.go:195:		if feeSettled {
./enygma_retail_payments/shield_demo/engine/pending.go:209:	return change, feeSettled, nil
./enygma_retail_payments/shield_demo/engine/relay_outcome_test.go:478:	if _, feeSettled, err := f.e.recordSettled(context.Background(), f.alice, p, mainOnly); err != nil || feeSettled {
./enygma_retail_payments/shield_demo/engine/relay_outcome_test.go:479:		t.Fatalf("main leg alone: feeSettled %v, err %v; want the fee leg unsettled", feeSettled, err)
./enygma_retail_payments/shield_demo/engine/relay_outcome_test.go:489:	if _, feeSettled, err := f.e.recordSettled(context.Background(), f.alice, p, both); err != nil || !feeSettled {
./enygma_retail_payments/shield_demo/engine/relay_outcome_test.go:490:		t.Fatalf("both legs: feeSettled %v, err %v; want the fee leg settled", feeSettled, err)
./enygma_retail_payments/shield_demo/engine/transfer.go:399:	changeNote, feeSettled, err := e.recordSettled(ctx, from, sentPay, receipt)
./enygma_retail_payments/shield_demo/engine/transfer.go:415:		case feeSettled:
```

## Shield demo relayer implementation
```bash
grep -nE "func |paymentWith|UsdrFee|RelayerFee|relay|submit|receipt|FeeSettled" enygma_retail_payments/shield_demo/engine/relayer.go
```
```text
21:// relayer is a client for the retail relayer's HTTP API.
22:type relayer struct {
26:type relayInfo struct {
27:	RelayerAddr            string `json:"relayerAddr"`
33:// relayProof is a main-token Payment or Payment2in proof as every payment
35:type relayProof struct {
41:// relayPaymentRequest is POST /relay/payment's body: the proof with its
43:type relayPaymentRequest struct {
44:	relayProof
49:// relayChannelPaymentRequest is POST /relay/channel_payment's body: the
52:type relayChannelPaymentRequest struct {
53:	relayProof
59:// relayUsdrFeeLeg is the UsdrFee leg settled with a payment.
60:type relayUsdrFeeLeg struct {
63:	UsdrPublicSignal [layout.UsdrFeeLen]string `json:"usdrPublicSignal"`
66:	// UsdrFeeSalt opens the relayer's fee note, so it can spend it.
67:	UsdrFeeSalt string `json:"usdrFeeSalt"`
70:// relayUsdrFeeRequest is POST /relay/payment_usdr_fee's body: the main
71:// Payment or Payment2in leg plus the UsdrFee leg settled with it.
72:type relayUsdrFeeRequest struct {
73:	relayPaymentRequest
74:	relayUsdrFeeLeg
77:// relayChannelUsdrFeeRequest is POST /relay/channel_payment_usdr_fee's
78:// body: a channel payment plus the UsdrFee leg settled with it.
79:type relayChannelUsdrFeeRequest struct {
80:	relayChannelPaymentRequest
81:	relayUsdrFeeLeg
84:type relayTxResponse struct {
91:// relayChannelRequest is POST /relay/channel's body: the ML-KEM capsule
93:type relayChannelRequest struct {
99:// relayChannelResponse is the opened channel's index and its transaction.
100:type relayChannelResponse struct {
102:	relayTxResponse
105:func (r *relayer) info(ctx context.Context) (*relayInfo, error) {
106:	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.baseURL+"/relay/info", nil)
112:		return nil, fmt.Errorf("GET /relay/info: %w", err)
116:		return nil, fmt.Errorf("GET /relay/info: relayer %d", resp.StatusCode)
118:	var info relayInfo
120:		return nil, fmt.Errorf("decode /relay/info: %w", err)
125:// relayRequest is a transfer's relay request: its path and body. A Payment
126:// or Payment2in proof alone goes to POST /relay/payment, or, over a tag
127:// channel (ch not nil), to POST /relay/channel_payment with its tag and
128:// sealed note; with the UsdrFee proof paying for it (fee not nil), both go
129:// to POST /relay/payment_usdr_fee, or /relay/channel_payment_usdr_fee,
131:// ciphertext: its output 0 is the relayer's own note, opened by the salt.
132:type relayRequest struct {
137:// newRelayRequest is the relay request of the proof in res, over the tag
139:func newRelayRequest(res *rpcore.PaymentResult, ch *tags.ChannelPayment, fee *usdrFeeLeg) (relayRequest, error) {
142:		return relayRequest{}, err
144:	var leg relayUsdrFeeLeg
146:		leg = relayUsdrFeeLeg{
152:			UsdrFeeSalt:      fee.feeSalt.String(),
156:		main := relayChannelPaymentRequest{relayProof: proof, BlockNumber: ch.BlockNumber,
159:			return relayRequest{"/relay/channel_payment", main}, nil
161:		return relayRequest{"/relay/channel_payment_usdr_fee", relayChannelUsdrFeeRequest{main, leg}}, nil
163:	main := relayPaymentRequest{relayProof: proof,
166:		return relayRequest{"/relay/payment", main}, nil
168:	return relayRequest{"/relay/payment_usdr_fee", relayUsdrFeeRequest{main, leg}}, nil
171:// relayPending is the relayer's 202: it sent transaction hash and gave up
173:type relayPending struct {
178:func (p *relayPending) Error() string {
182:// relay submits req and returns once the relayer reports its transaction
183:// mined. For the relayer's 202 it fails with a *relayPending naming the
186:func (r *relayer) relay(ctx context.Context, req relayRequest) (*relayTxResponse, HopDetail, error) {
187:	var out relayTxResponse
195:			return nil, ex, &relayPending{url: he.url, hash: common.HexToHash(pending.TxHash)}
204:// channel opens a tag channel through POST /relay/channel, so the relayer is
206:func (r *relayer) channel(ctx context.Context, c1, c2, bitmap []byte) (*relayChannelResponse, HopDetail, error) {
207:	req := relayChannelRequest{
212:	var out relayChannelResponse
213:	ex, err := r.post(ctx, "/relay/channel", req, &out)
220:// paymentProof is the proof part of the relay request body for a
222:func paymentProof(res *rpcore.PaymentResult) (relayProof, error) {
225:		return relayProof{}, fmt.Errorf("payment statement has %d signals, want %d or %d", len(stmt), layout.PaymentLen, layout.Payment2inLen)
227:	req := relayProof{VaultId: erc20VaultId.String(), PublicSignal: make([]string, len(stmt))}
236:// relayer turned away with 429; rateLimitRetries how often it retries.
242:// post sends body to the relayer's path and returns the http hop detail of
243:// the request that was answered. The relayer rate-limits each client (5
245:// that on an automining chain; a 429 is answered before the relayer does
247:func (r *relayer) post(ctx context.Context, path string, body, result any) (HopDetail, error) {
273:func (e *httpError) Error() string {
280:func postJSON(ctx context.Context, client *http.Client, url string, headers map[string]string, body, result any) error {
```

## Relayer server route handlers
```bash
grep -RniE "payment_usdr_fee|/relay/payment|channel_payment|FeeSettled|paymentWithUsdrFee" enygma_payments/relayer
```
```text
```

## Relayer server file inventory
```bash
find enygma_payments/relayer -maxdepth 3 -type f
```
```text
enygma_payments/relayer/contracts/enygma.go
enygma_payments/relayer/run.sh
enygma_payments/relayer/cmd/register/main.go
enygma_payments/relayer/config/config.go
enygma_payments/relayer/config/config_test.go
enygma_payments/relayer/go.mod
enygma_payments/relayer/main.go
enygma_payments/relayer/go.sum
enygma_payments/relayer/gas/gas.go
enygma_payments/relayer/gas/gas_test.go
enygma_payments/relayer/.env.example
enygma_payments/relayer/server/relay_gas_and_fee_test.go
enygma_payments/relayer/server/upstream.go
enygma_payments/relayer/server/upstream_test.go
enygma_payments/relayer/server/health_test.go
enygma_payments/relayer/server/handler.go
enygma_payments/relayer/server/server.go
enygma_payments/relayer/server/fee_slot.go
enygma_payments/relayer/server/types.go
enygma_payments/relayer/server/fee_slot_test.go
enygma_payments/relayer/server/gas_headroom.go
enygma_payments/relayer/server/helpers_test.go
```

## Relayer route registration and handler functions
```bash
grep -nE "HandleFunc|Handle\\(|func \\(|func [A-Z]|payment|channel|relay" enygma_payments/relayer/server/server.go enygma_payments/relayer/server/handler.go
```
```text
enygma_payments/relayer/server/server.go:8:	"enygma_payments/relayer/config"
enygma_payments/relayer/server/server.go:13:// maxRequestBodyBytes bounds every request body read by the relayer.
enygma_payments/relayer/server/server.go:24:// New creates the gin engine with all relayer routes attached.
enygma_payments/relayer/server/server.go:29://	GET  /relay/info      — contract + relayer addresses (public, no auth)
enygma_payments/relayer/server/server.go:30://	POST /relay/transfer  — relay Enygma.transfer() (requires Bearer token)
enygma_payments/relayer/server/server.go:31://	POST /relay/transfer_fee — relay Enygma.transferWithFee() (requires Bearer token; 402 while the relayer charges, see Config.VerifyFeeSlot)
enygma_payments/relayer/server/server.go:32:func New(cfg *config.Config) (*gin.Engine, error) {
enygma_payments/relayer/server/server.go:47:func NewWithHandler(apiKeys map[string]string, h *Handler) *gin.Engine {
enygma_payments/relayer/server/server.go:61:	r.GET("/relay/info", h.Info)
enygma_payments/relayer/server/server.go:64:	relay := r.Group("/relay", bearerAuth(apiKeys))
enygma_payments/relayer/server/server.go:66:		relay.POST("/transfer", h.RelayTransfer)
enygma_payments/relayer/server/server.go:67:		relay.POST("/transfer_fee", h.RelayTransferFee)
enygma_payments/relayer/server/handler.go:17:	"enygma_payments/layout"
enygma_payments/relayer/server/handler.go:18:	"enygma_payments/relayer/config"
enygma_payments/relayer/server/handler.go:19:	enygma "enygma_payments/relayer/contracts"
enygma_payments/relayer/server/handler.go:33:	// bankTag is the contract's optional attribution string. The relayer
enygma_payments/relayer/server/handler.go:34:	// always passes relayBankTag (empty): the tag would be public in the
enygma_payments/relayer/server/handler.go:37:	// relayer's own logs.
enygma_payments/relayer/server/handler.go:41:	// Read-only calls used to check the relayer is paid (see verifyFeeSlot).
enygma_payments/relayer/server/handler.go:60:// Fix L-05: field-order bounds. Every numeric field this relayer accepts
enygma_payments/relayer/server/handler.go:98:// report chain liveness and the relayer's on-chain balance (Fix M-09).
enygma_payments/relayer/server/handler.go:106:// Handler holds all dependencies for the relay endpoints.
enygma_payments/relayer/server/handler.go:110:	auth         *bind.TransactOpts // relayer's signing key — never leaves this process
enygma_payments/relayer/server/handler.go:121:func NewHandler(cfg *config.Config) (*Handler, error) {
enygma_payments/relayer/server/handler.go:128:	// Load the relayer's signing key.
enygma_payments/relayer/server/handler.go:131:		return nil, fmt.Errorf("parse relayer private key: %w", err)
enygma_payments/relayer/server/handler.go:181:func NewHandlerWithDeps(cfg *config.Config, contractAddr string, auth *bind.TransactOpts, client bind.DeployBackend, contract EnygmaContract) *Handler {
enygma_payments/relayer/server/handler.go:187:func (h *Handler) SetInFlight(key string, val any) { h.inFlight.Store(key, val) }
enygma_payments/relayer/server/handler.go:191:func (h *Handler) DeleteInFlight(key string) { h.inFlight.Delete(key) }
enygma_payments/relayer/server/handler.go:194:func (h *Handler) InFlight(key string) bool {
enygma_payments/relayer/server/handler.go:199:// SetTxTimeout shortens how long relay routes wait for a receipt, for tests
enygma_payments/relayer/server/handler.go:201:func SetTxTimeout(d time.Duration) (restore func()) {
enygma_payments/relayer/server/handler.go:212:// matter what — even with the chain unreachable or the relayer account
enygma_payments/relayer/server/handler.go:214:// reports what it can about actual chain liveness, the relayer's own
enygma_payments/relayer/server/handler.go:220:	RelayerBalanceWei   string `json:"relayerBalanceWei,omitempty"`
enygma_payments/relayer/server/handler.go:229:func (h *Handler) Health(c *gin.Context) {
enygma_payments/relayer/server/handler.go:267:// Info handles GET /relay/info.
enygma_payments/relayer/server/handler.go:268:func (h *Handler) Info(c *gin.Context) {
enygma_payments/relayer/server/handler.go:278:// RelayTransfer handles POST /relay/transfer.
enygma_payments/relayer/server/handler.go:281:// usdrProof, participantIds, relayBankTag). Used for confidential
enygma_payments/relayer/server/handler.go:283:// independent USDr proof paying the relayer a fee, settled atomically in
enygma_payments/relayer/server/handler.go:290:// relayer does not compute or validate it; the contract's own
enygma_payments/relayer/server/handler.go:306:func (h *Handler) RelayTransfer(c *gin.Context) {
enygma_payments/relayer/server/handler.go:377:		log.Printf("[relay] bank=%s transfer: rejected, fee slot: %v", bankID, err)
enygma_payments/relayer/server/handler.go:396:	// the same note cannot be relayed twice at once, whichever route or
enygma_payments/relayer/server/handler.go:407:	log.Printf("[relay] bank=%s transfer: submitting", bankID)
enygma_payments/relayer/server/handler.go:417:	tx, err := h.instance.Transfer(h.auth, commitments, transferProof, usdrCommitments, usdrTransferProof, kIndex, relayBankTag)
enygma_payments/relayer/server/handler.go:421:		log.Printf("[relay] bank=%s transfer: submit failed: %v", bankID, err)
enygma_payments/relayer/server/handler.go:429:	log.Printf("[relay] bank=%s transfer: submitted tx=%s, waiting for confirmation", bankID, tx.Hash().Hex())
enygma_payments/relayer/server/handler.go:435:		log.Printf("[relay] bank=%s transfer: tx=%s reverted on-chain", bankID, tx.Hash().Hex())
enygma_payments/relayer/server/handler.go:440:	log.Printf("[relay] bank=%s transfer: tx=%s mined in block %d (gas used %d)",
enygma_payments/relayer/server/handler.go:451:// RelayTransferFee handles POST /relay/transfer_fee.
enygma_payments/relayer/server/handler.go:460:// relayer nothing. So a relayer that charges for relaying
enygma_payments/relayer/server/handler.go:462:// /relay/transfer refuses a transfer that does not pay it; only a relayer
enygma_payments/relayer/server/handler.go:463:// that deliberately does not charge relays it.
enygma_payments/relayer/server/handler.go:464:func (h *Handler) RelayTransferFee(c *gin.Context) {
enygma_payments/relayer/server/handler.go:466:		log.Printf("[relay] bank=%s transfer_fee: rejected, the route does not pay the relayer", bankIDFromContext(c))
enygma_payments/relayer/server/handler.go:467:		c.JSON(http.StatusPaymentRequired, gin.H{"error": "transferWithFee does not pay the relayer, and this relayer charges for relaying: send the transfer to /relay/transfer with a USDr fee"})
enygma_payments/relayer/server/handler.go:518:	// Same main-ledger nullifier set as /relay/transfer, so the same note
enygma_payments/relayer/server/handler.go:526:	log.Printf("[relay] bank=%s transfer_fee: submitting", bankID)
enygma_payments/relayer/server/handler.go:529:	tx, err := h.instance.TransferWithFee(h.auth, commitments, feeProof, kIndex, relayBankTag)
enygma_payments/relayer/server/handler.go:533:		log.Printf("[relay] bank=%s transfer_fee: submit failed: %v", bankID, err)
enygma_payments/relayer/server/handler.go:541:	log.Printf("[relay] bank=%s transfer_fee: submitted tx=%s, waiting for confirmation", bankID, tx.Hash().Hex())
enygma_payments/relayer/server/handler.go:547:		log.Printf("[relay] bank=%s transfer_fee: tx=%s reverted on-chain", bankID, tx.Hash().Hex())
enygma_payments/relayer/server/handler.go:552:	log.Printf("[relay] bank=%s transfer_fee: tx=%s mined in block %d (gas used %d)",
enygma_payments/relayer/server/handler.go:563:// relayBankTag is the bankTag the relayer passes to Transfer and
enygma_payments/relayer/server/handler.go:565:const relayBankTag = ""
enygma_payments/relayer/server/handler.go:584:// at the relayer's cost. Two requests with the same nullifier can never both
enygma_payments/relayer/server/handler.go:606:// on chain at the relayer's cost; it gets 409 instead and can be re-proven.
enygma_payments/relayer/server/handler.go:617:func ParticipantKey(accountId int64) string {
enygma_payments/relayer/server/handler.go:622:func (h *Handler) claim(keys ...string) bool {
enygma_payments/relayer/server/handler.go:632:func (h *Handler) release(keys []string) {
enygma_payments/relayer/server/handler.go:641:// earlier, a retry would be sent again and revert on chain at the relayer's
enygma_payments/relayer/server/handler.go:643:func (h *Handler) waitMined(c *gin.Context, route, bankID string, tx *types.Transaction, keys []string) (*types.Receipt, bool) {
enygma_payments/relayer/server/handler.go:648:		log.Printf("[relay] bank=%s %s: tx=%s still pending after %s", bankID, route, tx.Hash().Hex(), txTimeout)
enygma_payments/relayer/server/handler.go:660:		log.Printf("[relay] bank=%s %s: tx=%s wait mined failed: %v", bankID, route, tx.Hash().Hex(), err)
enygma_payments/relayer/server/handler.go:670:func DedupKey(kind string, req any) (string, error) {
enygma_payments/relayer/server/handler.go:724:// relayer never signs or broadcasts that transaction — see maxParticipants'
```

## Relayer contract binding
```bash
grep -nE "func .*Transfer|func .*Fee|Transfer\\(|TransferWithFee|ABI|abi.JSON|FeeSettled" enygma_payments/relayer/contracts/enygma.go
```
```text
83:	ABI: "[{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"_epochInterval\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"_verifierChangeDelay\",\"type\":\"uint256\"}],\"stateMutability\":\"nonpayable\",\"type\":\"constructor\"},{\"inputs\":[],\"name\":\"AlreadyInitialized\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"AlreadyRegistered\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"BalanceMismatch\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"BurnExceedsModulus\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"ContractIsPaused\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"DepositCommitmentMismatch\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"DepositValueMismatch\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"FeeExceedsModulus\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"FingerprintNotConfirmed\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidAccountId\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidBlockNumber\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidCommitmentPoint\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidDomain\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidFee\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidFeeAmount\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidFeeRecipient\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidFingerprintParty\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidParticipantCount\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidProof\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidPublicInputs\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidPublicKey\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"InvalidViewKeyLength\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"NewOwnerIsZeroAddress\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"NotInitialized\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"NotOwner\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"NotPendingOwner\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"NotRegistered\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"NullifierAlreadyUsed\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"ParticipantIdsLengthMismatch\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"ParticipantIdsNotSorted\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"ReentrancyGuardReentrantCall\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"TooManyDeposits\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"UnregisteredParticipant\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"UsdrBindingMismatch\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"VerifierHasNoCode\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"VerifierNotFound\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"ZeroAddress\",\"type\":\"error\"},{\"inputs\":[],\"name\":\"ZkDvpOperationFailed\",\"type\":\"error\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"address\",\"name\":\"addedBank\",\"type\":\"address\"},{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"accountId\",\"type\":\"uint256\"}],\"name\":\"AccountRegistered\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"bankIndex\",\"type\":\"uint256\"},{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"burnValue\",\"type\":\"uint256\"}],\"name\":\"BurnSuccessful\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"uint256\",\"name\":\"commitment\",\"type\":\"uint256\"}],\"name\":\"Commitment\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"fee\",\"type\":\"uint256\"}],\"name\":\"FeeBurned\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"uint256\",\"name\":\"partyA\",\"type\":\"uint256\"},{\"indexed\":true,\"internalType\":\"uint256\",\"name\":\"partyB\",\"type\":\"uint256\"},{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"fingerprint\",\"type\":\"uint256\"}],\"name\":\"FingerprintConfirmed\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"uint256\",\"name\":\"fromId\",\"type\":\"uint256\"},{\"indexed\":true,\"internalType\":\"uint256\",\"name\":\"toId\",\"type\":\"uint256\"},{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"fingerprint\",\"type\":\"uint256\"}],\"name\":\"FingerprintPending\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"address\",\"name\":\"previousOwner\",\"type\":\"address\"},{\"indexed\":true,\"internalType\":\"address\",\"name\":\"newOwner\",\"type\":\"address\"}],\"name\":\"OwnershipTransferStarted\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"address\",\"name\":\"previousOwner\",\"type\":\"address\"},{\"indexed\":true,\"internalType\":\"address\",\"name\":\"newOwner\",\"type\":\"address\"}],\"name\":\"OwnershipTransferred\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":false,\"internalType\":\"address\",\"name\":\"account\",\"type\":\"address\"}],\"name\":\"Paused\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"previousFee\",\"type\":\"uint256\"},{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"newFee\",\"type\":\"uint256\"}],\"name\":\"ProtocolFeeUpdated\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"address\",\"name\":\"submitter\",\"type\":\"address\"},{\"indexed\":false,\"internalType\":\"string\",\"name\":\"bankTag\",\"type\":\"string\"}],\"name\":\"RelayAttribution\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"uint256\",\"name\":\"lastblockNum\",\"type\":\"uint256\"},{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"amount\",\"type\":\"uint256\"},{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"to\",\"type\":\"uint256\"}],\"name\":\"SupplyMinted\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"maxBankCount\",\"type\":\"uint256\"}],\"name\":\"TokenInitialized\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"address\",\"name\":\"senderAddress\",\"type\":\"address\"}],\"name\":\"TransactionSuccessful\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":false,\"internalType\":\"address\",\"name\":\"account\",\"type\":\"address\"}],\"name\":\"Unpaused\",\"type\":\"event\"},{\"anonymous\":false,\"inputs\":[{\"indexed\":true,\"internalType\":\"address\",\"name\":\"verifierAddress\",\"type\":\"address\"},{\"indexed\":false,\"internalType\":\"uint256\",\"name\":\"totalRegisteredVerifiers\",\"type\":\"uint256\"}],\"name\":\"VerifierRegistered\",\"type\":\"event\"},{\"inputs\":[],\"name\":\"DepositVerifierAddress\",\"outputs\":[{\"internalType\":\"address\",\"name\":\"\",\"type\":\"address\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"GetBlckHash\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"Name\",\"outputs\":[{\"internalType\":\"string\",\"name\":\"\",\"type\":\"string\"}],\"stateMutability\":\"pure\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"Symbol\",\"outputs\":[{\"internalType\":\"string\",\"name\":\"\",\"type\":\"string\"}],\"stateMutability\":\"pure\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"TotalRegisteredBanks\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"TotalSupply\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"VerifierAddress\",\"outputs\":[{\"internalType\":\"address\",\"name\":\"\",\"type\":\"address\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"WithdrawVerifierAddress\",\"outputs\":[{\"internalType\":\"address\",\"name\":\"\",\"type\":\"address\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"ZkdvpAddress\",\"outputs\":[{\"internalType\":\"address\",\"name\":\"\",\"type\":\"address\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"acceptOwnership\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"verifier\",\"type\":\"address\"}],\"name\":\"addBurnVerifier\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"verifier\",\"type\":\"address\"}],\"name\":\"addDepositVerifier\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"verifier\",\"type\":\"address\"}],\"name\":\"addFeeVerifier\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"p1x\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"p1y\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"p2x\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"p2y\",\"type\":\"uint256\"}],\"name\":\"addPedComm\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"verifier\",\"type\":\"address\"}],\"name\":\"addUsdrVerifier\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"verifier\",\"type\":\"address\"}],\"name\":\"addVerifier\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"verifier\",\"type\":\"address\"},{\"internalType\":\"uint256\",\"name\":\"splitCount\",\"type\":\"uint256\"}],\"name\":\"addWithdrawVerifier\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"zkDvp\",\"type\":\"address\"}],\"name\":\"addZkDvp\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"\",\"type\":\"address\"}],\"name\":\"addressToAccountId\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"balanceCommitments\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"c1\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"c2\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"accountId\",\"type\":\"uint256\"},{\"components\":[{\"internalType\":\"uint256[8]\",\"name\":\"proof\",\"type\":\"uint256[8]\"},{\"internalType\":\"uint256[9]\",\"name\":\"public_signal\",\"type\":\"uint256[9]\"}],\"internalType\":\"structIEnygma.BurnProof\",\"name\":\"proof\",\"type\":\"tuple\"}],\"name\":\"burn\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"check\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"checkUsdr\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"confirmedFingerprint\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"components\":[{\"internalType\":\"uint256\",\"name\":\"c1\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"c2\",\"type\":\"uint256\"}],\"internalType\":\"struct IEnygma.Point[]\",\"name\":\"commitmentDeltas\",\"type\":\"tuple[]\"},{\"components\":[{\"internalType\":\"uint256[8]\",\"name\":\"proof\",\"type\":\"uint256[8]\"},{\"internalType\":\"uint256[82]\",\"name\":\"public_signal\",\"type\":\"uint256[82]\"}],\"internalType\":\"struct IEnygma.DepositProof\",\"name\":\"proof\",\"type\":\"tuple\"},{\"internalType\":\"uint256[]\",\"name\":\"participantIds\",\"type\":\"uint256[]\"}],\"name\":\"deposit\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"value\",\"type\":\"uint256\"}],\"name\":\"derivePk\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"x\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"y\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"randomness\",\"type\":\"uint256\"}],\"name\":\"derivePkH\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"x\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"y\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"epochInterval\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"fingerprintConfirmed\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"accountId\",\"type\":\"uint256\"}],\"name\":\"getBalance\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"x\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"y\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"count\",\"type\":\"uint256\"}],\"name\":\"getPublicValues\",\"outputs\":[{\"components\":[{\"internalType\":\"uint256\",\"name\":\"c1\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"c2\",\"type\":\"uint256\"}],\"internalType\":\"structIEnygma.Point[]\",\"name\":\"balances\",\"type\":\"tuple[]\"},{\"internalType\":\"uint256[]\",\"name\":\"keys\",\"type\":\"uint256[]\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"accountId\",\"type\":\"uint256\"}],\"name\":\"getUsdrBalance\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"x\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"y\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"count\",\"type\":\"uint256\"}],\"name\":\"getUsdrPublicValues\",\"outputs\":[{\"components\":[{\"internalType\":\"uint256\",\"name\":\"c1\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"c2\",\"type\":\"uint256\"}],\"internalType\":\"structIEnygma.Point[]\",\"name\":\"balances\",\"type\":\"tuple[]\"},{\"internalType\":\"uint256[]\",\"name\":\"keys\",\"type\":\"uint256[]\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"initialize\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"accountId\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"initialUsdrCommitX\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"initialUsdrCommitY\",\"type\":\"uint256\"}],\"name\":\"initializeUsdrBalance\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"lastBlockNum\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"amount\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"recipientId\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"mintCommitX\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"mintCommitY\",\"type\":\"uint256\"}],\"name\":\"mintSupply\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"amount\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"recipientId\",\"type\":\"uint256\"}],\"name\":\"mintUsdrSupply\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"owner\",\"outputs\":[{\"internalType\":\"address\",\"name\":\"\",\"type\":\"address\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"pause\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"paused\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"value\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"randomness\",\"type\":\"uint256\"}],\"name\":\"pedCom\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"pendingFingerprint\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"pendingFingerprintSet\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"pendingOwner\",\"outputs\":[{\"internalType\":\"address\",\"name\":\"\",\"type\":\"address\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"protocolFee\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"publicKeys\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"addr\",\"type\":\"address\"},{\"internalType\":\"uint256\",\"name\":\"accountId\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"publicKey\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"initialCommitX\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"initialCommitY\",\"type\":\"uint256\"},{\"internalType\":\"bytes\",\"name\":\"viewKey\",\"type\":\"bytes\"}],\"name\":\"registerAccount\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"otherPartyId\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"fingerprint\",\"type\":\"uint256\"}],\"name\":\"registerFingerprint\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"newFee\",\"type\":\"uint256\"}],\"name\":\"setProtocolFee\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"amount\",\"type\":\"uint256\"}],\"name\":\"setUsdrFixedFee\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"totalSupplyAmount\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"totalSupplyX\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"totalSupplyY\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"components\":[{\"internalType\":\"uint256\",\"name\":\"c1\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"c2\",\"type\":\"uint256\"}],\"internalType\":\"structIEnygma.Point[]\",\"name\":\"commitmentDeltas\",\"type\":\"tuple[]\"},{\"components\":[{\"internalType\":\"uint256[8]\",\"name\":\"proof\",\"type\":\"uint256[8]\"},{\"internalType\":\"uint256[81]\",\"name\":\"public_signal\",\"type\":\"uint256[81]\"}],\"internalType\":\"structIEnygma.Proof\",\"name\":\"proof\",\"type\":\"tuple\"},{\"components\":[{\"internalType\":\"uint256\",\"name\":\"c1\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"c2\",\"type\":\"uint256\"}],\"internalType\":\"structIEnygma.Point[]\",\"name\":\"usdrCommitmentDeltas\",\"type\":\"tuple[]\"},{\"components\":[{\"internalType\":\"uint256[8]\",\"name\":\"proof\",\"type\":\"uint256[8]\"},{\"internalType\":\"uint256[83]\",\"name\":\"public_signal\",\"type\":\"uint256[83]\"}],\"internalType\":\"structIEnygma.UsdrProof\",\"name\":\"usdrProof\",\"type\":\"tuple\"},{\"internalType\":\"uint256[]\",\"name\":\"participantIds\",\"type\":\"uint256[]\"},{\"internalType\":\"string\",\"name\":\"bankTag\",\"type\":\"string\"}],\"name\":\"transfer\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"address\",\"name\":\"newOwner\",\"type\":\"address\"}],\"name\":\"transferOwnership\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"components\":[{\"internalType\":\"uint256\",\"name\":\"c1\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"c2\",\"type\":\"uint256\"}],\"internalType\":\"structIEnygma.Point[]\",\"name\":\"commitmentDeltas\",\"type\":\"tuple[]\"},{\"components\":[{\"internalType\":\"uint256[8]\",\"name\":\"proof\",\"type\":\"uint256[8]\"},{\"internalType\":\"uint256[85]\",\"name\":\"public_signal\",\"type\":\"uint256[85]\"}],\"internalType\":\"structIEnygma.FeeProof\",\"name\":\"proof\",\"type\":\"tuple\"},{\"internalType\":\"uint256[]\",\"name\":\"participantIds\",\"type\":\"uint256[]\"},{\"internalType\":\"string\",\"name\":\"bankTag\",\"type\":\"string\"}],\"name\":\"transferWithFee\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"unpause\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"usdrBalanceCommitments\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"c1\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"c2\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"usdrFixedFeeAmount\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"usdrInitialized\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"usdrTotalSupplyAmount\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"usdrTotalSupplyX\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"usdrTotalSupplyY\",\"outputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"viewKeys\",\"outputs\":[{\"internalType\":\"bytes\",\"name\":\"\",\"type\":\"bytes\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"components\":[{\"internalType\":\"uint256\",\"name\":\"c1\",\"type\":\"uint256\"},{\"internalType\":\"uint256\",\"name\":\"c2\",\"type\":\"uint256\"}],\"internalType\":\"structIEnygma.Point[]\",\"name\":\"commitmentDeltas\",\"type\":\"tuple[]\"},{\"components\":[{\"internalType\":\"uint256[8]\",\"name\":\"proof\",\"type\":\"uint256[8]\"},{\"internalType\":\"uint256[92]\",\"name\":\"public_signal\",\"type\":\"uint256[92]\"}],\"internalType\":\"structIEnygma.WithdrawProof\",\"name\":\"proof\",\"type\":\"tuple\"},{\"components\":[{\"internalType\":\"uint256\",\"name\":\"amount\",\"type\":\"uint256\"},{\"internalType\":\"address\",\"name\":\"erc20Adress\",\"type\":\"address\"},{\"internalType\":\"uint256\",\"name\":\"publicKey\",\"type\":\"uint256\"}],\"internalType\":\"structIEnygma.DepositParams[]\",\"name\":\"depositParams\",\"type\":\"tuple[]\"},{\"internalType\":\"uint256[]\",\"name\":\"participantIds\",\"type\":\"uint256[]\"}],\"name\":\"withdraw\",\"outputs\":[{\"internalType\":\"bool\",\"name\":\"\",\"type\":\"bool\"},{\"internalType\":\"uint256[]\",\"name\":\"\",\"type\":\"uint256[]\"}],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[],\"name\":\"VerifierRuntimeMismatch\",\"type\":\"error\"},{\"inputs\":[{\"internalType\":\"enumEnygma.VerifierKind\",\"name\":\"kind\",\"type\":\"uint8\"},{\"internalType\":\"uint256\",\"name\":\"splitCount\",\"type\":\"uint256\"},{\"internalType\":\"bytes32\",\"name\":\"runtimeHash\",\"type\":\"bytes32\"}],\"name\":\"approveVerifierRuntime\",\"outputs\":[],\"stateMutability\":\"nonpayable\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"enumEnygma.VerifierKind\",\"name\":\"\",\"type\":\"uint8\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"approvedVerifierRuntimeHash\",\"outputs\":[{\"internalType\":\"bytes32\",\"name\":\"\",\"type\":\"bytes32\"}],\"stateMutability\":\"view\",\"type\":\"function\"},{\"inputs\":[{\"internalType\":\"enumEnygma.VerifierKind\",\"name\":\"\",\"type\":\"uint8\"},{\"internalType\":\"uint256\",\"name\":\"\",\"type\":\"uint256\"}],\"name\":\"pendingVerifierChange\",\"outputs\":[{\"internalType\":\"address\",\"name\":\"target\",\"type\":\"address\"},{\"internalType\":\"uint256\",\"name\":\"readyAt\",\"type\":\"uint256\"},{\"internalType\":\"bytes32\",\"name\":\"runtimeHash\",\"type\":\"bytes32\"}],\"stateMutability\":\"view\",\"type\":\"function\"}]",
86:// EnygmaABI is the input ABI used to generate the binding from.
87:// Deprecated: Use EnygmaMetaData.ABI instead.
88:var EnygmaABI = EnygmaMetaData.ABI
204:func (_Enygma *EnygmaRaw) Transfer(opts *bind.TransactOpts) (*types.Transaction, error) {
205:	return _Enygma.Contract.EnygmaTransactor.contract.Transfer(opts)
223:func (_Enygma *EnygmaTransactorRaw) Transfer(opts *bind.TransactOpts) (*types.Transaction, error) {
224:	return _Enygma.Contract.contract.Transfer(opts)
1346:func (_Enygma *EnygmaCaller) ProtocolFee(opts *bind.CallOpts) (*big.Int, error) {
1363:func (_Enygma *EnygmaSession) ProtocolFee() (*big.Int, error) {
1370:func (_Enygma *EnygmaCallerSession) ProtocolFee() (*big.Int, error) {
1546:func (_Enygma *EnygmaCaller) UsdrFixedFeeAmount(opts *bind.CallOpts) (*big.Int, error) {
1563:func (_Enygma *EnygmaSession) UsdrFixedFeeAmount() (*big.Int, error) {
1570:func (_Enygma *EnygmaCallerSession) UsdrFixedFeeAmount() (*big.Int, error) {
1795:func (_Enygma *EnygmaTransactor) AddFeeVerifier(opts *bind.TransactOpts, verifier common.Address) (*types.Transaction, error) {
1802:func (_Enygma *EnygmaSession) AddFeeVerifier(verifier common.Address) (*types.Transaction, error) {
1809:func (_Enygma *EnygmaTransactorSession) AddFeeVerifier(verifier common.Address) (*types.Transaction, error) {
2110:func (_Enygma *EnygmaTransactor) SetProtocolFee(opts *bind.TransactOpts, newFee *big.Int) (*types.Transaction, error) {
2117:func (_Enygma *EnygmaSession) SetProtocolFee(newFee *big.Int) (*types.Transaction, error) {
2124:func (_Enygma *EnygmaTransactorSession) SetProtocolFee(newFee *big.Int) (*types.Transaction, error) {
2131:func (_Enygma *EnygmaTransactor) SetUsdrFixedFee(opts *bind.TransactOpts, amount *big.Int) (*types.Transaction, error) {
2138:func (_Enygma *EnygmaSession) SetUsdrFixedFee(amount *big.Int) (*types.Transaction, error) {
2145:func (_Enygma *EnygmaTransactorSession) SetUsdrFixedFee(amount *big.Int) (*types.Transaction, error) {
2152:func (_Enygma *EnygmaTransactor) Transfer(opts *bind.TransactOpts, commitmentDeltas []IEnygmaPoint, proof IEnygmaProof, usdrCommitmentDeltas []IEnygmaPoint, usdrProof IEnygmaUsdrProof, participantIds []*big.Int, bankTag string) (*types.Transaction, error) {
2159:func (_Enygma *EnygmaSession) Transfer(commitmentDeltas []IEnygmaPoint, proof IEnygmaProof, usdrCommitmentDeltas []IEnygmaPoint, usdrProof IEnygmaUsdrProof, participantIds []*big.Int, bankTag string) (*types.Transaction, error) {
2160:	return _Enygma.Contract.Transfer(&_Enygma.TransactOpts, commitmentDeltas, proof, usdrCommitmentDeltas, usdrProof, participantIds, bankTag)
2166:func (_Enygma *EnygmaTransactorSession) Transfer(commitmentDeltas []IEnygmaPoint, proof IEnygmaProof, usdrCommitmentDeltas []IEnygmaPoint, usdrProof IEnygmaUsdrProof, participantIds []*big.Int, bankTag string) (*types.Transaction, error) {
2167:	return _Enygma.Contract.Transfer(&_Enygma.TransactOpts, commitmentDeltas, proof, usdrCommitmentDeltas, usdrProof, participantIds, bankTag)
2173:func (_Enygma *EnygmaTransactor) TransferOwnership(opts *bind.TransactOpts, newOwner common.Address) (*types.Transaction, error) {
2180:func (_Enygma *EnygmaSession) TransferOwnership(newOwner common.Address) (*types.Transaction, error) {
2187:func (_Enygma *EnygmaTransactorSession) TransferOwnership(newOwner common.Address) (*types.Transaction, error) {
2191:// TransferWithFee is a paid mutator transaction binding the contract method 0x795825a7.
2194:func (_Enygma *EnygmaTransactor) TransferWithFee(opts *bind.TransactOpts, commitmentDeltas []IEnygmaPoint, proof IEnygmaFeeProof, participantIds []*big.Int, bankTag string) (*types.Transaction, error) {
2198:// TransferWithFee is a paid mutator transaction binding the contract method 0x795825a7.
2201:func (_Enygma *EnygmaSession) TransferWithFee(commitmentDeltas []IEnygmaPoint, proof IEnygmaFeeProof, participantIds []*big.Int, bankTag string) (*types.Transaction, error) {
2202:	return _Enygma.Contract.TransferWithFee(&_Enygma.TransactOpts, commitmentDeltas, proof, participantIds, bankTag)
2205:// TransferWithFee is a paid mutator transaction binding the contract method 0x795825a7.
2208:func (_Enygma *EnygmaTransactorSession) TransferWithFee(commitmentDeltas []IEnygmaPoint, proof IEnygmaFeeProof, participantIds []*big.Int, bankTag string) (*types.Transaction, error) {
2209:	return _Enygma.Contract.TransferWithFee(&_Enygma.TransactOpts, commitmentDeltas, proof, participantIds, bankTag)
2694:func (it *EnygmaFeeBurnedIterator) Next() bool {
2734:func (it *EnygmaFeeBurnedIterator) Error() error {
2740:func (it *EnygmaFeeBurnedIterator) Close() error {
2754:func (_Enygma *EnygmaFilterer) FilterFeeBurned(opts *bind.FilterOpts) (*EnygmaFeeBurnedIterator, error) {
2766:func (_Enygma *EnygmaFilterer) WatchFeeBurned(opts *bind.WatchOpts, sink chan<- *EnygmaFeeBurned) (event.Subscription, error) {
2803:func (_Enygma *EnygmaFilterer) ParseFeeBurned(log types.Log) (*EnygmaFeeBurned, error) {
3136:func (it *EnygmaOwnershipTransferStartedIterator) Next() bool {
3176:func (it *EnygmaOwnershipTransferStartedIterator) Error() error {
3182:func (it *EnygmaOwnershipTransferStartedIterator) Close() error {
3197:func (_Enygma *EnygmaFilterer) FilterOwnershipTransferStarted(opts *bind.FilterOpts, previousOwner []common.Address, newOwner []common.Address) (*EnygmaOwnershipTransferStartedIterator, error) {
3218:func (_Enygma *EnygmaFilterer) WatchOwnershipTransferStarted(opts *bind.WatchOpts, sink chan<- *EnygmaOwnershipTransferStarted, previousOwner []common.Address, newOwner []common.Address) (event.Subscription, error) {
3264:func (_Enygma *EnygmaFilterer) ParseOwnershipTransferStarted(log types.Log) (*EnygmaOwnershipTransferStarted, error) {
3289:func (it *EnygmaOwnershipTransferredIterator) Next() bool {
3329:func (it *EnygmaOwnershipTransferredIterator) Error() error {
3335:func (it *EnygmaOwnershipTransferredIterator) Close() error {
3350:func (_Enygma *EnygmaFilterer) FilterOwnershipTransferred(opts *bind.FilterOpts, previousOwner []common.Address, newOwner []common.Address) (*EnygmaOwnershipTransferredIterator, error) {
3371:func (_Enygma *EnygmaFilterer) WatchOwnershipTransferred(opts *bind.WatchOpts, sink chan<- *EnygmaOwnershipTransferred, previousOwner []common.Address, newOwner []common.Address) (event.Subscription, error) {
3417:func (_Enygma *EnygmaFilterer) ParseOwnershipTransferred(log types.Log) (*EnygmaOwnershipTransferred, error) {
3576:func (it *EnygmaProtocolFeeUpdatedIterator) Next() bool {
3616:func (it *EnygmaProtocolFeeUpdatedIterator) Error() error {
3622:func (it *EnygmaProtocolFeeUpdatedIterator) Close() error {
3637:func (_Enygma *EnygmaFilterer) FilterProtocolFeeUpdated(opts *bind.FilterOpts) (*EnygmaProtocolFeeUpdatedIterator, error) {
3649:func (_Enygma *EnygmaFilterer) WatchProtocolFeeUpdated(opts *bind.WatchOpts, sink chan<- *EnygmaProtocolFeeUpdated) (event.Subscription, error) {
3686:func (_Enygma *EnygmaFilterer) ParseProtocolFeeUpdated(log types.Log) (*EnygmaProtocolFeeUpdated, error) {
```
318:      "name": "Commitment",
349:      "name": "EncryptedNote",
405:      "name": "Nullifier",
2521:      "name": "transfer",
2625:      "name": "transferV2",


### Erc20CoinVault transfer ABI inspection

Command: Python JSON extraction of transfer and transferV2 function entries.

Output:
{
  "inputs": [
    {
      "components": [
        {
          "components": [
            {
              "components": [
                {
                  "internalType": "uint256",
                  "name": "x",
                  "type": "uint256"
                },
                {
                  "internalType": "uint256",
                  "name": "y",
                  "type": "uint256"
                }
              ],
              "internalType": "struct IEnygmaDvp.G1Point",
              "name": "a",
              "type": "tuple"
            },
            {
              "components": [
                {
                  "internalType": "uint256[2]",
                  "name": "x",
                  "type": "uint256[2]"
                },
                {
                  "internalType": "uint256[2]",
                  "name": "y",
                  "type": "uint256[2]"
                }
              ],
              "internalType": "struct IEnygmaDvp.G2Point",
              "name": "b",
              "type": "tuple"
            },
            {
              "components": [
                {
                  "internalType": "uint256",
                  "name": "x",
                  "type": "uint256"
                },
                {
                  "internalType": "uint256",
                  "name": "y",
                  "type": "uint256"
                }
              ],
              "internalType": "struct IEnygmaDvp.G1Point",
              "name": "c",
              "type": "tuple"
            }
          ],
          "internalType": "struct IEnygmaDvp.SnarkProof",
          "name": "proof",
          "type": "tuple"
        },
        {
          "internalType": "uint256[]",
          "name": "statement",
          "type": "uint256[]"
        },
        {
          "internalType": "uint256",
          "name": "numberOfInputs",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "numberOfOutputs",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.ProofReceipt",
      "name": "receipt",
      "type": "tuple"
    }
  ],
  "name": "transfer",
  "outputs": [
    {
      "internalType": "bool",
      "name": "",
      "type": "bool"
    }
  ],
  "stateMutability": "nonpayable",
  "type": "function"
}
{
  "inputs": [
    {
      "components": [
        {
          "components": [
            {
              "components": [
                {
                  "internalType": "uint256",
                  "name": "x",
                  "type": "uint256"
                },
                {
                  "internalType": "uint256",
                  "name": "y",
                  "type": "uint256"
                }
              ],
              "internalType": "struct IEnygmaDvp.G1Point",
              "name": "a",
              "type": "tuple"
            },
            {
              "components": [
                {
                  "internalType": "uint256[2]",
                  "name": "x",
                  "type": "uint256[2]"
                },
                {
                  "internalType": "uint256[2]",
                  "name": "y",
                  "type": "uint256[2]"
                }
              ],
              "internalType": "struct IEnygmaDvp.G2Point",
              "name": "b",
              "type": "tuple"
            },
            {
              "components": [
                {
                  "internalType": "uint256",
                  "name": "x",
                  "type": "uint256"
                },
                {
                  "internalType": "uint256",
                  "name": "y",
                  "type": "uint256"
                }
              ],
              "internalType": "struct IEnygmaDvp.G1Point",
              "name": "c",
              "type": "tuple"
            }
          ],
          "internalType": "struct IEnygmaDvp.SnarkProof",
          "name": "proof",
          "type": "tuple"
        },
        {
          "internalType": "uint256[]",
          "name": "statement",
          "type": "uint256[]"
        },
        {
          "internalType": "uint256",
          "name": "numberOfInputs",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "numberOfOutputs",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.ProofReceipt",
      "name": "receipt",
      "type": "tuple"
    },
    {
      "internalType": "bytes[]",
      "name": "ciphertextI",
      "type": "bytes[]"
    },
    {
      "internalType": "bytes[]",
      "name": "ciphertextII",
      "type": "bytes[]"
    }
  ],
  "name": "transferV2",
  "outputs": [
    {
      "internalType": "bool",
      "name": "",
      "type": "bool"
    }
  ],
  "stateMutability": "nonpayable",
  "type": "function"
}

## Failed selector-search attempt
Command: cd /tmp/rayls-enygma-source && selector search
Actual result: bash: cd: /tmp/rayls-enygma-source: No such file or directory
Reason: temporary source checkout unavailable after Codespaces restart.

Cloning into '/tmp/rayls-enygma-source'...
Filtering content:  13% (3/22)
Filtering content:  18% (4/22)
Filtering content:  22% (5/22)
Filtering content:  27% (6/22)
Filtering content:  31% (7/22)
Filtering content:  36% (8/22)
Filtering content:  40% (9/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  45% (10/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  50% (11/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  54% (12/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  59% (13/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  63% (14/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  68% (15/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  72% (16/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  77% (17/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  81% (18/22), 6.50 MiB | 9.50 MiB/s
Filtering content:  86% (19/22), 21.40 MiB | 13.06 MiB/s
Filtering content:  90% (20/22), 21.40 MiB | 13.06 MiB/s
Filtering content:  95% (21/22), 21.40 MiB | 13.06 MiB/s
Filtering content: 100% (22/22), 66.06 MiB | 31.52 MiB/s
Filtering content: 100% (22/22), 80.20 MiB | 26.48 MiB/s, done.
Note: switching to 'a2f3930b574609e384463b1510ef6755fcc4de03'.

You are in 'detached HEAD' state. You can look around, make experimental
changes and commit them, and you can discard any commits you make in this
state without impacting any branches by switching back to a branch.

If you want to create a new branch to retain commits you create, you may
do so (now or later) by using -c with the switch command. Example:

  git switch -c <new-branch-name>

Or undo this operation with:

  git switch -

Turn off this advice by setting config variable advice.detachedHead to false

HEAD is now at a2f3930b Bundle ceremony, relayer, and demo security fixes (#599)
a2f3930b574609e384463b1510ef6755fcc4de03
add	tuple,tuple	tuple
negate	tuple	tuple
pairing	tuple,tuple,tuple,tuple,tuple,tuple,tuple,tuple	bool
scalarMul	tuple,uint256	tuple
verify	tuple,tuple,uint256[]	bool
{
  "name": "add",
  "inputs": [
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "p1",
      "type": "tuple"
    },
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "p2",
      "type": "tuple"
    }
  ],
  "outputs": [
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "",
      "type": "tuple"
    }
  ]
}
{
  "name": "negate",
  "inputs": [
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "p",
      "type": "tuple"
    }
  ],
  "outputs": [
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "",
      "type": "tuple"
    }
  ]
}
{
  "name": "pairing",
  "inputs": [
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "_a1",
      "type": "tuple"
    },
    {
      "components": [
        {
          "internalType": "uint256[2]",
          "name": "x",
          "type": "uint256[2]"
        },
        {
          "internalType": "uint256[2]",
          "name": "y",
          "type": "uint256[2]"
        }
      ],
      "internalType": "struct IEnygmaDvp.G2Point",
      "name": "_a2",
      "type": "tuple"
    },
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "_b1",
      "type": "tuple"
    },
    {
      "components": [
        {
          "internalType": "uint256[2]",
          "name": "x",
          "type": "uint256[2]"
        },
        {
          "internalType": "uint256[2]",
          "name": "y",
          "type": "uint256[2]"
        }
      ],
      "internalType": "struct IEnygmaDvp.G2Point",
      "name": "_b2",
      "type": "tuple"
    },
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "_c1",
      "type": "tuple"
    },
    {
      "components": [
        {
          "internalType": "uint256[2]",
          "name": "x",
          "type": "uint256[2]"
        },
        {
          "internalType": "uint256[2]",
          "name": "y",
          "type": "uint256[2]"
        }
      ],
      "internalType": "struct IEnygmaDvp.G2Point",
      "name": "_c2",
      "type": "tuple"
    },
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "_d1",
      "type": "tuple"
    },
    {
      "components": [
        {
          "internalType": "uint256[2]",
          "name": "x",
          "type": "uint256[2]"
        },
        {
          "internalType": "uint256[2]",
          "name": "y",
          "type": "uint256[2]"
        }
      ],
      "internalType": "struct IEnygmaDvp.G2Point",
      "name": "_d2",
      "type": "tuple"
    }
  ],
  "outputs": [
    {
      "internalType": "bool",
      "name": "",
      "type": "bool"
    }
  ]
}
{
  "name": "scalarMul",
  "inputs": [
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "p",
      "type": "tuple"
    },
    {
      "internalType": "uint256",
      "name": "s",
      "type": "uint256"
    }
  ],
  "outputs": [
    {
      "components": [
        {
          "internalType": "uint256",
          "name": "x",
          "type": "uint256"
        },
        {
          "internalType": "uint256",
          "name": "y",
          "type": "uint256"
        }
      ],
      "internalType": "struct IEnygmaDvp.G1Point",
      "name": "r",
      "type": "tuple"
    }
  ]
}
{
  "name": "verify",
  "inputs": [
    {
      "components": [
        {
          "components": [
            {
              "internalType": "uint256",
              "name": "x",
              "type": "uint256"
            },
            {
              "internalType": "uint256",
              "name": "y",
              "type": "uint256"
            }
          ],
          "internalType": "struct IEnygmaDvp.G1Point",
          "name": "alpha1",
          "type": "tuple"
        },
        {
          "components": [
            {
              "internalType": "uint256[2]",
              "name": "x",
              "type": "uint256[2]"
            },
            {
              "internalType": "uint256[2]",
              "name": "y",
              "type": "uint256[2]"
            }
          ],
          "internalType": "struct IEnygmaDvp.G2Point",
          "name": "beta2",
          "type": "tuple"
        },
        {
          "components": [
            {
              "internalType": "uint256[2]",
              "name": "x",
              "type": "uint256[2]"
            },
            {
              "internalType": "uint256[2]",
              "name": "y",
              "type": "uint256[2]"
            }
          ],
          "internalType": "struct IEnygmaDvp.G2Point",
          "name": "gamma2",
          "type": "tuple"
        },
        {
          "components": [
            {
              "internalType": "uint256[2]",
              "name": "x",
              "type": "uint256[2]"
            },
            {
              "internalType": "uint256[2]",
              "name": "y",
              "type": "uint256[2]"
            }
          ],
          "internalType": "struct IEnygmaDvp.G2Point",
          "name": "delta2",
          "type": "tuple"
        },
        {
          "components": [
            {
              "internalType": "uint256",
              "name": "x",
              "type": "uint256"
            },
            {
              "internalType": "uint256",
              "name": "y",
              "type": "uint256"
            }
          ],
          "internalType": "struct IEnygmaDvp.G1Point[]",
          "name": "ic",
          "type": "tuple[]"
        }
      ],
      "internalType": "struct IEnygmaDvp.VerifyingKey",
      "name": "_vk",
      "type": "tuple"
    },
    {
      "components": [
        {
          "components": [
            {
              "internalType": "uint256",
              "name": "x",
              "type": "uint256"
            },
            {
              "internalType": "uint256",
              "name": "y",
              "type": "uint256"
            }
          ],
          "internalType": "struct IEnygmaDvp.G1Point",
          "name": "a",
          "type": "tuple"
        },
        {
          "components": [
            {
              "internalType": "uint256[2]",
              "name": "x",
              "type": "uint256[2]"
            },
            {
              "internalType": "uint256[2]",
              "name": "y",
              "type": "uint256[2]"
            }
          ],
          "internalType": "struct IEnygmaDvp.G2Point",
          "name": "b",
          "type": "tuple"
        },
        {
          "components": [
            {
              "internalType": "uint256",
              "name": "x",
              "type": "uint256"
            },
            {
              "internalType": "uint256",
              "name": "y",
              "type": "uint256"
            }
          ],
          "internalType": "struct IEnygmaDvp.G1Point",
          "name": "c",
          "type": "tuple"
        }
      ],
      "internalType": "struct IEnygmaDvp.SnarkProof",
      "name": "_proof",
      "type": "tuple"
    },
    {
      "internalType": "uint256[]",
      "name": "_input",
      "type": "uint256[]"
    }
  ],
  "outputs": [
    {
      "internalType": "bool",
      "name": "",
      "type": "bool"
    }
  ]
}
DEFAULT_ADMIN_ROLE		bytes32
DEFAULT_OWNER_ROLE		bytes32
addVerificationKey	tuple	bool
freeze		bool
frozen		bool
getRoleAdmin	bytes32	bytes32
grantRole	bytes32,address
groth16Verifier		address
hasRole	bytes32,address	bool
initializeVerifier	address	bool
renounceRole	bytes32,address
revokeRole	bytes32,address
supportsInterface	bytes4	bool
verificationKeyCount		uint256
verificationKeyHash	uint256	bytes32
verifyProof	uint256,tuple,uint256[]	bool
[
  {
    "internalType": "uint256",
    "name": "verificationKeyIndex_",
    "type": "uint256"
  },
  {
    "components": [
      {
        "components": [
          {
            "internalType": "uint256",
            "name": "x",
            "type": "uint256"
          },
          {
            "internalType": "uint256",
            "name": "y",
            "type": "uint256"
          }
        ],
        "internalType": "struct IEnygmaDvp.G1Point",
        "name": "a",
        "type": "tuple"
      },
      {
        "components": [
          {
            "internalType": "uint256[2]",
            "name": "x",
            "type": "uint256[2]"
          },
          {
            "internalType": "uint256[2]",
            "name": "y",
            "type": "uint256[2]"
          }
        ],
        "internalType": "struct IEnygmaDvp.G2Point",
        "name": "b",
        "type": "tuple"
      },
      {
        "components": [
          {
            "internalType": "uint256",
            "name": "x",
            "type": "uint256"
          },
          {
            "internalType": "uint256",
            "name": "y",
            "type": "uint256"
          }
        ],
        "internalType": "struct IEnygmaDvp.G1Point",
        "name": "c",
        "type": "tuple"
      }
    ],
    "internalType": "struct IEnygmaDvp.SnarkProof",
    "name": "proof_",
    "type": "tuple"
  },
  {
    "internalType": "uint256[]",
    "name": "inputs_",
    "type": "uint256[]"
  }
]
### Selector verification — reconstructed calculation
Source ABI: Verifier.json
Function: verifyProof(uint256,((uint256,uint256),(uint256[2],uint256[2]),(uint256,uint256)),uint256[])
Calculated Ethereum Keccak-256 selector: 0x8b85e6fe
Observed trace selector: 0x8b85e6fe
Result: exact match.
The calculation was performed independently; this is not a raw terminal capture.

## Verifier backend and DvP verifier initialization

Command: sed -n '185,234p' enygma_retail_payments/scripts/cmd/init/owner.go

	_, err = callContractMethod(client, auth, contractABI, contract, "grantRole", role, account)
	return err
}

// ensureBackend has the Verifier use backend, unless it already does.
// A Verifier set to another backend is refused: it takes one only once. So
// is one frozen with none, which can never take one.
func ensureBackend(client initChain, auth *bind.TransactOpts, verifierABI abi.ABI, verifier, backend common.Address) error {
	current, err := view[common.Address](client, verifierABI, verifier, "groth16Verifier")
	if err != nil {
		return err
	}
	switch current {
	case backend:
		stepDone()
		return nil
	case common.Address{}:
		frozen, err := view[bool](client, verifierABI, verifier, "frozen")
		if err != nil {
			return err
		}
		if frozen {
			return fmt.Errorf("the Verifier is frozen with no Groth16 backend: deploy a new Verifier")
		}
		_, err = callContractMethod(client, auth, verifierABI, verifier, "initializeVerifier", backend)
		return err
	default:
		return fmt.Errorf("the Verifier already uses the Groth16 backend %s, not the deployment's %s", current.Hex(), backend.Hex())
	}
}

// ensureDvpVerifier points EnygmaDvp at verifier, unless it already
// points there. An EnygmaDvp pointed at another verifier is refused: init
// sets the address only when none is set, as it does a backend or a vault.
func ensureDvpVerifier(client initChain, auth *bind.TransactOpts, dvpABI abi.ABI, dvp, verifier common.Address) error {
	current, err := view[common.Address](client, dvpABI, dvp, "verifierContractAddress")
	if err != nil {
		return err
	}
	switch current {
	case verifier:
		stepDone()
		return nil
	case common.Address{}:
		_, err = callContractMethod(client, auth, dvpABI, dvp, "initializeDvp", verifier)
		return err
	default:
		return fmt.Errorf("EnygmaDvp already points at the verifier %s, not the deployment's %s", current.Hex(), verifier.Hex())
	}
}

## EnygmaDvp vault registration and verifier wiring

Command: sed -n '357,380p' enygma_dvp/contracts/core/contracts/EnygmaDvp.sol

    function registerVault(
        address vaultContractAddress,
        address assetContractAddress,
        uint256 vaultIdentifiersCount,
        uint256 treeDepth
    ) public onlyOwnerLogged nonReentrant returns (bool) {
        // registering the tree smart contract address and treeId

        uint256 vaultId = _coinVaultsCount;
        _coinVaults[vaultId] = vaultContractAddress;

        // initializing CoinVault
        IAbstractCoinVault(_coinVaults[vaultId]).initializeVault(
            vaultId,
            vaultIdentifiersCount,
            assetContractAddress,
            treeDepth,
            _hashContractAddress,
            _verifierContractAddress,
            _enygmaAuctionContractAddress
        );

        _coinVaultsCount++;


## Deployed-bytecode RPC inspection attempts

Evidence note: The following commands and outputs are transcribed from terminal output supplied in the investigation conversation; they were not captured live through tee.

### Attempt 1 — Foundry cast (failed: executable unavailable)

Command:
cast code --rpc-url https://testnet-rpc.rayls.com/ 0x97b5d78dbe06d8c8c843f87b5aa2d8587b890795

Output:
bash: cast: command not found

The same command was attempted a second time and returned the same error.

### Attempt 2 — Python standard-library JSON-RPC (failed: HTTP access denied)

Command:
python3 -c 'import json,urllib.request; u="https://testnet-rpc.rayls.com/"; d={"jsonrpc":"2.0","method":"eth_getCode","params":["0x97b5d78dbe06d8c8c843f87b5aa2d8587b890795","latest"],"id":1}; r=urllib.request.Request(u,data=json.dumps(d).encode(),headers={"Content-Type":"application/json"}); print(urllib.request.urlopen(r,timeout=20).read().decode())'

Output:
urllib.error.HTTPError: HTTP Error 403: Forbidden

Interpretation:
The RPC endpoint rejected the request. No eth_getCode result was obtained. This attempt provides no evidence about whether runtime bytecode exists at the queried address.
