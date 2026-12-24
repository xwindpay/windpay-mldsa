# windpay-mldsa

The ML-DSA (Dilithium) signature code of WindPay Chain, as a Go module that builds without the node.

ML-DSA is the post-quantum signature scheme of [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). WindPay Chain uses it
in transaction type `0x05`, next to the ordinary ECDSA transactions.

## What it does

- Makes ML-DSA keys, and restores them from a 32-byte seed
- Signs and verifies type-5 transactions, and encodes them for `eth_sendRawTransaction`
- Computes the address of an ML-DSA key
- Decides which key may sign for which account (`pqkeys`), with the rules of the Key Registry contract

Not included: gas rules, fork activation, RPC and the transaction pool. They stay in the
[node](https://github.com/xwindpay/windpay-mainnet).

An account can use ML-DSA in two ways: as a [full ML-DSA account](#full-ml-dsa-account), or in [Hybrid mode](#hybrid-mode), where
an existing ECDSA account is linked to an ML-DSA key.

## Parameters

| | ML-DSA-44 | ML-DSA-65 |
|---|---|---|
| `Alg` value | 1 | 2 |
| Public key | 1,312 bytes | 1,952 bytes |
| Signature | 2,420 bytes | 3,309 bytes |

| | |
|---|---|
| ML-DSA implementation | Cloudflare CIRCL v1.6.5, the version the node uses |
| Signed message | `keccak256(0x05 \|\| rlp(all fields except the signature))` |
| FIPS 204 context | `windpay-tx-v1` |
| Address of a new wallet | last 20 bytes of `keccak256(alg \|\| publicKey)` |

The chain accepts both sets in type-5 transactions. The node's `pqtx` tool makes ML-DSA-44 keys.

## Build and test

You need Go 1.25 or newer. A C compiler is not needed.

```
git clone https://github.com/xwindpay/windpay-mldsa
cd windpay-mldsa
go build ./...
go test ./...
```

The tests check that valid signatures pass, and that a changed field, a changed signature, another key, another chain and
another context all fail. They also check transactions made by the node code itself, in [testdata](testdata/README.md).

## Example

```go
package main

import (
	"fmt"
	"log"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	mldsa "github.com/xwindpay/windpay-mldsa"
)

func main() {
	key, _, err := mldsa.GenerateKey(mldsa.PQAlgMLDSA44)
	if err != nil {
		log.Fatal(err)
	}
	to := common.HexToAddress("0x00000000000000000000000000000000000c0FFe")
	tx := &mldsa.PQTx{
		ChainID:   big.NewInt(5552040), // WindPay testnet
		GasTipCap: big.NewInt(476190476191),
		GasFeeCap: big.NewInt(476190476191),
		Gas:       21000 + 2*(1312+2420), // 2 gas for each key and signature byte
		To:        &to,
		Value:     big.NewInt(1),
	}
	if err := key.SignTx(tx); err != nil {
		log.Fatal(err)
	}
	from, err := tx.Sender(big.NewInt(5552040))
	fmt.Println(from, err)
}
```

It signs and verifies a transaction on your computer and sends nothing. `GenerateKey` also returns the seed. Whoever has the seed
controls the account, so store it safely.

`Sender` proves that the key signed the transaction. It does not prove that the key belongs to the account in `From`. Check that
with `pqkeys.CheckSender`, which reads the Key Registry.

## Full ML-DSA account

The address is made from the ML-DSA key itself, so the account can send type-5 transactions at once. It needs no entry in the Key
Registry.

## Hybrid mode

In Hybrid mode, an existing ECDSA account is linked to an ML-DSA key through the `WindpayKeyRegistry` system contract at
`0x0000000000000000000000000000000000005000`. The account keeps its address.

Hybrid does not mean two signatures on one transaction. Every transaction carries one signature, ECDSA or ML-DSA. Once the link is
active, only ML-DSA transactions are accepted from the account.

### How linking works

1. **Propose.** The account calls `propose(alg, publicKey)`. The contract stores `keccak256(alg || publicKey)` as the pending key.
   Nothing else changes yet, and `cancel()` removes the pending key.
2. **Activate.** The account sends a type-5 transaction signed with that ML-DSA key, with its own address in `From`. This proves
   that the sender holds the key. The node makes the key active, clears the pending key and writes a `KeyActivated` event.

Only an account itself can call `propose` and `cancel`; calls made through another contract are refused. The contract checks the
size of the public key, but not who holds it. A mistyped key that nobody holds stays pending and does not lock the account. Propose
only your own key: whoever holds the pending key can activate it, and then controls the account.

### Which transactions are accepted

| Registry state of the ECDSA account | ECDSA | ML-DSA |
|---|---|---|
| Not linked | yes | no |
| Key pending | yes | only with the pending key; the first one activates it |
| Key active (linked) | **no** | only with the active key |
| Key active, new key pending | **no** | with the active key, or with the new key, which then replaces it |

Once a key is active, the node's `ecrecover` precompile also returns nothing for that account, so contracts that use it do not
accept the account's ECDSA signatures.

An active key can be replaced with the same two steps. The registry has no function that removes it, so a linked account cannot go
back to ECDSA.

### Differences

| | Hybrid mode | Full ML-DSA account |
|---|---|---|
| Address | stays the ECDSA address | made from the ML-DSA key |
| Key Registry entry | required | not needed, unless the key is changed |
| First ML-DSA transaction | after `propose` | at once |
| `isLocked(account)` | `true` once the key is active | `false`, until the key is changed |
| Changing the key | `propose`, then a transaction with the new key | the same; the first key then stops working |

`pqkeys.CheckSender` holds the ML-DSA rules, and `pqkeys.Locked` tells whether an account has an active key. Refusing ECDSA
transactions and the `ecrecover` rule are done by the node, which calls `pqkeys.Locked`.

## Key Registry contract

The contract is live on both networks, with verified source code on the block explorers:

| Network | Chain ID | Active from block | Contract |
|---|---|---|---|
| Mainnet | 5552020 | 2,428,500 | [explorer.windpay.org](https://explorer.windpay.org/address/0x0000000000000000000000000000000000005000?tab=contract) |
| Testnet | 5552040 | 1,986,500 | [texplorer.windpay.org](https://texplorer.windpay.org/address/0x0000000000000000000000000000000000005000?tab=contract) |

The source is [pqkeys/WindpayKeyRegistry.sol](pqkeys/WindpayKeyRegistry.sol), compiled with solc 0.8.24, optimizer on with 200
runs, EVM version shanghai. The node writes the active keys, so the contract does
nothing useful on a chain without these rules.

## Security

This repository contains no audit report. Please report security problems to support@windpay.org, not in a public issue.

## License

[LGPL-3.0](COPYING.LESSER), because the code is derived from go-ethereum. The LGPL adds to the [GPL-3.0](COPYING), so both texts
are included. [NOTICE.md](NOTICE.md) lists the origin of each file and credits go-ethereum, BNB Smart Chain and Cloudflare CIRCL.
