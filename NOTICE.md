# Where this code comes from

| Files | Origin | License |
|---|---|---|
| `pqtx.go`, `pqtx_test.go` | `core/types/tx_pq.go` and `tx_pq_test.go` of the [WindPay node](https://github.com/xwindpay/windpay-mainnet), commit `3601e6b`, changed to work without the node. The hashing helper follows go-ethereum's `core/types/hashing.go`. | LGPL-3.0 |
| `access_list.go` | two types from go-ethereum's `core/types/tx_access_list.go`, © The go-ethereum Authors | LGPL-3.0-or-later |
| `pqkeys/` | `core/pqkeys` of the WindPay node, commit `3601e6b`, not changed | LGPL-3.0 |
| `key.go`, `example_test.go` | written for this repository | LGPL-3.0 |
| `testdata/chain_vectors.json` | made with the WindPay node code, commit `3601e6b` | LGPL-3.0 |

The WindPay node is a modified version of [BNB Smart Chain](https://github.com/bnb-chain/bsc), which is a modified version of
[go-ethereum](https://github.com/ethereum/go-ethereum). This module also uses go-ethereum's `common`, `crypto` and `rlp`
packages as a dependency.

ML-DSA is implemented by [Cloudflare CIRCL](https://github.com/cloudflare/circl), used as a dependency and not copied. Its
BSD-3-Clause license is in [licenses/CIRCL-LICENSE](licenses/CIRCL-LICENSE).
