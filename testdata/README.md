# Test vectors

`chain_vectors.json` holds signed type-5 transactions made with the WindPay node code
([windpay-mainnet](https://github.com/xwindpay/windpay-mainnet), commit `3601e6b`). `TestChainVectors` checks that this module
gives the same hashes, addresses and encoding.

All of them use the key of the public seed `00 01 02 ... 1f`. **Anyone can compute this key. Never send funds to its address.**
The transactions were never sent to a network.
