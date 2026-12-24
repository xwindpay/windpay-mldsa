// Copyright 2026 WindPay. GNU LGPL v3.

package mldsa_test

import (
	"fmt"
	"log"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	mldsa "github.com/xwindpay/windpay-mldsa"
)

// Make a key, sign a transaction, and verify it. Nothing is sent to a network.
func Example() {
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
	fmt.Println("valid:", err == nil && from == key.Address())

	tx.Value = big.NewInt(2) // change the amount after signing
	_, err = tx.Sender(big.NewInt(5552040))
	fmt.Println("changed:", err)
	// Output:
	// valid: true
	// changed: pq tx: signature does not verify
}
