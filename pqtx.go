// Copyright 2026 WindPay. Modification of the go-ethereum library, GNU LGPL v3.

// Package mldsa holds the ML-DSA (NIST FIPS 204) signature code of WindPay
// Chain: the type-5 transaction, its signing hash, signing, verification and
// the address of an ML-DSA key.
//
// The code comes from core/types/tx_pq.go of the WindPay node. What the chain
// checks is unchanged. ML-DSA itself is implemented by Cloudflare CIRCL.
package mldsa

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// PQTxType is the transaction type byte of a PQTx.
const PQTxType = 0x05

// ML-DSA parameter sets, as carried in PQTx.Alg.
const (
	PQAlgMLDSA44 uint8 = 1 // users
	PQAlgMLDSA65 uint8 = 2 // reserved for validators (Fork B)
)

// PQTxContext is the FIPS 204 context string for transaction signatures. A
// signature made for another purpose (block seals, votes, vouchers) uses a
// different context and can never be replayed as a transaction signature.
var PQTxContext = []byte("windpay-tx-v1")

var (
	ErrPQUnknownAlg   = errors.New("pq tx: unknown signature algorithm")
	ErrPQBadKeySize   = errors.New("pq tx: wrong public key size")
	ErrPQBadSigSize   = errors.New("pq tx: wrong signature size")
	ErrPQBadKey       = errors.New("pq tx: invalid public key")
	ErrPQBadSignature = errors.New("pq tx: signature does not verify")
	ErrPQNegative     = errors.New("pq tx: negative amount")

	ErrTxTypeNotSupported = errors.New("transaction type not supported")
	ErrInvalidChainId     = errors.New("invalid chain id for signer")
)

// PQTx represents a type-5 ML-DSA transaction.
type PQTx struct {
	ChainID    *big.Int
	Nonce      uint64
	GasTipCap  *big.Int // a.k.a. maxPriorityFeePerGas
	GasFeeCap  *big.Int // a.k.a. maxFeePerGas
	Gas        uint64
	To         *common.Address `rlp:"nil"` // nil means contract creation
	Value      *big.Int
	Data       []byte
	AccessList AccessList

	From      common.Address
	Alg       uint8
	PubKey    []byte
	Signature []byte // not part of the signing hash
}

// SigHash is the hash the ML-DSA key signs: every field except Signature.
func (tx *PQTx) SigHash() common.Hash {
	return prefixedRlpHash(
		PQTxType,
		[]any{
			tx.ChainID,
			tx.Nonce,
			tx.GasTipCap,
			tx.GasFeeCap,
			tx.Gas,
			tx.To,
			tx.Value,
			tx.Data,
			tx.AccessList,
			tx.From,
			tx.Alg,
			tx.PubKey,
		})
}

// Hash is the transaction hash, over every field including Signature.
func (tx *PQTx) Hash() common.Hash {
	return prefixedRlpHash(PQTxType, tx)
}

// prefixedRlpHash is keccak256(prefix || rlp(x)).
func prefixedRlpHash(prefix byte, x any) (h common.Hash) {
	sha := crypto.NewKeccakState()
	sha.Write([]byte{prefix})
	rlp.Encode(sha, x)
	sha.Read(h[:])
	return h
}

// MarshalBinary returns the form a node accepts in eth_sendRawTransaction:
// the type byte followed by the RLP of the transaction.
func (tx *PQTx) MarshalBinary() ([]byte, error) {
	enc, err := rlp.EncodeToBytes(tx)
	if err != nil {
		return nil, err
	}
	return append([]byte{PQTxType}, enc...), nil
}

// UnmarshalBinary reads the output of MarshalBinary. It does not check the
// signature; call Sender for that.
func (tx *PQTx) UnmarshalBinary(b []byte) error {
	if len(b) == 0 || b[0] != PQTxType {
		return ErrTxTypeNotSupported
	}
	var dec PQTx
	if err := rlp.DecodeBytes(b[1:], &dec); err != nil {
		return err
	}
	*tx = dec
	return nil
}

// checkAmounts refuses negative numbers. RLP cannot encode them, so such a
// transaction would have a signing hash that does not cover its fields. One that
// was decoded from bytes can never contain them.
func (tx *PQTx) checkAmounts() error {
	for _, n := range []*big.Int{tx.ChainID, tx.GasTipCap, tx.GasFeeCap, tx.Value} {
		if n != nil && n.Sign() < 0 {
			return ErrPQNegative
		}
	}
	return nil
}

// Sender verifies the signature and returns From.
//
// It does not prove that PubKey may sign for From. That depends on chain state:
// use pqkeys.CheckSender, as the node does, before trusting the result.
func (tx *PQTx) Sender(chainID *big.Int) (common.Address, error) {
	if tx.ChainID == nil || chainID == nil || tx.ChainID.Cmp(chainID) != 0 {
		return common.Address{}, fmt.Errorf("%w: have %d want %d", ErrInvalidChainId, tx.ChainID, chainID)
	}
	if err := tx.checkAmounts(); err != nil {
		return common.Address{}, err
	}
	h := tx.SigHash()
	if err := VerifyPQSignature(tx.Alg, tx.PubKey, h[:], PQTxContext, tx.Signature); err != nil {
		return common.Address{}, err
	}
	return tx.From, nil
}

// KeyHash returns keccak256(alg || pubKey), the fingerprint the Key Registry
// stores.
func (tx *PQTx) KeyHash() common.Hash {
	return crypto.Keccak256Hash([]byte{tx.Alg}, tx.PubKey)
}

// SigBytes is the number of public key and signature bytes the transaction
// carries. The chain charges 2 gas for each.
func (tx *PQTx) SigBytes() uint64 {
	return uint64(len(tx.PubKey) + len(tx.Signature))
}

// PQAddress is the WindPay address of an ML-DSA public key:
// keccak256(alg || pubKey), last 20 bytes. ECDSA addresses are made the same
// way from the secp256k1 key; the alg byte keeps the two families apart.
func PQAddress(alg uint8, pubKey []byte) common.Address {
	return common.BytesToAddress(crypto.Keccak256([]byte{alg}, pubKey)[12:])
}

// PQKeySizes returns the public key and signature sizes for alg.
func PQKeySizes(alg uint8) (pub, sig int, err error) {
	switch alg {
	case PQAlgMLDSA44:
		return mldsa44.PublicKeySize, mldsa44.SignatureSize, nil
	case PQAlgMLDSA65:
		return mldsa65.PublicKeySize, mldsa65.SignatureSize, nil
	}
	return 0, 0, fmt.Errorf("%w: %d", ErrPQUnknownAlg, alg)
}

// VerifyPQSignature checks an ML-DSA signature with the given context.
// Sizes are checked before decoding so malformed input costs nothing.
func VerifyPQSignature(alg uint8, pubKey, msg, ctx, sig []byte) error {
	pubSize, sigSize, err := PQKeySizes(alg)
	if err != nil {
		return err
	}
	if len(pubKey) != pubSize {
		return fmt.Errorf("%w: %d bytes, want %d", ErrPQBadKeySize, len(pubKey), pubSize)
	}
	if len(sig) != sigSize {
		return fmt.Errorf("%w: %d bytes, want %d", ErrPQBadSigSize, len(sig), sigSize)
	}
	var ok bool
	switch alg {
	case PQAlgMLDSA44:
		var pk mldsa44.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return fmt.Errorf("%w: %v", ErrPQBadKey, err)
		}
		ok = mldsa44.Verify(&pk, msg, ctx, sig)
	case PQAlgMLDSA65:
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return fmt.Errorf("%w: %v", ErrPQBadKey, err)
		}
		ok = mldsa65.Verify(&pk, msg, ctx, sig)
	}
	if !ok {
		return ErrPQBadSignature
	}
	return nil
}
