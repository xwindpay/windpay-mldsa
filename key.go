// Copyright 2026 WindPay. GNU LGPL v3.

package mldsa

import (
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/ethereum/go-ethereum/common"
)

// SeedSize is the size of the secret seed of both parameter sets.
const SeedSize = 32

// ErrPQWrongKey is returned when a transaction names another key than the one
// that is asked to sign it.
var ErrPQWrongKey = errors.New("pq tx: alg or public key belongs to another key")

// PrivateKey is an ML-DSA key pair.
type PrivateKey struct {
	alg  uint8
	pub  []byte
	sk44 *mldsa44.PrivateKey
	sk65 *mldsa65.PrivateKey
}

// GenerateKey makes a new key and returns the seed it can be restored from.
// Whoever has the seed controls the account.
func GenerateKey(alg uint8) (key *PrivateKey, seed [SeedSize]byte, err error) {
	if _, err = rand.Read(seed[:]); err != nil {
		return nil, seed, err
	}
	key, err = NewKeyFromSeed(alg, seed)
	return key, seed, err
}

// NewKeyFromSeed restores the key that belongs to seed.
func NewKeyFromSeed(alg uint8, seed [SeedSize]byte) (*PrivateKey, error) {
	switch alg {
	case PQAlgMLDSA44:
		pk, sk := mldsa44.NewKeyFromSeed(&seed)
		return &PrivateKey{alg: alg, pub: pk.Bytes(), sk44: sk}, nil
	case PQAlgMLDSA65:
		pk, sk := mldsa65.NewKeyFromSeed(&seed)
		return &PrivateKey{alg: alg, pub: pk.Bytes(), sk65: sk}, nil
	}
	return nil, fmt.Errorf("%w: %d", ErrPQUnknownAlg, alg)
}

// Alg is the parameter set of the key, as carried in PQTx.Alg.
func (k *PrivateKey) Alg() uint8 { return k.alg }

// PublicKey returns a copy of the encoded public key.
func (k *PrivateKey) PublicKey() []byte { return common.CopyBytes(k.pub) }

// Address is the address of a new wallet that uses this key.
func (k *PrivateKey) Address() common.Address { return PQAddress(k.alg, k.pub) }

// Sign signs msg with the given FIPS 204 context. Signing is randomized, so two
// signatures of one message differ and both are valid.
func (k *PrivateKey) Sign(msg, ctx []byte) ([]byte, error) {
	if k.alg == PQAlgMLDSA44 {
		sig := make([]byte, mldsa44.SignatureSize)
		return sig, mldsa44.SignTo(k.sk44, msg, ctx, true, sig)
	}
	sig := make([]byte, mldsa65.SignatureSize)
	return sig, mldsa65.SignTo(k.sk65, msg, ctx, true, sig)
}

// SignTx sets Alg, PubKey and Signature. A zero From becomes the address of the
// key. Set From yourself for an older account that is linked to this key in the
// Key Registry.
func (k *PrivateKey) SignTx(tx *PQTx) error {
	if tx.ChainID == nil {
		return ErrInvalidChainId
	}
	if err := tx.checkAmounts(); err != nil {
		return err
	}
	if (tx.Alg != 0 && tx.Alg != k.alg) || (len(tx.PubKey) != 0 && string(tx.PubKey) != string(k.pub)) {
		return ErrPQWrongKey
	}
	tx.Alg, tx.PubKey = k.alg, k.PublicKey()
	if tx.From == (common.Address{}) {
		tx.From = k.Address()
	}
	h := tx.SigHash()
	sig, err := k.Sign(h[:], PQTxContext)
	if err != nil {
		return err
	}
	tx.Signature = sig
	return nil
}
