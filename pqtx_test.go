// Copyright 2026 WindPay. Modification of the go-ethereum library, GNU LGPL v3.

package mldsa

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// These tests come from core/types/tx_pq_test.go of the WindPay node, without
// the parts that need the node (fork blocks, receipts, RPC JSON).

var (
	testChainID = big.NewInt(5552077)
	algs        = map[string]uint8{"ML-DSA-44": PQAlgMLDSA44, "ML-DSA-65": PQAlgMLDSA65}
)

func newKey(t *testing.T, alg uint8) *PrivateKey {
	t.Helper()
	k, _, err := GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newTx() *PQTx {
	to := common.HexToAddress("0x00000000000000000000000000000000000c0FFe")
	return &PQTx{
		ChainID: testChainID, Nonce: 7, GasTipCap: big.NewInt(476190476191), GasFeeCap: big.NewInt(476190476191),
		Gas: 40000, To: &to, Value: big.NewInt(1e18),
	}
}

func signedTx(t *testing.T, k *PrivateKey) *PQTx {
	t.Helper()
	tx := newTx()
	if err := k.SignTx(tx); err != nil {
		t.Fatal(err)
	}
	return tx
}

func wantErr(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestValidSignature(t *testing.T) {
	for name, alg := range algs {
		t.Run(name, func(t *testing.T) {
			k := newKey(t, alg)
			tx := signedTx(t, k)
			from, err := tx.Sender(testChainID)
			if err != nil || from != k.Address() {
				t.Fatalf("sender %v %v, want %v", from, err, k.Address())
			}
			pub, sig, _ := PQKeySizes(alg)
			if len(tx.PubKey) != pub || len(tx.Signature) != sig || tx.SigBytes() != uint64(pub+sig) {
				t.Fatalf("sizes: key %d signature %d", len(tx.PubKey), len(tx.Signature))
			}
		})
	}
}

func TestSizes(t *testing.T) {
	for alg, want := range map[uint8][2]int{PQAlgMLDSA44: {1312, 2420}, PQAlgMLDSA65: {1952, 3309}} {
		if pub, sig, err := PQKeySizes(alg); err != nil || pub != want[0] || sig != want[1] {
			t.Fatalf("alg %d: %d %d %v, want %v", alg, pub, sig, err, want)
		}
	}
}

func TestRawMessage(t *testing.T) {
	for name, alg := range algs {
		t.Run(name, func(t *testing.T) {
			k, other := newKey(t, alg), newKey(t, alg)
			msg, ctx := []byte("message"), []byte("windpay-example")
			sig, err := k.Sign(msg, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyPQSignature(alg, k.PublicKey(), msg, ctx, sig); err != nil {
				t.Fatalf("valid signature: %v", err)
			}
			wantErr(t, VerifyPQSignature(alg, k.PublicKey(), []byte("messagf"), ctx, sig), ErrPQBadSignature)
			wantErr(t, VerifyPQSignature(alg, k.PublicKey(), msg, PQTxContext, sig), ErrPQBadSignature)
			wantErr(t, VerifyPQSignature(alg, other.PublicKey(), msg, ctx, sig), ErrPQBadSignature)
			for _, i := range []int{0, 100, len(sig) / 2, len(sig) - 1} {
				bad := bytes.Clone(sig)
				bad[i] ^= 1
				wantErr(t, VerifyPQSignature(alg, k.PublicKey(), msg, ctx, bad), ErrPQBadSignature)
			}
		})
	}
}

// Every signed field must change the signing hash and break the signature.
func TestEveryFieldIsSigned(t *testing.T) {
	k := newKey(t, PQAlgMLDSA44)
	other := newKey(t, PQAlgMLDSA44)
	addr := common.HexToAddress("0x2222222222222222222222222222222222222222")
	for name, change := range map[string]func(*PQTx){
		"nonce":       func(tx *PQTx) { tx.Nonce++ },
		"tip":         func(tx *PQTx) { tx.GasTipCap = big.NewInt(1) },
		"fee":         func(tx *PQTx) { tx.GasFeeCap = big.NewInt(1) },
		"gas":         func(tx *PQTx) { tx.Gas++ },
		"to":          func(tx *PQTx) { tx.To = &addr },
		"no to":       func(tx *PQTx) { tx.To = nil },
		"value":       func(tx *PQTx) { tx.Value = big.NewInt(2e18) },
		"data":        func(tx *PQTx) { tx.Data = []byte{1} },
		"access list": func(tx *PQTx) { tx.AccessList = AccessList{{Address: addr}} },
		"from":        func(tx *PQTx) { tx.From = addr },
		"public key":  func(tx *PQTx) { tx.PubKey = other.PublicKey() },
		"signature":   func(tx *PQTx) { tx.Signature = bytes.Clone(tx.Signature); tx.Signature[100] ^= 1 },
	} {
		tx := signedTx(t, k)
		change(tx)
		if _, err := tx.Sender(testChainID); !errors.Is(err, ErrPQBadSignature) {
			t.Errorf("%s changed after signing: got %v, want ErrPQBadSignature", name, err)
		}
	}
}

func TestOtherChainRejected(t *testing.T) {
	tx := signedTx(t, newKey(t, PQAlgMLDSA44))
	_, err := tx.Sender(big.NewInt(5552020))
	wantErr(t, err, ErrInvalidChainId)
	// Editing the chain ID does not help: it is part of the signed hash.
	tx.ChainID = big.NewInt(5552020)
	_, err = tx.Sender(big.NewInt(5552020))
	wantErr(t, err, ErrPQBadSignature)
	_, err = tx.Sender(nil)
	wantErr(t, err, ErrInvalidChainId)
}

func TestWrongContextRejected(t *testing.T) {
	k := newKey(t, PQAlgMLDSA44)
	tx := signedTx(t, k)
	h := tx.SigHash()
	tx.Signature, _ = k.Sign(h[:], []byte("windpay-seal-v1"))
	_, err := tx.Sender(testChainID)
	wantErr(t, err, ErrPQBadSignature)
}

func TestBadAlgAndSizesRejected(t *testing.T) {
	k := newKey(t, PQAlgMLDSA44)
	for name, tc := range map[string]struct {
		change func(*PQTx)
		want   error
	}{
		"alg 0":           {func(tx *PQTx) { tx.Alg = 0 }, ErrPQUnknownAlg},
		"alg 9":           {func(tx *PQTx) { tx.Alg = 9 }, ErrPQUnknownAlg},
		"other alg":       {func(tx *PQTx) { tx.Alg = PQAlgMLDSA65 }, ErrPQBadKeySize},
		"short key":       {func(tx *PQTx) { tx.PubKey = tx.PubKey[:10] }, ErrPQBadKeySize},
		"no key":          {func(tx *PQTx) { tx.PubKey = nil }, ErrPQBadKeySize},
		"short signature": {func(tx *PQTx) { tx.Signature = tx.Signature[:100] }, ErrPQBadSigSize},
		"long signature":  {func(tx *PQTx) { tx.Signature = append(tx.Signature, 0) }, ErrPQBadSigSize},
		"no signature":    {func(tx *PQTx) { tx.Signature = nil }, ErrPQBadSigSize},
	} {
		tx := signedTx(t, k)
		tc.change(tx)
		if _, err := tx.Sender(testChainID); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
	_, err := NewKeyFromSeed(3, [SeedSize]byte{})
	wantErr(t, err, ErrPQUnknownAlg)
}

func TestSignTxRefusesBadInput(t *testing.T) {
	k := newKey(t, PQAlgMLDSA44)
	tx := newTx()
	tx.PubKey = newKey(t, PQAlgMLDSA44).PublicKey()
	wantErr(t, k.SignTx(tx), ErrPQWrongKey)
	tx = newTx()
	tx.Alg = PQAlgMLDSA65
	wantErr(t, k.SignTx(tx), ErrPQWrongKey)
	tx = newTx()
	tx.ChainID = nil
	wantErr(t, k.SignTx(tx), ErrInvalidChainId)
	tx = newTx()
	tx.Value = big.NewInt(-1)
	wantErr(t, k.SignTx(tx), ErrPQNegative)
	tx = signedTx(t, k)
	tx.Value = big.NewInt(-1)
	_, err := tx.Sender(testChainID)
	wantErr(t, err, ErrPQNegative)
}

func TestAddress(t *testing.T) {
	a, b := newKey(t, PQAlgMLDSA44), newKey(t, PQAlgMLDSA44)
	if a.Address() == b.Address() {
		t.Fatal("two keys share an address")
	}
	if PQAddress(1, a.PublicKey()) == PQAddress(2, a.PublicKey()) {
		t.Fatal("the alg byte must change the address")
	}
	tx := signedTx(t, a)
	if h := tx.KeyHash(); common.BytesToAddress(h[12:]) != a.Address() {
		t.Fatal("the low 20 bytes of KeyHash must be the address")
	}
}

func TestSenderKeepsClaimedFrom(t *testing.T) {
	// The signature proves the key, not the account. pqkeys.CheckSender decides
	// whether this key may sign for From.
	k := newKey(t, PQAlgMLDSA44)
	tx := newTx()
	tx.From = common.HexToAddress("0x2222222222222222222222222222222222222222")
	if err := k.SignTx(tx); err != nil {
		t.Fatal(err)
	}
	if from, err := tx.Sender(testChainID); err != nil || from != tx.From || from == k.Address() {
		t.Fatalf("got %v %v", from, err)
	}
}

func TestBinaryRoundTrip(t *testing.T) {
	for name, alg := range algs {
		t.Run(name, func(t *testing.T) {
			tx := signedTx(t, newKey(t, alg))
			raw, err := tx.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			var dec PQTx
			if err := dec.UnmarshalBinary(raw); err != nil {
				t.Fatal(err)
			}
			if dec.Hash() != tx.Hash() {
				t.Fatal("hash changed")
			}
			if _, err := dec.Sender(testChainID); err != nil {
				t.Fatal(err)
			}
			wantErr(t, dec.UnmarshalBinary(nil), ErrTxTypeNotSupported)
			wantErr(t, dec.UnmarshalBinary(append([]byte{2}, raw[1:]...)), ErrTxTypeNotSupported)
			if dec.UnmarshalBinary(raw[:len(raw)-1]) == nil || dec.UnmarshalBinary(append(raw, 0)) == nil {
				t.Fatal("cut or extended input was accepted")
			}
		})
	}
}

// TestChainVectors checks transactions that the WindPay node code made. See
// testdata/README.md.
func TestChainVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/chain_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name                     string
		Alg                      uint8
		ChainID                  int64
		From, KeyAddress         common.Address
		SigHash, TxHash, KeyHash common.Hash
		Raw                      hexutil.Bytes
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) == 0 {
		t.Fatal(len(vectors), err)
	}
	// The public test seed 00 01 02 ... 1f. Never use it for a real account.
	var seed [SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			var tx PQTx
			if err := tx.UnmarshalBinary(v.Raw); err != nil {
				t.Fatal(err)
			}
			from, err := tx.Sender(big.NewInt(v.ChainID))
			if err != nil || from != v.From {
				t.Fatalf("sender %v %v, want %v", from, err, v.From)
			}
			if tx.SigHash() != v.SigHash || tx.Hash() != v.TxHash || tx.KeyHash() != v.KeyHash {
				t.Fatal("a hash differs from the chain")
			}
			k, err := NewKeyFromSeed(v.Alg, seed)
			if err != nil || k.Address() != v.KeyAddress || !bytes.Equal(k.PublicKey(), tx.PubKey) {
				t.Fatalf("key from seed differs from the chain: %v", err)
			}
			if enc, _ := tx.MarshalBinary(); !bytes.Equal(enc, v.Raw) {
				t.Fatal("encoding differs from the chain")
			}
		})
	}
}
