// Roasbeef/libp521 (Go) on the same synthetic inputs as benches/compare.rs.
// Run: go test -run '^$' -bench . -benchtime 2s
package crossbench

import (
	"bytes"
	"crypto/rand"
	"testing"

	p521 "github.com/roasbeef/libp521"
	"github.com/roasbeef/libp521/schnorr"
	"github.com/roasbeef/libp521/schnorr/musig2"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

var msg = [32]byte(bytes.Repeat([]byte{7}, 32))

func keys() (*p521.PrivateKey, *p521.PrivateKey) {
	a := must(p521.ParsePrivateKey(bytes.Repeat([]byte{1}, 66)))
	other := bytes.Repeat([]byte{1}, 66)
	other[65] = 2
	b := must(p521.ParsePrivateKey(other))
	return a, b
}

func BenchmarkPublicKey(b *testing.B) {
	raw := bytes.Repeat([]byte{1}, 66)
	for b.Loop() {
		must(p521.ParsePrivateKey(raw)).PubKey()
	}
}

func BenchmarkSignSelfVerify(b *testing.B) {
	a, _ := keys()
	for b.Loop() {
		must(schnorr.Sign(a, msg[:]))
	}
}

func BenchmarkVerify(b *testing.B) {
	a, _ := keys()
	pk := a.PubKey()
	sig := must(schnorr.Sign(a, msg[:])).Serialize()
	for b.Loop() {
		if !must(schnorr.ParseSignature(sig)).Verify(msg[:], pk) {
			b.Fatal("verify")
		}
	}
}

func BenchmarkParseVerify(b *testing.B) {
	a, _ := keys()
	pkBytes := a.PubKey().SerializeCompressed()
	sig := must(schnorr.Sign(a, msg[:])).Serialize()
	for b.Loop() {
		pk := must(p521.ParsePubKey(pkBytes))
		if !must(schnorr.ParseSignature(sig)).Verify(msg[:], pk) {
			b.Fatal("verify")
		}
	}
}

func BenchmarkMusig2TwoPartyRound(b *testing.B) {
	a, o := keys()
	roster := musig2.WithKnownSigners([]*p521.PublicKey{a.PubKey(), o.PubKey()})
	alice := must(musig2.NewContext(a, false, roster))
	bob := must(musig2.NewContext(o, false, roster))
	for b.Loop() {
		x := must(alice.NewSession(musig2.WithMessage(msg), musig2.WithNonceReader(rand.Reader)))
		y := must(bob.NewSession(musig2.WithMessage(msg), musig2.WithNonceReader(rand.Reader)))
		must(x.RegisterPubNonce(y.PublicNonce()))
		must(y.RegisterPubNonce(x.PublicNonce()))
		must(x.Sign(msg))
		if !must(x.CombineSig(must(y.Sign(msg)))) || x.FinalSig() == nil {
			b.Fatal("combine")
		}
	}
}
