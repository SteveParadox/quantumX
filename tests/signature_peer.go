// Independent FIPS 204 conformance/interoperability peer; public inputs/outputs only.
package main

import (
	"crypto/mldsa"
	"encoding/json"
	"os"
)

type exchange struct {
	Public    []byte
	Message   []byte
	Context   string
	Signature []byte
}

func main() {
	var input exchange
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		os.Exit(1)
	}
	public, err := mldsa.NewPublicKey(mldsa.MLDSA65(), input.Public)
	if err != nil {
		os.Exit(1)
	}
	opts := &mldsa.Options{Context: input.Context}
	if mldsa.Verify(public, input.Message, input.Signature, opts) != nil {
		os.Exit(1)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		os.Exit(1)
	}
	signature, err := key.Sign(nil, input.Message, opts)
	if err != nil {
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(exchange{key.PublicKey().Bytes(), input.Message, input.Context, signature}) != nil {
		os.Exit(1)
	}
}
