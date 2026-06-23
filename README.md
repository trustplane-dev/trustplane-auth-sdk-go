# TrustPlane Auth SDK for Go

Preview Go caller SDK for TrustPlane Auth request signing.

This module provides caller-side helpers for:

- building `transcript-v1` request material
- computing body SHA-256 values
- parsing passport claims needed by signing
- raw local Ed25519 software signing
- returning adapter-ready TrustPlane Auth headers

It does not include a verifier, broker, adapter, policy engine, SPIFFE issuer, deployment code, enrollment flow, or TrustPlane Control API.

## Install

Preview install command, release-dependent until the tag exists:

```sh
go get github.com/trustplane-dev/trustplane-auth-sdk-go@v0.1.0-rc.1
```

Until a release tag exists, test this repository through a local checkout or a temporary `replace` directive.

## Package Name

The root package is named `trustplane`. That keeps imports short and idiomatic:

```go
import trustplane "github.com/trustplane-dev/trustplane-auth-sdk-go"
```

Using `authsdk` would repeat information already present in the module path.

## Minimal Signing Example

```go
package main

import (
	"crypto/ed25519"
	"log"

	trustplane "github.com/trustplane-dev/trustplane-auth-sdk-go"
)

func main() {
	var privateKey ed25519.PrivateKey
	passport := "header.payload.signature"

	signed, err := trustplane.SignRequest(trustplane.ProofInput{
		PassportToken: passport,
		PrivateKey:    privateKey,
		Request: trustplane.RequestInput{
			Method:          "POST",
			Scheme:          "https",
			Authority:       "orders.example",
			Path:            "/v1/orders",
			Audience:        "orders-api",
			RouteID:         "orders.create",
			ContentEncoding: "identity",
			Body:            []byte(`{"order_id":"ord_123","amount":"42.00"}`),
			Headers: []trustplane.Header{
				{Name: "Content-Type", Value: "application/json"},
				{Name: "X-TrustPlane-Nonce", Value: "nonce-v1-001"},
			},
			HeaderAllowList: []string{"content-type", "x-trustplane-nonce"},
			Nonce:           "nonce-v1-001",
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = signed.Headers
}
```

`SignRequest` reads passport-bound fields from the passport and fails if caller-supplied consistency checks conflict. It does not infer or repair `aud`, `jti`, `iat`, `cnf.kid`, `cnf.key_binding`, or `cnf.public_key_b64url`.

## Conformance Posture

`testdata/conformance/v1` contains public-safe contract vectors copied from the TrustPlane Auth reference. Tests assert exact canonical transcript lines, transcript SHA-256 values, and body SHA-256 values.

## Security Rule

This SDK signs only the verifier-rebuilt request transcript. Raw local signing is software-only and requires an Ed25519 private key whose public key exactly matches the passport `cnf.public_key_b64url` claim.
