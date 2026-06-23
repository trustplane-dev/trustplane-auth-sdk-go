// Package trustplane provides caller-side helpers for building and signing
// TrustPlane Auth request transcripts.
//
// The package name is trustplane to keep imports idiomatic and avoid repeating
// "sdk" at call sites:
//
//	import trustplane "github.com/trustplane-dev/trustplane-auth-sdk-go"
//
// This package intentionally does not contain verifier, broker, policy,
// adapter, enrollment, deployment, or Control-plane code.
package trustplane
