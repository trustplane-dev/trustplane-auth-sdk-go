// Package trustplane provides caller-side helpers for building and signing
// TrustPlane Auth request transcripts.
//
// The package name is trustplane to keep imports idiomatic and avoid repeating
// "sdk" at call sites:
//
//	import trustplane "github.com/trustplane-dev/trustplane-auth-sdk-go"
//
// It also provides the caller side of public enrollment and broker IPC. This
// package intentionally does not contain verifier, broker runtime, policy,
// adapter, deployment, or Control administrative code.
package trustplane
