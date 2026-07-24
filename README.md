# TrustPlane Auth SDK for Go

Caller-side Go SDK for TrustPlane Auth.

The source API supports:

- importing, exporting, and generating CLI-compatible Ed25519 software keys;
- issuing the short-lived `passport-v0.1` shape used by the current CLI;
- exact `transcript-v1` request signing;
- strict parsing and enforcement of active Control key-grant signing profiles;
- signed GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, and custom HTTP methods;
- TA-G1 public auto-enrollment (challenge, server-bound proof, key PoP, submission, retry, secret-capability polling, and runtime activation);
- proof-of-possession workload-profile resolution for an enrolled local Ed25519 key, with bounded caching and local route selection;
- compact JWT, AWS IID, and Azure IMDS enrollment proof values;
- broker IPC v1 request building, Unix-socket calls, and adapter-ready headers.

Published packages can lag source changes. Pin a verified release or use a local checkout when evaluating unreleased APIs.

## Install

Install a verified release with an explicit module version:

```sh
go get github.com/trustplane-dev/trustplane-auth-sdk-go@v0.2.2
```

## Signed request from a key grant

Control returns a safe signing profile for a specific active key grant. Decode that JSON into `SigningProfile`, load the corresponding local key, and let `ProtectedClient` issue a fresh passport and sign each request:

```go
var profile trustplane.SigningProfile // json.Unmarshal(Control response, &profile)
privateKey, err := trustplane.ParsePrivateKeyBase64URL(privateKeyFileContents)
if err != nil { /* handle */ }

client := trustplane.ProtectedClient{
    Profile: profile,
    PrivateKey: privateKey,
}

response, err := client.Do(
    context.Background(),
    profile.Method,
    "/orders/123?expand=items",
    nil,
    http.Header{"Accept": {"application/json"}},
)
```

The client rejects a method or path outside the exact Control profile. `PathPrefix` matching does not match sibling prefixes (`/api` never matches `/apix`). Exact route templates such as `/orders/{id}` require a concrete path such as `/orders/123`; template braces, encoded paths, dot segments, duplicate separators, and non-root trailing slashes fail before signing. Query-only targets such as `?expand=items` retain a literal profile path. Redirects are returned without forwarding TrustPlane credentials.

## Auto-enrollment

The Enrollment Policy reference is opaque. Control—not the SDK caller—selects the exact source, revision, proof mode, client, Auth Site, and runtime target.

```go
result, err := (&trustplane.EnrollmentClient{}).Enroll(ctx, trustplane.EnrollmentOptions{
    ControlURL: "https://control.example",
    EnrollmentPolicyRef: "enrpol_...",
    Provider: "kubernetes_service_account_oidc",
    PrivateKey: privateKey,
    ProofProvider: func(_ context.Context, challenge trustplane.EnrollmentChallenge) (trustplane.EnrollmentProof, error) {
        token, err := obtainAudienceBoundWorkloadToken(challenge.ExpectedAudience)
        return trustplane.JWTEnrollmentProof(token), err
    },
})
```

The safe result excludes the private key, proof, challenge nonce, PoP signature, and poll capability. Control enrollment requires HTTPS. Proof callbacks run only after the SDK validates Control's immutable source-revision and proof-encoding binding.

Provider credential acquisition remains application-owned: the callback can read a projected token, call cloud metadata with the challenge audience/nonce, or use a workload identity library. The SDK owns the complete Control protocol and supplies exact JWT, AWS IID, and Azure IMDS proof-value helpers. After Control accepts a submission, a polling deadline returns a safe `pending` result with its request ID rather than resubmitting proof material.

## Workload profile resolution

Once an enrolled key has been activated and the exact target configuration is
acknowledged, resolve its own public signing profiles without a Control Read
Token or manually supplied signing profile:

```go
resolved, err := (&trustplane.WorkloadProfileClient{}).Resolve(ctx, trustplane.WorkloadProfileOptions{
    ControlURL: "https://control.example",
    EnrollmentPolicyRef: "enrpol_...",
    KeyID: enrolledKeyID,
    PrivateKey: privateKey,
})
if err != nil { /* transient or safe generic public failure */ }
if resolved.State == "pending" { /* wait resolved.RetryAfter; do not re-enroll */ }
if resolved.State == "inactive_key" { /* enroll at most once with a new key */ }

profile, err := resolved.Select(http.MethodGet, "/api/customers")
if err != nil { /* no route, or ambiguous profile: fail closed */ }
client := trustplane.ProtectedClient{Profile: profile, PrivateKey: privateKey}
```

The resolver creates a server-issued single-use challenge, signs the frozen
`trustplane-workload-profile-resolution-pop-v1` UTF-8 transcript locally, and
only sends the signature. It validates the policy fingerprint, key binding,
`Cache-Control: no-store`, expiry/refresh boundaries, 128-profile response
bound, deterministic order, and the fixed 15-second pending retry header before exposing
profiles. The in-memory cache never outlives the earliest enrolled-key expiry,
profile expiry, or server refresh boundary.

## Broker mode

Use `BuildBrokerRequest`, `CallBroker`, and `BrokerHeaders` when key custody and signer selection belong to a local TrustPlane broker. The SDK is only an IPC caller; it does not embed a broker runtime.

## Scope boundary

This package does not embed a verifier, adapter, broker runtime, bundle policy engine, SPIFFE issuer, deployment code, Control administrative API, or Control data model. CLI-only operator and local-demo commands (`verify`, bundle mutation/signing, `auth-plane init`, `up`, and `demo`) remain outside a caller SDK.

Raw local signing is software-only. `remote_kms`, `hardware_local`, and `attested_workload` must be satisfied by an appropriate broker/signer path; the SDK does not relabel an exportable local key.
