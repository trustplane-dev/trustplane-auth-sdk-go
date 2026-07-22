# Current caller parity

This SDK implements the application-facing portions of the current TrustPlane CLI and Control key-grant contract.

| Capability | SDK API |
| --- | --- |
| Generate/import/export local software key | `GenerateLocalEd25519Key`, `ParsePrivateKeyBase64URL`, `ExportLocalEd25519Key` |
| Issue short-lived local passport | `IssuePassport` |
| Canonical body/query/header transcript | `BuildRequest` |
| Raw passport-bound proof | `SignRequest` |
| Active key-grant profile validation | `SigningProfile.ValidateActive` |
| Route-safe signed HTTP request | `ProtectedClient.Prepare`, `ProtectedClient.Do` |
| Public TA-G1 auto-enrollment protocol | `EnrollmentClient.Enroll` plus an application proof callback |
| JWT, AWS IID, Azure IMDS proof values | enrollment proof helpers |
| Broker IPC v1 caller | `BuildBrokerRequest`, `CallBroker`, `BrokerHeaders` |

Operator-only verification, bundle authoring/signing, runtime startup, and deployment commands are deliberately excluded because they are not caller SDK operations.

Provider credential acquisition is injected because Kubernetes, CI, SPIFFE, and cloud identity libraries differ by host environment. The SDK validates the server-bound requirement and owns challenge, PoP, submission, retry, bounded response handling, capability polling, and activation status normalization.
