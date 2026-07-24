package trustplane

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestEnrollmentKeyRotationTranscriptMatchesFrozenFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/enrollment-key-rotation-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		ChallengeID    string `json:"challenge_id"`
		Nonce          string `json:"nonce"`
		Policy         string `json:"enrollment_policy_ref"`
		Revision       string `json:"source_revision_id"`
		Client         string `json:"client_id"`
		Fleet          string `json:"auth_fleet_id"`
		Site           string `json:"auth_site_id"`
		Target         string `json:"target_distribution_target_id"`
		OldKey         string `json:"old_key_id"`
		OldFingerprint string `json:"old_key_fingerprint_sha256"`
		NewKey         string `json:"new_public_key_b64url"`
		IssuedAt       string `json:"issued_at"`
		ExpiresAt      string `json:"expires_at"`
		ProofIdentity  string `json:"proof_identity_sha256"`
		ProofDigest    string `json:"proof_digest_sha256"`
		Transcript     string `json:"transcript_utf8"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	issued, _ := time.Parse(time.RFC3339, f.IssuedAt)
	expires, _ := time.Parse(time.RFC3339, f.ExpiresAt)
	challenge := EnrollmentKeyRotationChallenge{EnrollmentChallenge: EnrollmentChallenge{ChallengeID: f.ChallengeID, Nonce: f.Nonce, EnrollmentPolicyRef: f.Policy, SourceRevisionID: f.Revision}, OldKeyID: f.OldKey, OldKeyFingerprintSHA256: f.OldFingerprint, TargetDistributionTargetID: f.Target, ClientID: f.Client, AuthFleetID: f.Fleet, AuthSiteID: f.Site}
	if got := string(EnrollmentKeyRotationTranscript(challenge, f.NewKey, issued, expires, f.ProofDigest, f.ProofIdentity)); got != f.Transcript {
		t.Fatalf("rotation transcript mismatch\n got: %q\nwant: %q", got, f.Transcript)
	}
}
