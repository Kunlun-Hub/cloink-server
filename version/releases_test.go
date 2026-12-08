package version

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublicReleaseAPIURLDefaultsToCloink(t *testing.T) {
	t.Setenv(EnvReleaseAPIURL, "")

	got, err := publicReleaseAPIURL()
	if err != nil {
		t.Fatal(err)
	}
	if got != DefaultReleaseAPIURL {
		t.Fatalf("unexpected default release URL: %s", got)
	}
}

func TestVerifyReleaseSignature(t *testing.T) {
	release := signedReleaseFixture()
	if err := VerifyReleaseSignature(release); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}

	release.Architecture = "arm64"
	if err := VerifyReleaseSignature(release); err == nil {
		t.Fatal("signature accepted after metadata tampering")
	}
}

func TestFetchPublicReleasesRejectsInvalidSignatures(t *testing.T) {
	valid := signedReleaseFixture()
	invalid := valid
	invalid.SHA256 = strings.Repeat("1", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]PublicRelease{invalid, valid})
	}))
	defer server.Close()
	t.Setenv(EnvReleaseAPIURL, server.URL)

	releases, err := FetchPublicReleases(context.Background(), "windows", "amd64", "stable", "0.77.2")
	if err != nil {
		t.Fatal(err)
	}
	if len(releases) != 1 || releases[0].Version != "0.77.2" {
		t.Fatalf("unexpected releases: %+v", releases)
	}
}

// A private deployment signs its own release metadata, so the key that
// clients verify against has to be replaceable without a fork of this file.
func TestVerifyReleaseSignatureWithBuildTimeOverride(t *testing.T) {
	t.Setenv(EnvUpdatePublicKey, "")
	_, privateKey, encoded := generateReleaseKeyPair(t)
	setUpdatePublicKeyOverride(t, encoded)

	release := signRelease(t, privateKey, signedReleaseFixture())
	if err := VerifyReleaseSignature(release); err != nil {
		t.Fatalf("signature from the overridden key rejected: %v", err)
	}

	// The embedded production key must no longer be trusted while the
	// override is in place.
	if err := VerifyReleaseSignature(signedReleaseFixture()); err == nil {
		t.Fatal("embedded key still accepted after the override was set")
	}
}

func TestVerifyReleaseSignatureWithEnvOverride(t *testing.T) {
	setUpdatePublicKeyOverride(t, "")
	_, privateKey, encoded := generateReleaseKeyPair(t)
	t.Setenv(EnvUpdatePublicKey, encoded)

	release := signRelease(t, privateKey, signedReleaseFixture())
	if err := VerifyReleaseSignature(release); err != nil {
		t.Fatalf("signature from the env-overridden key rejected: %v", err)
	}

	release.SHA256 = strings.Repeat("1", 64)
	if err := VerifyReleaseSignature(release); err == nil {
		t.Fatal("signature accepted after metadata tampering")
	}
}

func TestVerifyReleaseSignatureBuildOverrideWinsOverEnv(t *testing.T) {
	_, buildPrivateKey, buildEncoded := generateReleaseKeyPair(t)
	_, envPrivateKey, envEncoded := generateReleaseKeyPair(t)
	setUpdatePublicKeyOverride(t, buildEncoded)
	t.Setenv(EnvUpdatePublicKey, envEncoded)

	if err := VerifyReleaseSignature(signRelease(t, buildPrivateKey, signedReleaseFixture())); err != nil {
		t.Fatalf("build-time override ignored in favour of the env var: %v", err)
	}
	if err := VerifyReleaseSignature(signRelease(t, envPrivateKey, signedReleaseFixture())); err == nil {
		t.Fatal("env override took precedence over the build-time override")
	}
}

func TestVerifyReleaseSignatureWithoutOverrideRejectsForeignKey(t *testing.T) {
	setUpdatePublicKeyOverride(t, "")
	t.Setenv(EnvUpdatePublicKey, "")
	_, foreignPrivateKey, _ := generateReleaseKeyPair(t)

	if err := VerifyReleaseSignature(signedReleaseFixture()); err != nil {
		t.Fatalf("default key rejected the existing fixture: %v", err)
	}
	foreign := signRelease(t, foreignPrivateKey, signedReleaseFixture())
	if err := VerifyReleaseSignature(foreign); err == nil {
		t.Fatal("default key accepted a signature from a foreign key")
	}
}

func TestVerifyReleaseSignatureMalformedOverrides(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaDER, err := x509.MarshalPKIXPublicKey(&ecdsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		encoded string
		want    string
	}{
		{name: "malformed base64", encoded: "not base64!!", want: "decode"},
		{name: "base64 of garbage", encoded: base64.StdEncoding.EncodeToString([]byte("not DER")), want: "parse"},
		{name: "non-Ed25519 key", encoded: base64.StdEncoding.EncodeToString(ecdsaDER), want: "not Ed25519"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			setUpdatePublicKeyOverride(t, test.encoded)
			t.Setenv(EnvUpdatePublicKey, "")
			err := VerifyReleaseSignature(signedReleaseFixture())
			if err == nil {
				t.Fatal("malformed build-time override accepted")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("unexpected error for build-time override: %v", err)
			}

			setUpdatePublicKeyOverride(t, "")
			t.Setenv(EnvUpdatePublicKey, test.encoded)
			err = VerifyReleaseSignature(signedReleaseFixture())
			if err == nil {
				t.Fatal("malformed env override accepted")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("unexpected error for env override: %v", err)
			}
		})
	}
}

func generateReleaseKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey, privateKey, base64.StdEncoding.EncodeToString(der)
}

func signRelease(t *testing.T, privateKey ed25519.PrivateKey, release PublicRelease) PublicRelease {
	t.Helper()
	release.Signature = base64.StdEncoding.EncodeToString(
		ed25519.Sign(privateKey, ReleaseSignaturePayload(release)),
	)
	return release
}

func setUpdatePublicKeyOverride(t *testing.T, value string) {
	t.Helper()
	previous := UpdatePublicKeyBase64
	UpdatePublicKeyBase64 = value
	t.Cleanup(func() { UpdatePublicKeyBase64 = previous })
}

func signedReleaseFixture() PublicRelease {
	return PublicRelease{
		Version:      "0.77.2",
		Platform:     "windows",
		Architecture: "amd64",
		Channel:      "stable",
		DownloadURL:  "/api/version-releases/files/test",
		SHA256:       strings.Repeat("0", 64),
		Signature:    "yBTG63bjgMYpY28tsJK0keO33j04HjVKZ5MkPrTdMdqYjU+7OFHz4HrkSZAZN+YpFcR3aI1iHz5TpMYVwNoeCA==",
		IsLatest:     true,
	}
}
