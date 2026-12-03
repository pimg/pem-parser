package app

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func TestHandle_PQCCertificateRequest(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/mldsa65_csr.pem")
	if err != nil {
		t.Fatal(err)
	}

	out, err := NewPEMHandler().Handle(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("expected 1 block, got %d", len(out))
	}

	got := out[0]
	if got.Type != "CERTIFICATE REQUEST" {
		t.Errorf("Type = %q, want CERTIFICATE REQUEST", got.Type)
	}
	if got.PublicKey.Type != "ML-DSA-65" {
		t.Errorf("PublicKey.Type = %q, want ML-DSA-65", got.PublicKey.Type)
	}
	if got.DistinguishedName.CommonName != "example.com" {
		t.Errorf("CommonName = %q, want example.com", got.DistinguishedName.CommonName)
	}
	if !strings.Contains(got.Raw, "ML-DSA-65") {
		t.Errorf("Raw does not mention ML-DSA-65:\n%s", got.Raw)
	}
}

func TestHandle_CertificatePublicKeyType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		der      func(t *testing.T) []byte
		wantType string
	}{
		{"ML-DSA-44", signedCert(mldsaKey(mldsa.MLDSA44())), "ML-DSA-44"},
		{"ML-DSA-65", signedCert(mldsaKey(mldsa.MLDSA65())), "ML-DSA-65"},
		{"ML-DSA-87", signedCert(mldsaKey(mldsa.MLDSA87())), "ML-DSA-87"},
		{"SLH-DSA", certWithSPKIOID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}), "SLH-DSA-SHA2-128s"},
		{"ML-KEM", certWithSPKIOID(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}), "ML-KEM-768"},
		{"composite", certWithSPKIOID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 45}), "MLDSA65-ECDSA-P256-SHA512"},
		{"unknown OID", certWithSPKIOID(asn1.ObjectIdentifier{1, 2, 3, 4}), "1.2.3.4"},
		{"ECDSA", signedCert(ecdsaKey), "ECDSA"},
		{"RSA", signedCert(rsaKey), "RSA"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tt.der(t)})
			out, err := NewPEMHandler().Handle(raw)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := out[0].PublicKey.Type; got != tt.wantType {
				t.Errorf("PublicKey.Type = %q, want %q", got, tt.wantType)
			}
			if out[0].Raw == "" {
				t.Error("Raw is empty")
			}
		})
	}
}

func mldsaKey(params mldsa.Parameters) func(t *testing.T) crypto.Signer {
	return func(t *testing.T) crypto.Signer {
		t.Helper()
		k, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
}

func ecdsaKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func certTemplate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pqc.example.com"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
}

// signedCert returns a self-signed certificate for a key the standard library can sign with.
func signedCert(newKey func(t *testing.T) crypto.Signer) func(t *testing.T) []byte {
	return func(t *testing.T) []byte {
		t.Helper()
		key := newKey(t)
		tmpl := certTemplate()
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
}

// certWithSPKIOID returns a certificate whose public key uses the given algorithm OID.
// It starts from an ECDSA-signed certificate and swaps the SubjectPublicKeyInfo; the
// signature becomes invalid, which does not matter because parsing does not verify it.
func certWithSPKIOID(oid asn1.ObjectIdentifier) func(t *testing.T) []byte {
	return func(t *testing.T) []byte {
		t.Helper()
		der := signedCert(ecdsaKey)(t)

		var cert struct {
			TBS                asn1.RawValue
			SignatureAlgorithm pkix.AlgorithmIdentifier
			Signature          asn1.BitString
		}
		if _, err := asn1.Unmarshal(der, &cert); err != nil {
			t.Fatal(err)
		}

		var tbs struct {
			Version            int `asn1:"optional,explicit,default:0,tag:0"`
			SerialNumber       *big.Int
			SignatureAlgorithm pkix.AlgorithmIdentifier
			Issuer             asn1.RawValue
			Validity           asn1.RawValue
			Subject            asn1.RawValue
			PublicKey          subjectPublicKeyInfo
		}
		if _, err := asn1.Unmarshal(cert.TBS.FullBytes, &tbs); err != nil {
			t.Fatal(err)
		}
		tbs.PublicKey = subjectPublicKeyInfo{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
			PublicKey: asn1.BitString{Bytes: make([]byte, 64), BitLength: 64 * 8},
		}

		tbsDER, err := asn1.Marshal(tbs)
		if err != nil {
			t.Fatal(err)
		}
		cert.TBS = asn1.RawValue{FullBytes: tbsDER}
		out, err := asn1.Marshal(cert)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
}
