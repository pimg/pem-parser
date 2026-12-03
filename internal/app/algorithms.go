package app

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
)

// pqcAlgorithmNames maps SubjectPublicKeyInfo algorithm OIDs of post-quantum
// (and composite) algorithms to human readable names. The Go standard library
// only recognises ML-DSA, and reports it without its parameter set.
var pqcAlgorithmNames = map[string]string{
	// ML-DSA, FIPS 204 / RFC 9881
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",

	// Pre-hash ML-DSA
	"2.16.840.1.101.3.4.3.32": "HashML-DSA-44",
	"2.16.840.1.101.3.4.3.33": "HashML-DSA-65",
	"2.16.840.1.101.3.4.3.34": "HashML-DSA-87",

	// SLH-DSA, FIPS 205 / RFC 9909
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",

	// Pre-hash SLH-DSA
	"2.16.840.1.101.3.4.3.35": "HashSLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.36": "HashSLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.37": "HashSLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.38": "HashSLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.39": "HashSLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.40": "HashSLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.41": "HashSLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.42": "HashSLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.43": "HashSLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.44": "HashSLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.45": "HashSLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.46": "HashSLH-DSA-SHAKE-256f",

	// ML-KEM, FIPS 203
	"2.16.840.1.101.3.4.4.1": "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2": "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3": "ML-KEM-1024",

	// Composite ML-DSA, RFC 10073
	"1.3.6.1.5.5.7.6.37": "MLDSA44-RSA2048-PSS-SHA256",
	"1.3.6.1.5.5.7.6.38": "MLDSA44-RSA2048-PKCS15-SHA256",
	"1.3.6.1.5.5.7.6.39": "MLDSA44-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.40": "MLDSA44-ECDSA-P256-SHA256",
	"1.3.6.1.5.5.7.6.41": "MLDSA65-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.42": "MLDSA65-RSA3072-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.43": "MLDSA65-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.44": "MLDSA65-RSA4096-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.45": "MLDSA65-ECDSA-P256-SHA512",
	"1.3.6.1.5.5.7.6.46": "MLDSA65-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.47": "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
	"1.3.6.1.5.5.7.6.48": "MLDSA65-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.49": "MLDSA87-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.50": "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
	"1.3.6.1.5.5.7.6.51": "MLDSA87-Ed448-SHAKE256",
	"1.3.6.1.5.5.7.6.52": "MLDSA87-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.53": "MLDSA87-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.54": "MLDSA87-ECDSA-P521-SHA512",
}

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// publicKeyAlgorithmName returns a human readable name for the public key
// algorithm of the given DER encoded SubjectPublicKeyInfo. PQC algorithms are
// named including their parameter set. Algorithms unknown to both this package
// and the standard library are reported by their dotted OID.
func publicKeyAlgorithmName(rawSPKI []byte, algo x509.PublicKeyAlgorithm) string {
	var spki subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(rawSPKI, &spki); err != nil {
		return algo.String()
	}

	oid := spki.Algorithm.Algorithm.String()
	if name, ok := pqcAlgorithmNames[oid]; ok {
		return name
	}
	if algo != x509.UnknownPublicKeyAlgorithm {
		return algo.String()
	}
	return oid
}
