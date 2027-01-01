package piv

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

/* test cases:

# test the certificate chains:
x 1. test attestation cert not signed by the correct attestation signer
x 2. test the attestation signer is not signed by the yubico root

# test policy assertions:
1. touch policy (none, one, multiple)
2. keysources policy (generated, imported)
3. allowed slots (aut, sign, enc)
4. allowed card holder (none, one, multiple)
*/

// TestVerify_NotSignedByYubiCoRoot:
// TestVerify_NotSignedByOnDeviceAttestationKey:
//
// test the certificate chains. The signature chain of a yubikey attestation cert
// looks like:
//   yubico root ->
//     YubiKey PIV Attestation -> (this key+crt is stored on the yubikey)
//       Attestation Cert          (an attestation covering the key in one of the
//                                  slots on the yubikey)
//
func TestVerify_NotSignedByYubiCoRoot(t *testing.T) {
	rootA := fakeYubiRoot(t)
	rootB := fakeYubiRoot(t)
	signer := fakeAttestSigner(t, rootB)
	v := verifier{Root: rootA.Certificate}

	attestationCert := makePIVAttestationCert(t, signer, pivAttestation{})
	req := VerificationRequest{
		AttestCert:       attestationCert,
		AttestSignerCert: signer.Certificate,
	}

	_, err := v.verify(req)
	assert.NotNil(t, err)

	verifyErrs := err.(VerificationErrors)
	assert.Contains(t, verifyErrs, errors.New("attestation signer certificate is not signed by YubiCo PIV Root CA: crypto/rsa: verification error"))
}

func TestVerify_NotSignedByOnDeviceAttestationKey(t *testing.T) {
	root := fakeYubiRoot(t)
	signerA := fakeAttestSigner(t, root)
	signerB := fakeAttestSigner(t, root)
	v := verifier{Root: root.Certificate}

	attestationCert := makePIVAttestationCert(t, signerB, pivAttestation{})
	req := VerificationRequest{
		AttestCert:       attestationCert,
		AttestSignerCert: signerA.Certificate,
	}

	_, err := v.verify(req)
	assert.NotNil(t, err)

	verifyErrs := err.(VerificationErrors)
	assert.Contains(t, verifyErrs, errors.New("attestation certificate not signed by device's attestation signer key: crypto/rsa: verification error"))
}

func TestVerify_Policies(t *testing.T) {
	root := fakeYubiRoot(t)
	signer := fakeAttestSigner(t, root)
	v := verifier{Root: root.Certificate}

	// NOTE: all of these tests assume the signature chain is valid
	tests := []struct {
		name           string
		attestContents pivAttestation
		policy         Policy
		expectedErrs   *VerificationErrors
	}{
		{
			name:           "empty policies passes policy test",
			attestContents: pivAttestation{},
			policy:         Policy{},
			expectedErrs:   nil,
		},
		{
			name: "allowed touch policy passes policy test",
			attestContents: pivAttestation{
				touchpolicy: TouchPolicyAlways,
			},
			policy: Policy{
				AllowedTouchPolicies: []TouchPolicy{TouchPolicyAlways},
			},
			expectedErrs: nil,
		},
		{
			name: "dis-allowed touch policy fails policy test",
			attestContents: pivAttestation{
				touchpolicy: TouchPolicyNever,
			},
			policy: Policy{
				AllowedTouchPolicies: []TouchPolicy{TouchPolicyAlways},
			},
			expectedErrs: &VerificationErrors{errors.New("Touch Policy 'Never' is not allowed")},
		},
		{
			name: "allowed key slots passes policy test",
			attestContents: pivAttestation{
				slot: SlotSignature,
			},
			policy: Policy{
				AllowedSlots: []Slot{SlotSignature},
			},
			expectedErrs: nil,
		},
		{
			name: "disallowed key slots fails policy test",
			attestContents: pivAttestation{
				slot: SlotSignature,
			},
			policy: Policy{
				AllowedSlots: []Slot{SlotAuthenticate},
			},
			expectedErrs: &VerificationErrors{errors.New("Slot '9c' not allowed by policy")},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			attestationCert := makePIVAttestationCert(t, signer, tc.attestContents)

			req := VerificationRequest{
				AttestCert:       attestationCert,
				AttestSignerCert: signer.Certificate,
				Policy:           tc.policy,
			}
			_, err := v.verify(req)
			// spew.Dump(err)

			if tc.expectedErrs == nil {
				assert.Nil(t, err)
			} else {
				verifyErrs := err.(VerificationErrors)
				assert.Equal(t, *tc.expectedErrs, verifyErrs)
			}
		})
	}
}

// The certificates come from a real YubiKey 5C NFC with firmware 5.8.0. Its attestation signer
// is issued by "Yubico PIV Attestation B2 1".
func TestVerifyAttestation_YubiKeyFirmware580(t *testing.T) {
	signer := readCert(t, "testdata/yubikey-5.8.0/signer.pem")
	require.Equal(t, "Yubico PIV Attestation B2 1", signer.Issuer.CommonName)

	attestation, err := VerifyAttestation(VerificationRequest{
		AttestCert:       readCert(t, "testdata/yubikey-5.8.0/attestation.pem"),
		AttestSignerCert: signer,
	})
	require.NoError(t, err)
	assert.Equal(t, Version{5, 8, 0}, attestation.Version)
	assert.Equal(t, SlotAuthenticate, attestation.Slot)
}

func readCert(t *testing.T, path string) *x509.Certificate {
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	b, _ := pem.Decode(data)
	require.NotNil(t, b)
	cert, err := x509.ParseCertificate(b.Bytes)
	require.NoError(t, err)
	return cert
}

func TestPIVIntermediates(t *testing.T) {
	attestInt, err := yubicoAttestationIntermediateB()
	assert.NoError(t, err)

	ints, err := yubicoPIVIntermediates()
	assert.NoError(t, err)

	var names []string
	for _, c := range ints {
		names = append(names, c.Subject.CommonName)
		assert.NoError(t, verifySignature(attestInt, c), c.Subject.CommonName)
	}
	assert.Contains(t, names, "Yubico PIV Attestation B 1")
	assert.Contains(t, names, "Yubico PIV Attestation B2 1")
}

// Each rejected case breaks one link and keeps the other links valid. Every generated
// certificate at the same level has the same name, so only the signature check can reject it.
func TestVerifyNewCertChain(t *testing.T) {
	root := fakeYubiRoot(t)
	attestInt := fakeAttestSigner(t, root)
	intB1 := fakeAttestSigner(t, attestInt)
	intB2 := fakeAttestSigner(t, attestInt)

	otherRoot := fakeYubiRoot(t)
	otherAttestInt := fakeAttestSigner(t, otherRoot)
	otherInt := fakeAttestSigner(t, otherAttestInt)

	trustedInts := []*x509.Certificate{intB1.Certificate, intB2.Certificate}

	tests := []struct {
		name      string
		attestInt *x509.Certificate
		ints      []*x509.Certificate
		signer    *x509.Certificate
		valid     bool
	}{
		{
			name:      "signer issued by the first intermediate is accepted",
			attestInt: attestInt.Certificate,
			ints:      trustedInts,
			signer:    fakeAttestSigner(t, intB1).Certificate,
			valid:     true,
		},
		{
			name:      "signer issued by the second intermediate is accepted",
			attestInt: attestInt.Certificate,
			ints:      trustedInts,
			signer:    fakeAttestSigner(t, intB2).Certificate,
			valid:     true,
		},
		{
			name:      "attestation intermediate not signed by the root is rejected",
			attestInt: otherAttestInt.Certificate,
			ints:      []*x509.Certificate{otherInt.Certificate},
			signer:    fakeAttestSigner(t, otherInt).Certificate,
		},
		{
			name:      "PIV intermediate not signed by the attestation intermediate is rejected",
			attestInt: attestInt.Certificate,
			ints:      []*x509.Certificate{intB1.Certificate, otherInt.Certificate},
			signer:    fakeAttestSigner(t, otherInt).Certificate,
		},
		{
			name:      "signer not signed by a PIV intermediate is rejected",
			attestInt: attestInt.Certificate,
			ints:      trustedInts,
			signer:    fakeAttestSigner(t, otherInt).Certificate,
		},
		{
			name:      "signer issued directly by the attestation intermediate is rejected",
			attestInt: attestInt.Certificate,
			ints:      trustedInts,
			signer:    fakeAttestSigner(t, attestInt).Certificate,
		},
		{
			name:      "empty intermediate list is rejected",
			attestInt: attestInt.Certificate,
			signer:    fakeAttestSigner(t, intB1).Certificate,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyNewCertChain(root.Certificate, tc.attestInt, tc.ints, tc.signer)
			if tc.valid {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}
