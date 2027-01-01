package pgp

import (
	"crypto/x509"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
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
//     YubiKey OPGP Attestation -> (this key+crt is stored on the yubikey)
//       Attestation Cert          (an attestation covering the key in one of the
//                                  slots on the yubikey, eg: an Auth, Sign, or Encrypt key)
//
func TestVerify_NotSignedByYubiCoRoot(t *testing.T) {
	rootA := fakeYubiRoot(t)
	rootB := fakeYubiRoot(t)
	signer := fakeAttestSigner(t, rootB)
	v := verifier{Root: rootA.Certificate}

	attestationCert := makeOPGPAttestationCert(t, signer, opgpAttestation{})
	req := VerificationRequest{
		AttestCert:       attestationCert,
		AttestSignerCert: signer.Certificate,
	}

	_, err := v.verify(req)
	assert.NotNil(t, err)

	verifyErrs := err.(VerificationErrors)
	assert.Contains(t, verifyErrs, errors.New("attestation signer certificate is not signed by the YubiCo OpenPGP Root CA: crypto/rsa: verification error"))
}

func TestVerify_NotSignedByOnDeviceAttestationKey(t *testing.T) {
	root := fakeYubiRoot(t)
	signerA := fakeAttestSigner(t, root)
	signerB := fakeAttestSigner(t, root)
	v := verifier{Root: root.Certificate}

	attestationCert := makeOPGPAttestationCert(t, signerB, opgpAttestation{})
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
		attestContents opgpAttestation
		policy         Policy
		expectedErrs   *VerificationErrors
	}{
		{
			name:           "empty policies passes policy test",
			attestContents: opgpAttestation{},
			policy:         Policy{},
			expectedErrs:   nil,
		},
		{
			name: "allowed touch policy passes policy test",
			attestContents: opgpAttestation{
				touchpolicy: TouchPolicyPermanent,
			},
			policy: Policy{
				AllowedTouchPolicies: []TouchPolicy{TouchPolicyPermanent},
			},
			expectedErrs: nil,
		},
		{
			name: "dis-allowed touch policy fails policy test",
			attestContents: opgpAttestation{
				touchpolicy: TouchPolicyDisabled,
			},
			policy: Policy{
				AllowedTouchPolicies: []TouchPolicy{TouchPolicyEnabled},
			},
			expectedErrs: &VerificationErrors{errors.New("Touch Policy 'Disabled' is not allowed")},
		},
		{
			name: "allowed key source passes policy test",
			attestContents: opgpAttestation{
				keysource: KeysourceGenerated,
			},
			policy: Policy{
				AllowedKeySources: []Keysource{KeysourceGenerated},
			},
			expectedErrs: nil,
		},
		{
			name: "dis-allowed key source fails policy test",
			attestContents: opgpAttestation{
				keysource: KeysourceImported,
			},
			policy: Policy{
				AllowedKeySources: []Keysource{KeysourceGenerated},
			},
			expectedErrs: &VerificationErrors{errors.New("Key Source 'Imported' is not allowed")},
		},
		{
			name: "allowed key slots passes policy test",
			attestContents: opgpAttestation{
				slot: SlotEncrypt,
			},
			policy: Policy{
				AllowedSlots: []Slot{SlotEncrypt},
			},
			expectedErrs: nil,
		},
		{
			name: "disallowed key slots fails policy test",
			attestContents: opgpAttestation{
				slot: SlotEncrypt,
			},
			policy: Policy{
				AllowedSlots: []Slot{SlotAuthenticate},
			},
			expectedErrs: &VerificationErrors{errors.New("Slot 'ENC' not allowed by policy")},
		},
		{
			name: "allowed cardholder name passes policy test",
			attestContents: opgpAttestation{
				cardholder: "Alice Crypto",
			},
			policy: Policy{
				AllowedCardholders: []string{"Alice Crypto"},
			},
			expectedErrs: nil,
		},
		{
			name: "disallowed cardholder name fails policy test",
			attestContents: opgpAttestation{
				cardholder: "Bob Hacker",
			},
			policy: Policy{
				AllowedCardholders: []string{"Alice Crypto"},
			},
			expectedErrs: &VerificationErrors{errors.New("Unexpected cardholder 'Bob Hacker'")},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			attestationCert := makeOPGPAttestationCert(t, signer, tc.attestContents)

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

func TestOPGPIntermediates(t *testing.T) {
	attestInt, err := yubicoAttestationIntermediateB()
	assert.NoError(t, err)

	ints, err := yubicoOPGPIntermediates()
	assert.NoError(t, err)

	var names []string
	for _, c := range ints {
		names = append(names, c.Subject.CommonName)
		assert.NoError(t, verifySignature(attestInt, c), c.Subject.CommonName)
	}
	assert.Contains(t, names, "Yubico OPGP Attestation B 1")
	assert.Contains(t, names, "Yubico OPGP Attestation B2 1")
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
			name:      "OPGP intermediate not signed by the attestation intermediate is rejected",
			attestInt: attestInt.Certificate,
			ints:      []*x509.Certificate{intB1.Certificate, otherInt.Certificate},
			signer:    fakeAttestSigner(t, otherInt).Certificate,
		},
		{
			name:      "signer not signed by a OPGP intermediate is rejected",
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
