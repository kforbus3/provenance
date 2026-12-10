package auth

import (
	"crypto/tls"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// The ACS trusts nothing but an assertion the IdP signed. Nothing tested that
// path through the library itself, so a gosaml2 upgrade -- this one is a
// security release -- could have changed what it accepts without a test
// noticing. These run Provenance's own SP configuration (samlSP) against a
// response signed by a test IdP, then against tampered and unsigned copies.

const testIdP = "urn:test-idp"

// What the test IdP signs: the whole Response (Okta and Entra ID by default), the
// assertion alone (ADFS by default), or nothing.
type signMode int

const (
	signNothing signMode = iota
	signResponse
	signAssertion
)

// samlResponse returns a SAML Response for nameID, signed as mode says with the
// IdP key pair. tamper, when set, edits the document after signing.
func samlResponse(t *testing.T, h *Handler, c samlConfig, keyPEM, certPEM, nameID string, mode signMode, tamper func(*etree.Document)) string {
	t.Helper()
	now := time.Now().UTC()
	ts := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	acs, audience := h.samlACSURL(), h.spEntityID(c)
	assertionXML := `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assert-` + nameID + `" Version="2.0" IssueInstant="` + ts(0) + `">` +
		`<saml:Issuer>` + testIdP + `</saml:Issuer>` +
		`<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">` + nameID + `</saml:NameID>` +
		`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
		`<saml:SubjectConfirmationData NotOnOrAfter="` + ts(5*time.Minute) + `" Recipient="` + acs + `"/>` +
		`</saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions NotBefore="` + ts(-time.Minute) + `" NotOnOrAfter="` + ts(5*time.Minute) + `">` +
		`<saml:AudienceRestriction><saml:Audience>` + audience + `</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
		`<saml:AuthnStatement AuthnInstant="` + ts(0) + `" SessionIndex="_s1"><saml:AuthnContext>` +
		`<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef>` +
		`</saml:AuthnContext></saml:AuthnStatement>` +
		`<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>` + nameID + `@example.test</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>` +
		`</saml:Assertion>`

	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	signer := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(pair))
	// Exclusive canonicalisation, as IdPs sign with: the signature must survive
	// the signed element moving under a parent with namespaces of its own.
	signer.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")

	// The assertion is built as a document of its own so that, when it alone is
	// signed, its canonical form carries its own namespaces, as an IdP's does.
	assertion := etree.NewDocument()
	if err := assertion.ReadFromString(assertionXML); err != nil {
		t.Fatalf("parse assertion: %v", err)
	}
	assertionEl := assertion.Root()
	if mode == signAssertion {
		if assertionEl, err = signer.SignEnveloped(assertionEl); err != nil {
			t.Fatalf("sign assertion: %v", err)
		}
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="_resp-` + nameID + `" Version="2.0" IssueInstant="` + ts(0) + `" Destination="` + acs + `">` +
		`<saml:Issuer>` + testIdP + `</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
		`</samlp:Response>`); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	doc.Root().AddChild(assertionEl)
	if mode == signResponse {
		signed, err := signer.SignEnveloped(doc.Root())
		if err != nil {
			t.Fatalf("sign response: %v", err)
		}
		doc.SetRoot(signed)
	}
	if tamper != nil {
		tamper(doc)
	}
	out, err := doc.WriteToString()
	if err != nil {
		t.Fatalf("serialise: %v", err)
	}
	return base64.StdEncoding.EncodeToString([]byte(out))
}

func samlTestSetup(t *testing.T) (*Handler, samlConfig, string, string) {
	t.Helper()
	h := samlTestHandler([]byte("unit-test-passphrase"))
	keyPEM, certPEM := selfSignedRSA(t)
	c := samlConfig{Enabled: true, IdPSSOURL: "https://idp.example/sso", IdPEntityID: testIdP, IdPCertificate: certPEM}
	return h, c, keyPEM, certPEM
}

var signModes = map[string]signMode{"response signed": signResponse, "assertion signed": signAssertion}

func TestSAMLAcceptsWhatTheIdPSigned(t *testing.T) {
	for name, mode := range signModes {
		t.Run(name, func(t *testing.T) {
			h, c, keyPEM, certPEM := samlTestSetup(t)
			sp, err := h.samlSP(c)
			if err != nil {
				t.Fatal(err)
			}
			info, err := sp.RetrieveAssertionInfo(samlResponse(t, h, c, keyPEM, certPEM, "alice", mode, nil))
			if err != nil {
				t.Fatalf("a correctly signed response was refused: %v", err)
			}
			if info.NameID != "alice" {
				t.Errorf("NameID = %q", info.NameID)
			}
			if info.WarningInfo != nil && (info.WarningInfo.InvalidTime || info.WarningInfo.NotInAudience) {
				t.Errorf("the ACS would refuse it: %+v", info.WarningInfo)
			}
			if len(info.Assertions) != 1 || info.Assertions[0].ID != "_assert-alice" {
				t.Errorf("assertion ID (the replay cache keys on it) not surfaced: %+v", info.Assertions)
			}
		})
	}
}

func TestSAMLRefusesATamperedAssertion(t *testing.T) {
	for name, mode := range signModes {
		t.Run(name, func(t *testing.T) {
			h, c, keyPEM, certPEM := samlTestSetup(t)
			sp, _ := h.samlSP(c)
			// Signed for alice, then edited to say mallory: the digest no longer matches.
			resp := samlResponse(t, h, c, keyPEM, certPEM, "alice", mode, func(d *etree.Document) {
				d.FindElement("//Assertion/Subject/NameID").SetText("mallory")
			})
			if info, err := sp.RetrieveAssertionInfo(resp); err == nil {
				t.Fatalf("an assertion edited after signing was accepted as %q", info.NameID)
			}
		})
	}
}

func TestSAMLRefusesAnUnsignedResponse(t *testing.T) {
	h, c, keyPEM, certPEM := samlTestSetup(t)
	sp, _ := h.samlSP(c)
	if info, err := sp.RetrieveAssertionInfo(samlResponse(t, h, c, keyPEM, certPEM, "alice", signNothing, nil)); err == nil {
		t.Fatalf("an unsigned response was accepted as %q", info.NameID)
	}
}

func TestSAMLRefusesASignatureByAnotherKey(t *testing.T) {
	for name, mode := range signModes {
		t.Run(name, func(t *testing.T) {
			h, c, _, _ := samlTestSetup(t)
			sp, _ := h.samlSP(c)
			otherKey, otherCert := selfSignedRSA(t) // not the IdP certificate the SP trusts
			if info, err := sp.RetrieveAssertionInfo(samlResponse(t, h, c, otherKey, otherCert, "alice", mode, nil)); err == nil {
				t.Fatalf("a response signed by an untrusted key was accepted as %q", info.NameID)
			}
		})
	}
}

// Signature wrapping: an unsigned assertion for someone else placed beside the
// signed one. The SP must refuse the response or ignore the intruder; it must
// never hand back the unsigned subject.
func TestSAMLRefusesAWrappedAssertion(t *testing.T) {
	for name, mode := range signModes {
		t.Run(name, func(t *testing.T) {
			h, c, keyPEM, certPEM := samlTestSetup(t)
			sp, _ := h.samlSP(c)
			resp := samlResponse(t, h, c, keyPEM, certPEM, "alice", mode, func(d *etree.Document) {
				signed := d.FindElement("//Assertion")
				evil := signed.Copy()
				evil.CreateAttr("ID", "_evil")
				if sig := evil.FindElement("Signature"); sig != nil {
					evil.RemoveChild(sig)
				}
				evil.FindElement("Subject/NameID").SetText("mallory")
				signed.Parent().InsertChildAt(signed.Index(), evil)
			})
			info, err := sp.RetrieveAssertionInfo(resp)
			if err == nil && strings.EqualFold(info.NameID, "mallory") {
				t.Fatal("a wrapped, unsigned assertion was trusted")
			}
		})
	}
}
