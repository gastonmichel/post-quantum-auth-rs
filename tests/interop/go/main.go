// The Go side of the interoperation tests (QA-1). tests/interop/run.sh runs it.
//
//	go run . sign <dir>                   writes go.jwks.json and go.jwt in <dir>
//	go run . verify <jwks file> <jwt file> verifies the token
//
// Only the signature primitive comes from the standard library (crypto/mldsa).
// The JWS framing and the claim checks are test code in this file. The program
// uses a fixed seed, deterministic signatures, a fixed time and no network.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	now       = 1796479391
	issuer    = "https://issuer.interop.example"
	audience  = "https://api.interop.example"
	tokenType = "at+jwt"
	alg       = "ML-DSA-65"
)

var b64 = base64.RawURLEncoding.Strict()

type jwk struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Pub string `json:"pub"`
	Kid string `json:"kid"`
	Use string `json:"use,omitempty"`
}

type header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type claims struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Aud any    `json:"aud"`
	Iat *int64 `json:"iat"`
	Exp *int64 `json:"exp"`
	Nbf *int64 `json:"nbf,omitempty"`
	Jti string `json:"jti"`
}

// thumbprint gives the JWK thumbprint of an AKP key (RFC 7638, RFC 9964 section 6).
func thumbprint(pub string) string {
	input := fmt.Sprintf(`{"alg":%q,"kty":"AKP","pub":%q}`, alg, pub)
	digest := sha256.Sum256([]byte(input))
	return b64.EncodeToString(digest[:])
}

func sign(dir string) error {
	seed := make([]byte, mldsa.PrivateKeySize)
	for i := range seed {
		seed[i] = byte(0x60 + i)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return err
	}
	pub := b64.EncodeToString(key.PublicKey().Bytes())
	kid := thumbprint(pub)
	set, err := json.Marshal(map[string][]jwk{"keys": {{Kty: "AKP", Alg: alg, Pub: pub, Kid: kid, Use: "sig"}}})
	if err != nil {
		return err
	}
	head, err := json.Marshal(header{Alg: alg, Kid: kid, Typ: tokenType})
	if err != nil {
		return err
	}
	iat, exp := int64(now), int64(now+300)
	body, err := json.Marshal(claims{Iss: issuer, Sub: "user-from-go", Aud: audience, Iat: &iat, Exp: &exp, Jti: "go-1"})
	if err != nil {
		return err
	}
	input := b64.EncodeToString(head) + "." + b64.EncodeToString(body)
	// The context string is empty (RFC 9964 section 5).
	signature, err := key.SignDeterministic([]byte(input), nil)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "go.jwks.json"), set, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "go.jwt"), []byte(input+"."+b64.EncodeToString(signature)), 0o600)
}

// strictDecode decodes JSON and refuses members that the type does not have.
func strictDecode(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func verifyToken(keys map[string]*mldsa.PublicKey, token string) (*claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("the token does not have three parts")
	}
	headBytes, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var head header
	if err := strictDecode(headBytes, &head); err != nil {
		return nil, err
	}
	if head.Alg != alg {
		return nil, fmt.Errorf("unexpected alg %q", head.Alg)
	}
	if head.Typ != tokenType {
		return nil, fmt.Errorf("unexpected typ %q", head.Typ)
	}
	key, ok := keys[head.Kid]
	if !ok {
		return nil, errors.New("unknown kid")
	}
	signature, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(key, []byte(parts[0]+"."+parts[1]), signature, nil); err != nil {
		return nil, err
	}
	bodyBytes, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var body claims
	if err := strictDecode(bodyBytes, &body); err != nil {
		return nil, err
	}
	if body.Iss != issuer {
		return nil, errors.New("unexpected iss")
	}
	if body.Aud != audience {
		return nil, errors.New("unexpected aud")
	}
	if body.Exp == nil || now >= *body.Exp {
		return nil, errors.New("the token is expired")
	}
	if body.Nbf != nil && *body.Nbf > now {
		return nil, errors.New("the token is not yet valid")
	}
	return &body, nil
}

func verify(jwksFile, jwtFile string) error {
	data, err := os.ReadFile(jwksFile)
	if err != nil {
		return err
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := strictDecode(data, &set); err != nil {
		return err
	}
	keys := map[string]*mldsa.PublicKey{}
	for _, item := range set.Keys {
		if item.Kty != "AKP" || item.Alg != alg {
			return errors.New("the key set has a key that is not an ML-DSA-65 AKP key")
		}
		raw, err := b64.DecodeString(item.Pub)
		if err != nil {
			return err
		}
		key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			return err
		}
		keys[item.Kid] = key
	}
	tokenBytes, err := os.ReadFile(jwtFile)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(tokenBytes))
	body, err := verifyToken(keys, token)
	if err != nil {
		return err
	}
	if *body.Exp != now+300 || body.Sub == "" {
		return errors.New("the claims of the token are not the expected claims")
	}

	cut := strings.LastIndex(token, ".") + 1
	first := "A"
	if token[cut] == 'A' {
		first = "B"
	}
	if _, err := verifyToken(keys, token[:cut]+first+token[cut+1:]); err == nil {
		return errors.New("the verifier did not refuse a changed signature")
	}
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "sign":
		err = sign(os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == "verify":
		err = verify(os.Args[2], os.Args[3])
	default:
		err = errors.New("usage: sign <dir> | verify <jwks file> <jwt file>")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
