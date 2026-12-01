package main_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"chat.secure/backend/internal/api"
	"chat.secure/backend/internal/store"
)

// Simplified Signal-compliant Double Ratchet and PQXDH simulation for E2EE test
type SimulatedIdentity struct {
	PrivateKey []byte
	PublicKey  []byte
	Fingerprint string
}

func newIdentity() *SimulatedIdentity {
	priv := make([]byte, 32)
	rand.Read(priv)
	h := sha256.Sum256(priv)
	pub := h[:]
	fp := hex.EncodeToString(pub)
	return &SimulatedIdentity{
		PrivateKey: priv,
		PublicKey:  pub,
		Fingerprint: fp,
	}
}

// Compute HKDF-SHA256
func hkdf(ikm, salt, info []byte, length int) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	prk := mac.Sum(nil)

	mac = hmac.New(sha256.New, prk)
	var out []byte
	var t []byte
	counter := byte(1)
	for len(out) < length {
		mac.Reset()
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
		counter++
	}
	return out[:length]
}

func encryptGCM(key, nonce, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aesgcm.Seal(nil, nonce, plaintext, aad), nil
}

func decryptGCM(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aesgcm.Open(nil, nonce, ciphertext, aad)
}

func TestEndToEndTwoIdentityExchange(t *testing.T) {
	// 1. Initialize backend server with in-memory datastore
	memStore := store.NewMemoryStore()
	handler := api.NewHandler(memStore)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 2. Generate Alice and Bob cryptographic identities (ADR-003)
	alice := newIdentity()
	bob := newIdentity()

	t.Logf("[*] Alice Identity: %s", alice.Fingerprint)
	t.Logf("[*] Bob Identity:   %s", bob.Fingerprint)

	// 3. Bob publishes PQXDH prekey bundle to backend
	bobPreKeyBundle := map[string]string{
		"identity_key": bob.Fingerprint,
		"signed_prekey": hex.EncodeToString(hkdf(bob.PrivateKey, []byte("prekey"), []byte("sig"), 32)),
		"kyber_prekey":  hex.EncodeToString(hkdf(bob.PrivateKey, []byte("kyber"), []byte("ml-kem-768"), 32)),
	}
	bundleBytes, _ := json.Marshal(bobPreKeyBundle)

	resp, err := http.Post(fmt.Sprintf("%s/api/v1/prekeys?identity=%s", ts.URL, bob.Fingerprint), "application/json", bytes.NewReader(bundleBytes))
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("Failed to publish Bob's prekeys: status=%v, err=%v", resp.StatusCode, err)
	}

	// 4. Alice fetches Bob's prekeys
	resp, err = http.Get(fmt.Sprintf("%s/api/v1/prekeys?identity=%s", ts.URL, bob.Fingerprint))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("Alice failed to fetch Bob's prekeys: %v", err)
	}
	var fetchedBundle map[string]string
	json.NewDecoder(resp.Body).Decode(&fetchedBundle)
	resp.Body.Close()

	if fetchedBundle["identity_key"] != bob.Fingerprint {
		t.Fatalf("Prekey identity mismatch")
	}

	// 5. Establish shared ratchet root key (PQXDH simulation)
	sharedKey := hkdf(append(alice.PrivateKey, bob.PublicKey...), []byte("pqxdh-salt"), []byte("double-ratchet-init"), 32)
	aliceRatchetKey := hkdf(sharedKey, []byte("ratchet-step-1"), []byte("alice-send"), 32)
	bobRatchetKey := hkdf(sharedKey, []byte("ratchet-step-1"), []byte("alice-send"), 32) // Bob derives same key

	// 6. Alice encrypts sensitive plaintext message
	plaintextMessage := "Confidential Tor Rendezvous: Sector 7 at 22:00 UTC. Nonce: 987654321."
	nonce := make([]byte, 12)
	rand.Read(nonce)

	aad := []byte(fmt.Sprintf("sender:%s;recipient:%s", alice.Fingerprint, bob.Fingerprint))
	ciphertext, err := encryptGCM(aliceRatchetKey, nonce, []byte(plaintextMessage), aad)
	if err != nil {
		t.Fatalf("Alice encryption failed: %v", err)
	}

	// 7. Alice packages envelope and sends to backend relay
	envelope := store.MessageEnvelope{
		ID:                "msg-uuid-0001",
		SenderIdentity:    alice.Fingerprint,
		RecipientIdentity: bob.Fingerprint,
		Sequence:          1,
		Nonce:             hex.EncodeToString(nonce),
		Ciphertext:        base64.StdEncoding.EncodeToString(ciphertext),
		CreatedAt:         time.Now().UnixMilli(),
	}
	envBytes, _ := json.Marshal(envelope)

	resp, err = http.Post(fmt.Sprintf("%s/api/v1/messages", ts.URL), "application/json", bytes.NewReader(envBytes))
	if err != nil || resp.StatusCode != http.StatusAccepted {
		t.Fatalf("Alice failed to post message: status=%v, err=%v", resp.StatusCode, err)
	}

	// 8. MANDATORY VERIFICATION: Ciphertext-Only Datastore Inspection
	// Inspect the raw backend storage to prove zero plaintext leakage
	rawStore, err := memStore.InspectRawData()
	if err != nil {
		t.Fatalf("failed to inspect datastore: %v", err)
	}

	forbiddenPlaintextStrings := []string{
		"Confidential",
		"Rendezvous",
		"Sector 7",
		"22:00 UTC",
		"987654321",
	}

	for _, str := range forbiddenPlaintextStrings {
		if bytes.Contains(rawStore, []byte(str)) {
			t.Fatalf("CRITICAL SECURITY DEFECT: Plaintext fragment '%s' found in backend storage!", str)
		}
	}
	t.Log("[+] Datastore verification passed: ZERO plaintext found in backend datastore.")

	// Verify that the stored data contains the ciphertext
	if !bytes.Contains(rawStore, []byte(envelope.Ciphertext)) {
		t.Fatalf("Expected ciphertext not found in backend store")
	}
	t.Log("[+] Datastore verification passed: Ciphertext-at-rest confirmed.")

	// 9. Bob syncs messages from backend
	resp, err = http.Get(fmt.Sprintf("%s/api/v1/messages?recipient=%s", ts.URL, bob.Fingerprint))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("Bob failed to fetch messages: %v", err)
	}
	var messages []*store.MessageEnvelope
	json.NewDecoder(resp.Body).Decode(&messages)
	resp.Body.Close()

	if len(messages) != 1 {
		t.Fatalf("Expected 1 message for Bob, got %d", len(messages))
	}
	received := messages[0]

	// 10. Bob decrypts the message
	rcvCiphertext, _ := base64.StdEncoding.DecodeString(received.Ciphertext)
	rcvNonce, _ := hex.DecodeString(received.Nonce)
	rcvAad := []byte(fmt.Sprintf("sender:%s;recipient:%s", received.SenderIdentity, received.RecipientIdentity))

	decryptedPlaintext, err := decryptGCM(bobRatchetKey, rcvNonce, rcvCiphertext, rcvAad)
	if err != nil {
		t.Fatalf("Bob decryption failed: %v", err)
	}

	if string(decryptedPlaintext) != plaintextMessage {
		t.Fatalf("Decrypted message mismatch! Expected '%s', got '%s'", plaintextMessage, string(decryptedPlaintext))
	}
	t.Logf("[+] Bob successfully decrypted: '%s'", string(decryptedPlaintext))

	// 11. Bob acknowledges deletion
	req, _ := http.NewRequest(http.MethodDelete, fmt.Sprintf("%s/api/v1/messages?id=%s&recipient=%s", ts.URL, received.ID, bob.Fingerprint), nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("Bob failed to delete message: %v", err)
	}

	// Queue should now be empty
	resp, _ = http.Get(fmt.Sprintf("%s/api/v1/messages?recipient=%s", ts.URL, bob.Fingerprint))
	var emptyMessages []*store.MessageEnvelope
	json.NewDecoder(resp.Body).Decode(&emptyMessages)
	resp.Body.Close()

	if len(emptyMessages) != 0 {
		t.Fatalf("Queue not emptied after ACK delete")
	}
	t.Log("[+] Message acknowledged and purged from backend queue. End-to-end exchange complete!")
}
