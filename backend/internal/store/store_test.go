package store

import (
	"bytes"
	"testing"
)

func TestCiphertextOnlyStorage(t *testing.T) {
	s := NewMemoryStore()

	plaintextSecret := "TOP SECRET PLAINTEXT THAT MUST NEVER BE STORED"
	ciphertext := "dGhpcyBpcyBhbiBlbmNyeXB0ZWQgYmxvYgo=" // mock ciphertext

	env := &MessageEnvelope{
		ID:                "msg-1",
		SenderIdentity:    "alice-identity-fp",
		RecipientIdentity: "bob-identity-fp",
		Sequence:          1,
		Nonce:             "1234567890abcdef",
		Ciphertext:        ciphertext,
	}

	if err := s.EnqueueMessage(env); err != nil {
		t.Fatalf("enqueue failed: %v", err)
	}

	raw, err := s.InspectRawData()
	if err != nil {
		t.Fatalf("inspect raw data failed: %v", err)
	}

	if bytes.Contains(raw, []byte(plaintextSecret)) {
		t.Fatalf("SECURITY VIOLATION: Plaintext found in backend datastore!")
	}

	if !bytes.Contains(raw, []byte(ciphertext)) {
		t.Fatalf("Expected ciphertext not found in backend datastore")
	}

	msgs, err := s.GetMessages("bob-identity-fp")
	if err != nil || len(msgs) != 1 {
		t.Fatalf("get messages failed: %v, count=%d", err, len(msgs))
	}

	if err := s.DeleteMessage("msg-1", "bob-identity-fp"); err != nil {
		t.Fatalf("delete message failed: %v", err)
	}

	msgsAfter, _ := s.GetMessages("bob-identity-fp")
	if len(msgsAfter) != 0 {
		t.Fatalf("expected queue to be empty after delete, got %d", len(msgsAfter))
	}
}
