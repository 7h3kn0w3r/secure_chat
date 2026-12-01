package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"chat.secure/backend/internal/store"
)

func TestAPIPrekeyEndpoints(t *testing.T) {
	s := store.NewMemoryStore()
	h := NewHandler(s)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	// 1. Missing identity on GET
	req := httptest.NewRequest(http.MethodGet, "/api/v1/prekeys", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing identity, got %d", w.Code)
	}

	// 2. Upload valid prekey
	body := []byte(`{"bundle":"test-key"}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/prekeys?identity=user1", bytes.NewReader(body))
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid upload, got %d", w.Code)
	}

	// 3. Fetch uploaded prekey
	req = httptest.NewRequest(http.MethodGet, "/api/v1/prekeys?identity=user1", nil)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for fetched prekey, got %d", w.Code)
	}
	if !bytes.Equal(w.Body.Bytes(), body) {
		t.Fatalf("prekey payload mismatch")
	}

	// 4. Fetch non-existent prekey
	req = httptest.NewRequest(http.MethodGet, "/api/v1/prekeys?identity=user-nonexistent", nil)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing prekey, got %d", w.Code)
	}
}

func TestAPIMessageOversizedPayload(t *testing.T) {
	s := store.NewMemoryStore()
	h := NewHandler(s)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	oversizedCiphertext := strings.Repeat("A", 10000)
	env := store.MessageEnvelope{
		SenderIdentity:    "alice",
		RecipientIdentity: "bob",
		Ciphertext:        oversizedCiphertext,
	}
	b, _ := json.Marshal(env)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/messages", bytes.NewReader(b))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Payload Too Large for >4KB message, got %d", w.Code)
	}
}
