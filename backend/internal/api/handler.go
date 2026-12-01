package api

import (
	"encoding/json"
	"io"
	"net/http"

	"chat.secure/backend/internal/ratelimit"
	"chat.secure/backend/internal/store"
)

type Handler struct {
	store   store.Store
	limiter *ratelimit.RateLimiter
}

func NewHandler(s store.Store) *Handler {
	// 60 requests capacity, 10 req/s refill per identity
	return &Handler{
		store:   s,
		limiter: ratelimit.NewRateLimiter(60, 10),
	}
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/prekeys", h.handlePrekeys)
	mux.HandleFunc("/api/v1/peers", h.handlePeers)
	mux.HandleFunc("/api/v1/messages", h.handleMessages)
}

func (h *Handler) handlePeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peers, err := h.store.ListPeers()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(peers)
}

func (h *Handler) handlePrekeys(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		identity := r.URL.Query().Get("identity")
		if identity == "" {
			http.Error(w, "missing identity query parameter", http.StatusBadRequest)
			return
		}
		if !h.limiter.Allow(identity) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		if err != nil || len(body) == 0 {
			http.Error(w, "invalid prekey body", http.StatusBadRequest)
			return
		}

		if err := h.store.PutPreKey(identity, body); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)

	case http.MethodGet:
		identity := r.URL.Query().Get("identity")
		if identity == "" {
			http.Error(w, "missing identity query parameter", http.StatusBadRequest)
			return
		}
		bundle, err := h.store.GetPreKey(identity)
		if err != nil {
			http.Error(w, "prekey not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(bundle)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleMessages(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var env store.MessageEnvelope
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&env); err != nil {
			http.Error(w, "invalid JSON payload", http.StatusBadRequest)
			return
		}

		if env.RecipientIdentity == "" || env.Ciphertext == "" {
			http.Error(w, "missing recipient_identity or ciphertext", http.StatusBadRequest)
			return
		}

		if !h.limiter.Allow(env.SenderIdentity) {
			http.Error(w, "sender rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		if err := h.store.EnqueueMessage(&env); err != nil {
			if err == store.ErrPayloadTooBig {
				http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)

	case http.MethodGet:
		recipient := r.URL.Query().Get("recipient")
		if recipient == "" {
			http.Error(w, "missing recipient parameter", http.StatusBadRequest)
			return
		}

		if !h.limiter.Allow(recipient) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		msgs, err := h.store.GetMessages(recipient)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(msgs)

	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		recipient := r.URL.Query().Get("recipient")
		if id == "" || recipient == "" {
			http.Error(w, "missing id or recipient parameter", http.StatusBadRequest)
			return
		}

		if err := h.store.DeleteMessage(id, recipient); err != nil {
			http.Error(w, "message not found", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
