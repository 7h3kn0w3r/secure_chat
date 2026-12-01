package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// MessageEnvelope represents an encrypted message relay envelope.
// Crucial: The backend ONLY ever stores and relays ciphertext. It has no key material
// and never attempts or is capable of decrypting message contents.
type MessageEnvelope struct {
	ID                string `json:"id"`
	SenderIdentity    string `json:"sender_identity"`
	RecipientIdentity string `json:"recipient_identity"`
	Sequence          int64  `json:"sequence"`
	Nonce             string `json:"nonce"`
	Ciphertext        string `json:"ciphertext"`
	CreatedAt         int64  `json:"created_at"`
}

var (
	ErrNotFound      = errors.New("record not found")
	ErrQueueLimit    = errors.New("recipient queue limit exceeded")
	ErrPayloadTooBig = errors.New("message payload exceeds 4KB limit")
)

const (
	MaxQueuePerRecipient = 1000
	MaxPayloadBytes      = 4096
	MessageTTL           = 7 * 24 * time.Hour
)

// PeerInfo represents a public relay directory entry (identity fingerprint + optional nickname).
type PeerInfo struct {
	Identity string `json:"identity"`
	Name     string `json:"name"`
	LastSeen int64  `json:"last_seen"`
}

// Store defines operations for transient message queue and prekey storage.
type Store interface {
	PutPreKey(identityKey string, bundle []byte) error
	GetPreKey(identityKey string) ([]byte, error)
	ListPeers() ([]PeerInfo, error)
	EnqueueMessage(msg *MessageEnvelope) error
	GetMessages(recipientKey string) ([]*MessageEnvelope, error)
	DeleteMessage(id string, recipientKey string) error
	InspectRawData() ([]byte, error)
}

// MemoryStore provides a transient in-memory store enforcing ciphertext-at-rest.
type MemoryStore struct {
	mu       sync.RWMutex
	prekeys  map[string][]byte
	peers    map[string]PeerInfo
	messages map[string][]*MessageEnvelope // keyed by RecipientIdentity
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		prekeys:  make(map[string][]byte),
		peers:    make(map[string]PeerInfo),
		messages: make(map[string][]*MessageEnvelope),
	}
}

func (s *MemoryStore) PutPreKey(identityKey string, bundle []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prekeys[identityKey] = append([]byte(nil), bundle...)
	name := extractPeerName(bundle)
	s.peers[identityKey] = PeerInfo{
		Identity: identityKey,
		Name:     name,
		LastSeen: time.Now().UnixMilli(),
	}
	return nil
}

func (s *MemoryStore) ListPeers() ([]PeerInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PeerInfo, 0, len(s.peers))
	for _, p := range s.peers {
		out = append(out, p)
	}
	return out, nil
}

func (s *MemoryStore) GetPreKey(identityKey string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, ok := s.prekeys[identityKey]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), b...), nil
}

func (s *MemoryStore) EnqueueMessage(msg *MessageEnvelope) error {
	if len(msg.Ciphertext) > MaxPayloadBytes*2 { // Base64 overhead
		return ErrPayloadTooBig
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	q := s.messages[msg.RecipientIdentity]
	if len(q) >= MaxQueuePerRecipient {
		return ErrQueueLimit
	}

	if msg.CreatedAt == 0 {
		msg.CreatedAt = time.Now().UnixMilli()
	}
	s.messages[msg.RecipientIdentity] = append(q, msg)
	return nil
}

func (s *MemoryStore) GetMessages(recipientKey string) ([]*MessageEnvelope, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	q, ok := s.messages[recipientKey]
	if !ok || len(q) == 0 {
		return []*MessageEnvelope{}, nil
	}

	out := make([]*MessageEnvelope, len(q))
	copy(out, q)
	return out, nil
}

func (s *MemoryStore) DeleteMessage(id string, recipientKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	q, ok := s.messages[recipientKey]
	if !ok {
		return ErrNotFound
	}

	filtered := make([]*MessageEnvelope, 0, len(q))
	found := false
	for _, m := range q {
		if m.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, m)
	}

	if !found {
		return ErrNotFound
	}

	s.messages[recipientKey] = filtered
	return nil
}

// InspectRawData dumps the raw stored data to verify ciphertext-only invariant.
func (s *MemoryStore) InspectRawData() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var buf []byte
	for _, q := range s.messages {
		for _, m := range q {
			buf = append(buf, []byte(fmt.Sprintf("%s:%s\n", m.ID, m.Ciphertext))...)
		}
	}
	return buf, nil
}

func extractPeerName(bundle []byte) string {
	var parsed map[string]interface{}
	if err := json.Unmarshal(bundle, &parsed); err == nil {
		if n, ok := parsed["display_name"].(string); ok {
			return n
		}
	}
	return ""
}
