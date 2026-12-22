package admin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

const SessionCookieName = "gateway_admin_session"

type adminSession struct {
	idBytes    []byte
	createdAt  time.Time
	lastActive time.Time
	expiresAt  time.Time
}

// SessionStore manages RAM-only 256-bit admin sessions with strict idle & absolute max TTLs
// and explicit byte-zeroing on logout, expiry, or shutdown.
type SessionStore struct {
	mu       sync.Mutex
	idleTTL  time.Duration
	maxTTL   time.Duration
	now      func() time.Time
	sessions map[string]*adminSession
}

// NewSessionStore constructs a RAM-only session store.
func NewSessionStore(idleTTL, maxTTL time.Duration) *SessionStore {
	if idleTTL <= 0 {
		idleTTL = 30 * time.Minute
	}
	if maxTTL <= 0 {
		maxTTL = 8 * time.Hour
	}
	if idleTTL > maxTTL {
		idleTTL = maxTTL
	}
	return &SessionStore{
		idleTTL:  idleTTL,
		maxTTL:   maxTTL,
		now:      time.Now,
		sessions: make(map[string]*adminSession),
	}
}

// Create mints a fresh 256-bit random session ID and stores it in RAM only.
func (s *SessionStore) Create() (string, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, errors.New("failed to generate admin session token")
	}
	id := hex.EncodeToString(raw)
	clear(raw)

	now := s.now().UTC()
	exp := now.Add(s.maxTTL)

	idCopy := []byte(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reapExpiredLocked(now)
	s.sessions[id] = &adminSession{
		idBytes:    idCopy,
		createdAt:  now,
		lastActive: now,
		expiresAt:  exp,
	}
	return id, exp, nil
}

// Validate checks whether token is active within both idleTTL and maxTTL.
// Expired sessions are immediately zeroed and evicted.
func (s *SessionStore) Validate(token string) (time.Time, bool) {
	if token == "" {
		return time.Time{}, false
	}
	now := s.now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[token]
	if !ok {
		return time.Time{}, false
	}
	if !now.Before(sess.expiresAt) || !now.Before(sess.lastActive.Add(s.idleTTL)) {
		clear(sess.idBytes)
		delete(s.sessions, token)
		return time.Time{}, false
	}
	sess.lastActive = now
	effectiveExp := sess.lastActive.Add(s.idleTTL)
	if sess.expiresAt.Before(effectiveExp) {
		effectiveExp = sess.expiresAt
	}
	return effectiveExp, true
}

// Revoke immediately zeroes and deletes a single session.
func (s *SessionStore) Revoke(token string) {
	if token == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[token]; ok {
		clear(sess.idBytes)
		delete(s.sessions, token)
	}
}

// Close zeroes and evicts every active admin session in RAM.
func (s *SessionStore) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, sess := range s.sessions {
		clear(sess.idBytes)
		delete(s.sessions, k)
	}
}

// ActiveCount returns the count of live RAM sessions (for tests/metrics).
func (s *SessionStore) ActiveCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reapExpiredLocked(s.now().UTC())
	return len(s.sessions)
}

func (s *SessionStore) reapExpiredLocked(now time.Time) {
	for k, sess := range s.sessions {
		if !now.Before(sess.expiresAt) || !now.Before(sess.lastActive.Add(s.idleTTL)) {
			clear(sess.idBytes)
			delete(s.sessions, k)
		}
	}
}
