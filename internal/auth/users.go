package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	errNotFound        = errors.New("not found")
	errExists          = errors.New("user already exists")
	errLastAdmin       = errors.New("at least one enabled admin must remain")
	errPasswordChanged = errors.New("password was changed by another request")
)

type userRecord struct {
	Name      string        `json:"name"`
	Role      Role          `json:"role"`
	Password  string        `json:"password"` // argon2id PHC string
	Disabled  bool          `json:"disabled,omitempty"`
	CreatedNs int64         `json:"created_ns"`
	Tokens    []tokenRecord `json:"tokens,omitempty"`
}

type tokenRecord struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Hash      string `json:"hash"` // SHA-256 of the token; tokens are random, not passwords
	CreatedNs int64  `json:"created_ns"`
	ExpiresNs int64  `json:"expires_ns,omitempty"`
}

// User is the API view of a user, without secrets.
type User struct {
	Name      string  `json:"name"`
	Role      Role    `json:"role"`
	Disabled  bool    `json:"disabled"`
	CreatedNs int64   `json:"created_ns"`
	Tokens    []Token `json:"tokens"`
}

// Token is the API view of an API token.
type Token struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedNs int64  `json:"created_ns"`
	ExpiresNs int64  `json:"expires_ns,omitempty"`
}

// userFile persists users as one JSON file, rewritten atomically on change.
type userFile struct {
	mu     sync.RWMutex
	path   string
	users  map[string]*userRecord
	tokens map[string]tokenRef // SHA-256 hex → owner
}

type tokenRef struct{ user, id string }

const maxNameLen = 64

var validName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func loadUsers(path string) (*userFile, error) {
	uf := &userFile{path: path, users: map[string]*userRecord{}}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		var doc struct{ Users []*userRecord }
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, u := range doc.Users {
			if !u.Role.valid() || !validName.MatchString(u.Name) {
				return nil, fmt.Errorf("%s: invalid user %q (role %q)", path, u.Name, u.Role)
			}
			uf.users[u.Name] = u
		}
	}
	uf.index()
	return uf, nil
}

func (uf *userFile) index() {
	uf.tokens = map[string]tokenRef{}
	for _, u := range uf.users {
		for _, t := range u.Tokens {
			uf.tokens[t.Hash] = tokenRef{u.Name, t.ID}
		}
	}
}

// save writes the users through a temporary file and rename. Callers hold mu.
func (uf *userFile) save() error {
	list := make([]*userRecord, 0, len(uf.users))
	for _, u := range uf.users {
		list = append(list, u)
	}
	slices.SortFunc(list, func(a, b *userRecord) int { return strings.Compare(a.Name, b.Name) })
	b, err := json.MarshalIndent(struct {
		Users []*userRecord `json:"users"`
	}{list}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(uf.path), ".users-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), uf.path)
	}
	uf.index()
	return err
}

// update applies fn to a copy of the users and saves it; nothing changes if
// fn or the save fails, or if no enabled admin would remain.
func (uf *userFile) update(fn func(users map[string]*userRecord) error) error {
	uf.mu.Lock()
	defer uf.mu.Unlock()
	next := make(map[string]*userRecord, len(uf.users))
	for k, u := range uf.users {
		c := *u
		c.Tokens = slices.Clone(u.Tokens)
		next[k] = &c
	}
	if err := fn(next); err != nil {
		return err
	}
	if !hasAdmin(next) {
		return errLastAdmin
	}
	prev := uf.users
	uf.users = next
	if err := uf.save(); err != nil {
		uf.users = prev
		uf.index()
		return err
	}
	return nil
}

func hasAdmin(users map[string]*userRecord) bool {
	for _, u := range users {
		if u.Role == RoleAdmin && !u.Disabled {
			return true
		}
	}
	return false
}

// get returns a copy of the enabled user name.
func (uf *userFile) get(name string) (userRecord, bool) {
	uf.mu.RLock()
	defer uf.mu.RUnlock()
	u, ok := uf.users[name]
	if !ok || u.Disabled {
		return userRecord{}, false
	}
	return *u, true
}

// byToken resolves an API token to its enabled, unexpired owner.
func (uf *userFile) byToken(secret string, now time.Time) (userRecord, string, bool) {
	uf.mu.RLock()
	defer uf.mu.RUnlock()
	ref, ok := uf.tokens[tokenHash(secret)]
	if !ok {
		return userRecord{}, "", false
	}
	u := uf.users[ref.user]
	if u.Disabled {
		return userRecord{}, "", false
	}
	for _, t := range u.Tokens {
		if t.ID == ref.id && (t.ExpiresNs == 0 || now.UnixNano() < t.ExpiresNs) {
			return *u, t.ID, true
		}
	}
	return userRecord{}, "", false
}

func (uf *userFile) list() []User {
	uf.mu.RLock()
	defer uf.mu.RUnlock()
	out := make([]User, 0, len(uf.users))
	for _, u := range uf.users {
		out = append(out, u.view())
	}
	slices.SortFunc(out, func(a, b User) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func (uf *userFile) empty() bool {
	uf.mu.RLock()
	defer uf.mu.RUnlock()
	return len(uf.users) == 0
}

func (u *userRecord) view() User {
	v := User{Name: u.Name, Role: u.Role, Disabled: u.Disabled, CreatedNs: u.CreatedNs, Tokens: []Token{}}
	for _, t := range u.Tokens {
		v.Tokens = append(v.Tokens, Token{ID: t.ID, Name: t.Name, CreatedNs: t.CreatedNs, ExpiresNs: t.ExpiresNs})
	}
	return v
}

func tokenHash(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}
