package breezeauth

import (
	"errors"
	"fmt"
	"html"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	MinPasswordLength = 8
	// bcrypt only uses the first 72 bytes; longer input is rejected rather than silently truncated.
	MaxPasswordBytes = 72
	maxNameLength    = 100
	maxEmailLength   = 100
)

var (
	ErrInvalidUsername = errors.New("username must be 3-50 characters: lowercase letters, digits, '.', '_' or '-'")
	ErrInvalidEmail    = errors.New("email address is not valid")
	ErrInvalidName     = errors.New("name must be 1-100 characters")
	ErrWeakPassword    = errors.New("password is not acceptable")
)

// Username uses a strict allow-list, so it is safe in HTML without escaping (escaping would corrupt
// legitimate values and allow look-alike duplicates).
var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,49}$`)

func normalizeUsername(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !usernameRe.MatchString(s) {
		return "", ErrInvalidUsername
	}
	return s, nil
}

func normalizeEmail(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || len(s) > maxEmailLength {
		return "", ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s || addr.Name != "" {
		return "", ErrInvalidEmail
	}
	return s, nil
}

// normalizeName trims and HTML-escapes (stored-XSS defence); length is checked on the escaped
// form because that is what gets stored.
func normalizeName(s string) (string, error) {
	s = html.EscapeString(strings.TrimSpace(s))
	if n := utf8.RuneCountInString(s); n == 0 || n > maxNameLength {
		return "", ErrInvalidName
	}
	return s, nil
}

// validatePassword enforces length bounds and rejects passwords equal to the account identifiers.
func validatePassword(password string, identifiers ...string) error {
	if utf8.RuneCountInString(password) < MinPasswordLength {
		return fmt.Errorf("%w: minimum %d characters", ErrWeakPassword, MinPasswordLength)
	}
	if len(password) > MaxPasswordBytes {
		return fmt.Errorf("%w: maximum %d bytes", ErrWeakPassword, MaxPasswordBytes)
	}
	lp := strings.ToLower(password)
	for _, id := range identifiers {
		if id != "" && lp == strings.ToLower(id) {
			return fmt.Errorf("%w: must not equal your username or email", ErrWeakPassword)
		}
	}
	return nil
}
