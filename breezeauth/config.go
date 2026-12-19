package breezeauth

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// MinJWTSecretLength is the minimum JWTSecret length in bytes (HS256 needs a 256-bit key).
const MinJWTSecretLength = 32

// ErrWeakJWTSecret is returned when JWTSecret is empty, too short or a known placeholder.
var ErrWeakJWTSecret = errors.New("breezeauth: weak JWT secret")

// Config defines settings for the Breeze authentication system
type Config struct {
	JWTSecret                   string
	JWTExpiration               time.Duration
	JWTRememberMeExpiration     time.Duration
	MaxFailedLoginAttempts      int // Gagal per identifier+IP sebelum dikunci
	AccountLockThreshold        int // Total gagal lintas IP sebelum akun disuspend (default MaxFailedLoginAttempts*5)
	SuspendDuration             time.Duration
	ResetTokenExpiration        time.Duration
	VerificationTokenExpiration time.Duration
	FrontendResetPasswordURL    string
	FrontendVerifyEmailURL      string
	Mailer                      Mailer
	RequireEmailVerification    bool
}

// DefaultConfig provides sensible production-ready defaults (using LogMailer)
func DefaultConfig() Config {
	return Config{
		JWTSecret:                   "", // wajib diisi pemanggil; lihat Config.Validate
		JWTExpiration:               24 * time.Hour,
		JWTRememberMeExpiration:     30 * 24 * time.Hour, // 30 hari jika remember me aktif
		MaxFailedLoginAttempts:      3,                   // Suspend setelah 3x gagal login
		SuspendDuration:             10 * time.Minute,    // Durasi suspend 10 menit
		ResetTokenExpiration:        60 * time.Minute,
		VerificationTokenExpiration: 24 * time.Hour,
		FrontendResetPasswordURL:    "http://localhost:3000/reset-password",
		FrontendVerifyEmailURL:      "http://localhost:3000/verify-email",
		Mailer:                      NewLogMailer(),
		RequireEmailVerification:    false,
	}
}


// Validate checks settings that must never fall back to defaults.
func (c Config) Validate() error {
	secret := strings.TrimSpace(c.JWTSecret)
	switch {
	case secret == "":
		return fmt.Errorf("%w: JWTSecret is empty (generate one, e.g. `openssl rand -hex 32`)", ErrWeakJWTSecret)
	case len(c.JWTSecret) < MinJWTSecretLength:
		return fmt.Errorf("%w: JWTSecret must be at least %d bytes, got %d", ErrWeakJWTSecret, MinJWTSecretLength, len(c.JWTSecret))
	case strings.Contains(strings.ToLower(secret), "change-this"):
		return fmt.Errorf("%w: JWTSecret is still a placeholder value", ErrWeakJWTSecret)
	}
	return nil
}
