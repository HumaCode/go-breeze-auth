package breezeauth

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
)

var (
	ErrUserNotFound           = errors.New("user not found")
	ErrInvalidCredentials      = errors.New("invalid identifier or password")
	ErrUserInactive           = errors.New("account is inactive")
	ErrAccountSuspended       = errors.New("account is temporarily suspended due to multiple failed login attempts")
	ErrEmailUnverified        = errors.New("email address has not been verified")
	ErrUsernameTaken          = errors.New("username is already taken")
	ErrEmailTaken             = errors.New("email is already registered")
	ErrInvalidOrExpiredToken  = errors.New("invalid or expired token")
	ErrInvalidCurrentPassword = errors.New("current password does not match")
	ErrEmptyFields            = errors.New("required fields cannot be empty")
	ErrForbidden              = errors.New("you do not have permission to perform this action")
	ErrInvalidRole            = errors.New("invalid role")
)

// DTOs for Auth actions
type RegisterRequest struct {
	Name     string `json:"name"`
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type LoginRequest struct {
	Identifier string `json:"identifier"` // Email or Username
	Password   string `json:"password"`
	RememberMe bool   `json:"remember_me"` // Jika true, durasi token diperpanjang (default 30 hari)
	ClientIP   string `json:"-"`           // Diisi server (bukan dari body). Throttle dihitung per identifier+IP.
}

// SuspendInfo detail status suspend untuk role dev / admin
type SuspendInfo struct {
	UserID              string     `json:"user_id"`
	Username            string     `json:"username"`
	Email               string     `json:"email"`
	IsActive            int        `json:"is_active"`
	IsSuspended         bool       `json:"is_suspended"`
	SuspendedUntil      *time.Time `json:"suspended_until,omitempty"`
	RemainingSeconds    int64      `json:"remaining_seconds,omitempty"`
	FailedLoginAttempts int        `json:"failed_login_attempts"`
	SuspendReason       string     `json:"suspend_reason"` // Keterangan tersembunyi
}

type ForgotPasswordRequest struct {
	Email string `json:"email"`
}

type ResetPasswordRequest struct {
	Email       string `json:"email"`
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

type VerifyEmailRequest struct {
	UserID string `json:"user_id"`
	Token  string `json:"token"`
}

type UpdateProfileRequest struct {
	Name     string `json:"name"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

type UpdatePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// Service provides all authentication workflows
type Service struct {
	db       *gorm.DB
	config   Config
	throttle *loginThrottle
}

var (
	dummyHashOnce sync.Once
	dummyHash     string
)

// burnPasswordCheck spends the same bcrypt time as a real check, so unknown
// identifiers are not distinguishable by response time.
func burnPasswordCheck(password string) {
	dummyHashOnce.Do(func() { dummyHash, _ = HashPassword("breezeauth-dummy-password") })
	_ = CheckPasswordHash(password, dummyHash)
}

// New initializes the Breeze Auth service. It panics if the config is invalid (weak or missing
// JWTSecret), so a misconfigured server fails at startup instead of issuing forgeable tokens.
// Use NewService to handle the error yourself.
func New(db *gorm.DB, cfg ...Config) *Service {
	s, err := NewService(db, cfg...)
	if err != nil {
		panic(err)
	}
	return s
}

// NewService is like New but returns the validation error instead of panicking.
// With no cfg, DefaultConfig is used, which has no JWTSecret and therefore always fails validation.
func NewService(db *gorm.DB, cfg ...Config) (*Service, error) {
	c := DefaultConfig()
	if len(cfg) > 0 {
		c = cfg[0]
		if c.JWTExpiration <= 0 {
			c.JWTExpiration = 24 * time.Hour
		}
		if c.ResetTokenExpiration <= 0 {
			c.ResetTokenExpiration = 60 * time.Minute
		}
		if c.VerificationTokenExpiration <= 0 {
			c.VerificationTokenExpiration = 24 * time.Hour
		}
		if c.Mailer == nil {
			c.Mailer = NewLogMailer()
		}
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &Service{
		db:       db,
		config:   c,
		throttle: newLoginThrottle(),
	}, nil
}

// mapUniqueViolation turns a failed write into ErrUsernameTaken/ErrEmailTaken when a concurrent
// request won the race for the username or email. Works across drivers by re-checking, instead of
// parsing driver-specific messages. Other errors are returned unchanged. excludeID skips that user.
func (s *Service) mapUniqueViolation(err error, username, email, excludeID string) error {
	var n int64
	if username != "" && s.db.Model(&User{}).Where("username = ? AND id != ?", username, excludeID).Count(&n).Error == nil && n > 0 {
		return ErrUsernameTaken
	}
	if email != "" && s.db.Model(&User{}).Where("email = ? AND id != ?", email, excludeID).Count(&n).Error == nil && n > 0 {
		return ErrEmailTaken
	}
	return err
}

// Register registers a new user, hashes the password, and returns the user & JWT token
func (s *Service) Register(req RegisterRequest) (*User, string, error) {
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Username) == "" || strings.TrimSpace(req.Email) == "" || req.Password == "" {
		return nil, "", ErrEmptyFields
	}

	var err error
	if req.Name, err = normalizeName(req.Name); err != nil {
		return nil, "", err
	}
	if req.Username, err = normalizeUsername(req.Username); err != nil {
		return nil, "", err
	}
	if req.Email, err = normalizeEmail(req.Email); err != nil {
		return nil, "", err
	}
	if err := validatePassword(req.Password, req.Username, req.Email); err != nil {
		return nil, "", err
	}

	// Check unique username
	var count int64
	if err := s.db.Model(&User{}).Where("username = ?", req.Username).Count(&count).Error; err != nil {
		return nil, "", err
	}
	if count > 0 {
		return nil, "", ErrUsernameTaken
	}

	// Check unique email
	if err := s.db.Model(&User{}).Where("email = ?", req.Email).Count(&count).Error; err != nil {
		return nil, "", err
	}
	if count > 0 {
		return nil, "", ErrEmailTaken
	}

	hash, err := HashPassword(req.Password)
	if err != nil {
		return nil, "", fmt.Errorf("failed to hash password: %w", err)
	}

	user := &User{
		Name:         req.Name,
		Username:     req.Username,
		Email:        req.Email,
		PasswordHash: hash,
		IsActive:     1,
	}

	if err := s.db.Create(user).Error; err != nil {
		// Pre-checks above are racy; the unique indexes are the real guard. Map their violation.
		return nil, "", s.mapUniqueViolation(err, req.Username, req.Email, "")
	}

	// If verification is required, send verification email
	if s.config.RequireEmailVerification {
		_ = s.SendEmailVerification(user.ID)
	}

	token, err := GenerateJWT(s.config.JWTSecret, user, s.config.JWTExpiration)
	if err != nil {
		return user, "", err
	}

	return user, token, nil
}

// LoginLockMessage returns a user-facing message for ErrAccountSuspended built from the active config.
func (s *Service) LoginLockMessage() string {
	max := s.config.MaxFailedLoginAttempts
	if max <= 0 {
		max = 3
	}
	d := s.config.SuspendDuration
	if d <= 0 {
		d = 10 * time.Minute
	}
	var dur string
	if d%time.Minute == 0 {
		dur = fmt.Sprintf("%d menit", int(d/time.Minute))
	} else {
		dur = fmt.Sprintf("%d detik", int(d.Round(time.Second)/time.Second))
	}
	return fmt.Sprintf("Akun Anda sedang ditangguhkan selama %s karena %d kali salah memasukkan username/password. Silakan tunggu atau hubungi developer.", dur, max)
}

// Login verifies credentials by email or username, checking throttling/suspend, activation & verification.
//
// Throttle is per (identifier, ClientIP): 3 failures lock only that pair for SuspendDuration, so an
// attacker cannot lock the real owner out from another IP. Unknown identifiers are throttled and
// answered identically (same errors, same bcrypt cost), so existence is not revealed. An account-wide
// DB suspend still applies after AccountLockThreshold failures across all IPs.
func (s *Service) Login(req LoginRequest) (*User, string, error) {
	identifier := normalizeIdent(req.Identifier)
	if identifier == "" || req.Password == "" {
		return nil, "", ErrEmptyFields
	}

	maxAttempts := s.config.MaxFailedLoginAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	suspendDuration := s.config.SuspendDuration
	if suspendDuration <= 0 {
		suspendDuration = 10 * time.Minute
	}
	accountLimit := s.config.AccountLockThreshold
	if accountLimit <= 0 {
		accountLimit = maxAttempts * 5
	}

	now := time.Now()

	// 0. Pair sedang dikunci (berlaku sama untuk akun ada maupun tidak)
	if s.throttle.blocked(identifier, req.ClientIP, now) {
		burnPasswordCheck(req.Password)
		return nil, "", ErrAccountSuspended
	}

	var user User
	err := s.db.Where("email = ? OR username = ?", identifier, identifier).First(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			burnPasswordCheck(req.Password)
			if s.throttle.fail(identifier, req.ClientIP, now, maxAttempts, suspendDuration) {
				return nil, "", ErrAccountSuspended
			}
			return nil, "", ErrInvalidCredentials
		}
		return nil, "", err
	}

	// 1. Suspend level akun (hasil serangan terdistribusi atau manual)
	if user.SuspendedUntil != nil {
		if now.Before(*user.SuspendedUntil) {
			return nil, "", ErrAccountSuspended
		}
		user.SuspendedUntil = nil
		user.SuspendReason = ""
		user.FailedLoginAttempts = 0
		_ = s.db.Save(&user)
	}

	// 2. Verifikasi password
	if !CheckPasswordHash(req.Password, user.PasswordHash) {
		locked := s.throttle.fail(identifier, req.ClientIP, now, maxAttempts, suspendDuration)

		if user.IsActive != 0 { // akun nonaktif: tidak perlu suspend level akun
			user.FailedLoginAttempts++
		}
		if user.FailedLoginAttempts >= accountLimit {
			until := now.Add(suspendDuration)
			user.SuspendedUntil = &until
			user.SuspendReason = fmt.Sprintf("Akun ditangguhkan otomatis oleh sistem: %dx gagal login dari banyak sumber pada %s", accountLimit, now.Format("2006-01-02 15:04:05"))
			user.FailedLoginAttempts = 0
			locked = true
		} else if locked {
			// Keterangan tersembunyi untuk dev; hanya mengunci pair identifier+IP, bukan seluruh akun
			user.SuspendReason = fmt.Sprintf("Login dikunci otomatis oleh sistem: %dx gagal memasukkan password dari IP %q pada %s", maxAttempts, req.ClientIP, now.Format("2006-01-02 15:04:05"))
		}
		_ = s.db.Save(&user)

		if locked {
			return nil, "", ErrAccountSuspended
		}
		return nil, "", ErrInvalidCredentials
	}

	// 3. Cek apakah user aktif
	if user.IsActive == 0 {
		return nil, "", ErrUserInactive
	}

	// 4. Cek email verification jika diaktifkan
	if s.config.RequireEmailVerification && user.EmailVerifiedAt == nil {
		return nil, "", ErrEmailUnverified
	}

	// 5. Login berhasil: reset counter & catatan
	s.throttle.reset(identifier, req.ClientIP)
	if user.FailedLoginAttempts > 0 || user.SuspendedUntil != nil || user.SuspendReason != "" {
		user.FailedLoginAttempts = 0
		user.SuspendedUntil = nil
		user.SuspendReason = ""
		_ = s.db.Save(&user)
	}

	// 6. Tentukan durasi token berdasarkan RememberMe
	jwtDuration := s.config.JWTExpiration
	if req.RememberMe {
		if s.config.JWTRememberMeExpiration > 0 {
			jwtDuration = s.config.JWTRememberMeExpiration
		} else {
			jwtDuration = 30 * 24 * time.Hour
		}
	}

	token, err := GenerateJWT(s.config.JWTSecret, &user, jwtDuration)
	if err != nil {
		return nil, "", err
	}

	return &user, token, nil
}

// ForgotPassword generates a secure reset token and delivers it via the configured mailer
func (s *Service) ForgotPassword(req ForgotPasswordRequest) error {
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" {
		return ErrEmptyFields
	}

	var user User
	err := s.db.Where("email = ?", email).First(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			// For security, do not leak whether email exists
			return nil
		}
		return err
	}

	plainToken, err := GenerateRandomToken(32)
	if err != nil {
		return err
	}

	tokenHash := HashToken(plainToken)
	expiresAt := time.Now().Add(s.config.ResetTokenExpiration)

	// Save or replace token record for this email
	resetRecord := PasswordResetToken{
		Email:     email,
		TokenHash: tokenHash,
		ExpiresAt: expiresAt,
		CreatedAt: time.Now(),
	}

	if err := s.db.Save(&resetRecord).Error; err != nil {
		return err
	}

	// Build action URL
	resetURL := fmt.Sprintf("%s?email=%s&token=%s",
		s.config.FrontendResetPasswordURL,
		url.QueryEscape(email),
		plainToken,
	)

	return s.config.Mailer.SendPasswordReset(email, resetURL, plainToken)
}

// ResetPassword validates the token and updates the user's password
func (s *Service) ResetPassword(req ResetPasswordRequest) error {
	email := strings.ToLower(strings.TrimSpace(req.Email))
	token := strings.TrimSpace(req.Token)
	if email == "" || token == "" || req.NewPassword == "" {
		return ErrEmptyFields
	}

	var resetRecord PasswordResetToken
	err := s.db.Where("email = ?", email).First(&resetRecord).Error
	if err != nil {
		return ErrInvalidOrExpiredToken
	}

	// Verify expiration
	if time.Now().After(resetRecord.ExpiresAt) {
		_ = s.db.Delete(&resetRecord).Error
		return ErrInvalidOrExpiredToken
	}

	// Verify hash
	if HashToken(token) != resetRecord.TokenHash {
		return ErrInvalidOrExpiredToken
	}

	if err := validatePassword(req.NewPassword, email); err != nil {
		return err
	}

	newHash, err := HashPassword(req.NewPassword)
	if err != nil {
		return err
	}

	// Update user password and purge used reset token in transaction
	return s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&User{}).Where("email = ?", email).Update("password_hash", newHash).Error; err != nil {
			return err
		}
		return tx.Delete(&resetRecord).Error
	})
}

// SendEmailVerification creates a verification token and triggers the mailer
func (s *Service) SendEmailVerification(userID string) error {
	var user User
	if err := s.db.First(&user, "id = ?", userID).Error; err != nil {
		return ErrUserNotFound
	}

	plainToken, err := GenerateRandomToken(32)
	if err != nil {
		return err
	}

	tokenHash := HashToken(plainToken)
	expiresAt := time.Now().Add(s.config.VerificationTokenExpiration)

	record := EmailVerificationToken{
		UserID:    user.ID,
		TokenHash: tokenHash,
		ExpiresAt: expiresAt,
		CreatedAt: time.Now(),
	}

	if err := s.db.Save(&record).Error; err != nil {
		return err
	}

	verifyURL := fmt.Sprintf("%s?id=%s&token=%s",
		s.config.FrontendVerifyEmailURL,
		url.QueryEscape(user.ID),
		plainToken,
	)

	return s.config.Mailer.SendEmailVerification(user.Email, verifyURL, plainToken)
}

// VerifyEmail verifies the email address and marks EmailVerifiedAt
func (s *Service) VerifyEmail(req VerifyEmailRequest) error {
	if req.UserID == "" || req.Token == "" {
		return ErrEmptyFields
	}

	var record EmailVerificationToken
	if err := s.db.Where("user_id = ?", req.UserID).First(&record).Error; err != nil {
		return ErrInvalidOrExpiredToken
	}

	if time.Now().After(record.ExpiresAt) || HashToken(req.Token) != record.TokenHash {
		return ErrInvalidOrExpiredToken
	}

	now := time.Now()
	return s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Model(&User{}).Where("id = ?", req.UserID).Update("email_verified_at", &now).Error; err != nil {
			return err
		}
		return tx.Delete(&record).Error
	})
}

// GetProfile retrieves user data by ID
func (s *Service) GetProfile(userID string) (*User, error) {
	var user User
	if err := s.db.First(&user, "id = ?", userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}
	return &user, nil
}

// UpdateProfile updates basic details (name, username, email) with XSS sanitization
func (s *Service) UpdateProfile(userID string, req UpdateProfileRequest) (*User, error) {
	user, err := s.GetProfile(userID)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(req.Name) != "" {
		if req.Name, err = normalizeName(req.Name); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(req.Username) != "" {
		if req.Username, err = normalizeUsername(req.Username); err != nil {
			return nil, err
		}
	} else {
		req.Username = ""
	}
	if strings.TrimSpace(req.Email) != "" {
		if req.Email, err = normalizeEmail(req.Email); err != nil {
			return nil, err
		}
	} else {
		req.Email = ""
	}

	if req.Name != "" {
		user.Name = req.Name
	}

	if req.Username != "" && req.Username != user.Username {
		var count int64
		s.db.Model(&User{}).Where("username = ? AND id != ?", req.Username, userID).Count(&count)
		if count > 0 {
			return nil, ErrUsernameTaken
		}
		user.Username = req.Username
	}

	if req.Email != "" && req.Email != user.Email {
		var count int64
		s.db.Model(&User{}).Where("email = ? AND id != ?", req.Email, userID).Count(&count)
		if count > 0 {
			return nil, ErrEmailTaken
		}
		user.Email = req.Email
		if s.config.RequireEmailVerification {
			user.EmailVerifiedAt = nil // Requires reverification if email changed
		}
	}

	if err := s.db.Save(user).Error; err != nil {
		return nil, s.mapUniqueViolation(err, user.Username, user.Email, userID)
	}

	return user, nil
}

// UpdatePassword updates user password after verifying current password
func (s *Service) UpdatePassword(userID string, req UpdatePasswordRequest) error {
	if req.CurrentPassword == "" || req.NewPassword == "" {
		return ErrEmptyFields
	}

	user, err := s.GetProfile(userID)
	if err != nil {
		return err
	}

	if !CheckPasswordHash(req.CurrentPassword, user.PasswordHash) {
		return ErrInvalidCurrentPassword
	}

	if err := validatePassword(req.NewPassword, user.Username, user.Email); err != nil {
		return err
	}

	newHash, err := HashPassword(req.NewPassword)
	if err != nil {
		return err
	}

	return s.db.Model(&User{}).Where("id = ?", userID).Update("password_hash", newHash).Error
}

// ValidateToken verifies the JWT and then checks the account in the DB. It fails when the user no
// longer exists, is inactive, or is suspended at account level (distributed-attack or manual
// suspend), so tokens issued before the suspension stop working immediately.
// Per-IP login locks do not revoke tokens.
func (s *Service) ValidateToken(token string) (*Claims, error) {
	claims, err := ValidateJWT(s.config.JWTSecret, token)
	if err != nil {
		return nil, err
	}
	var user User
	if err := s.db.Select("id", "is_active", "suspended_until").First(&user, "id = ?", claims.UserID).Error; err != nil {
		return nil, ErrInvalidOrExpiredToken
	}
	if user.IsActive == 0 {
		return nil, ErrUserInactive
	}
	if user.SuspendedUntil != nil && time.Now().Before(*user.SuspendedUntil) {
		return nil, ErrAccountSuspended
	}
	return claims, nil
}

// HasRole reports whether the user's current role (read from DB, so revocation is immediate) is one of roles.
// Inactive or unknown users never match.
func (s *Service) HasRole(userID string, roles ...string) bool {
	var user User
	if err := s.db.Select("role", "is_active").First(&user, "id = ?", userID).Error; err != nil {
		return false
	}
	if user.IsActive == 0 {
		return false
	}
	for _, r := range roles {
		if user.Role == r {
			return true
		}
	}
	return false
}

// RequireRole returns ErrForbidden unless the user holds one of roles.
func (s *Service) RequireRole(userID string, roles ...string) error {
	if !s.HasRole(userID, roles...) {
		return ErrForbidden
	}
	return nil
}

// SetRole assigns a role to a user. Trusted/server-side use only (seeding, CLI); not exposed over HTTP.
func (s *Service) SetRole(userID, role string) error {
	switch role {
	case RoleUser, RoleAdmin, RoleDeveloper:
	default:
		return ErrInvalidRole
	}
	res := s.db.Model(&User{}).Where("id = ?", userID).Update("role", role)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrUserNotFound
	}
	return nil
}

// UnsuspendUser lifts suspension and login locks. It does not reactivate a deactivated (is_active=0) account (dapat dipanggil oleh role dev/admin)
func (s *Service) UnsuspendUser(userID string) error {
	var user User
	if err := s.db.First(&user, "id = ?", userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrUserNotFound
		}
		return err
	}

	user.SuspendedUntil = nil
	user.SuspendReason = ""
	user.FailedLoginAttempts = 0
	// IsActive sengaja tidak disentuh: akun yang dinonaktifkan admin harus tetap nonaktif.

	s.throttle.clear(normalizeIdent(user.Email), normalizeIdent(user.Username))

	return s.db.Save(&user).Error
}

// GetSuspendDetails returns detailed suspension information including the hidden reason (khusus role dev)
func (s *Service) GetSuspendDetails(userID string) (*SuspendInfo, error) {
	var user User
	if err := s.db.First(&user, "id = ?", userID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrUserNotFound
		}
		return nil, err
	}

	now := time.Now()
	suspendedUntil := user.SuspendedUntil
	if suspendedUntil != nil && !now.Before(*suspendedUntil) {
		suspendedUntil = nil
	}
	// Ikut hitung kunci per identifier+IP yang sedang aktif
	if until, ok := s.throttle.lockedUntil(now, normalizeIdent(user.Email), normalizeIdent(user.Username)); ok {
		if suspendedUntil == nil || until.After(*suspendedUntil) {
			suspendedUntil = &until
		}
	}
	isSuspended := suspendedUntil != nil
	var remainingSecs int64
	if isSuspended {
		remainingSecs = int64(time.Until(*suspendedUntil).Seconds())
	}

	return &SuspendInfo{
		UserID:              user.ID,
		Username:            user.Username,
		Email:               user.Email,
		IsActive:            user.IsActive,
		IsSuspended:         isSuspended,
		SuspendedUntil:      suspendedUntil,
		RemainingSeconds:    remainingSecs,
		FailedLoginAttempts: user.FailedLoginAttempts,
		SuspendReason:       user.SuspendReason,
	}, nil
}

