package breezeauth

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

type memoryMailer struct {
	lastEmail   string
	lastURL     string
	lastToken   string
	sendReset   int
	sendVerify  int
}

func (m *memoryMailer) SendPasswordReset(toEmail, resetURL, plainToken string) error {
	m.lastEmail = toEmail
	m.lastURL = resetURL
	m.lastToken = plainToken
	m.sendReset++
	return nil
}

func (m *memoryMailer) SendEmailVerification(toEmail, verifyURL, plainToken string) error {
	m.lastEmail = toEmail
	m.lastURL = verifyURL
	m.lastToken = plainToken
	m.sendVerify++
	return nil
}

func setupTestDB(t *testing.T) (*gorm.DB, *memoryMailer, *Service) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("failed to connect sqlite: %v", err)
	}

	if err := AutoMigrate(db); err != nil {
		t.Fatalf("failed to auto migrate: %v", err)
	}

	mailer := &memoryMailer{}
	cfg := Config{
		JWTSecret:                   "test-secret-key-123-0123456789abcdef",
		JWTExpiration:               2 * time.Hour,
		ResetTokenExpiration:        15 * time.Minute,
		VerificationTokenExpiration: 2 * time.Hour,
		FrontendResetPasswordURL:    "http://localhost:3000/reset-password",
		FrontendVerifyEmailURL:      "http://localhost:3000/verify-email",
		Mailer:                      mailer,
		RequireEmailVerification:    false,
	}

	svc := New(db, cfg)
	return db, mailer, svc
}

func TestRegisterAndLogin(t *testing.T) {
	_, _, svc := setupTestDB(t)

	// Register valid user
	user, token, err := svc.Register(RegisterRequest{
		Name:     "Budi Santoso",
		Username: "budi",
		Email:    "budi@example.com",
		Password: "secretpassword123",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	if user.ID == "" || len(user.ID) != 26 {
		t.Errorf("expected 26 chars ULID, got: %s", user.ID)
	}
	if token == "" {
		t.Error("expected JWT token, got empty string")
	}

	// Test duplicate username
	_, _, err = svc.Register(RegisterRequest{
		Name:     "Budi Clone",
		Username: "budi",
		Email:    "different@example.com",
		Password: "secretpassword123",
	})
	if err != ErrUsernameTaken {
		t.Errorf("expected ErrUsernameTaken, got: %v", err)
	}

	// Test duplicate email
	_, _, err = svc.Register(RegisterRequest{
		Name:     "Budi Clone 2",
		Username: "budi2",
		Email:    "budi@example.com",
		Password: "secretpassword123",
	})
	if err != ErrEmailTaken {
		t.Errorf("expected ErrEmailTaken, got: %v", err)
	}

	// Test Login via Email
	loggedInUser, loginToken, err := svc.Login(LoginRequest{
		Identifier: "budi@example.com",
		Password:   "secretpassword123",
	})
	if err != nil {
		t.Fatalf("login via email failed: %v", err)
	}
	if loggedInUser.ID != user.ID || loginToken == "" {
		t.Errorf("login response mismatch")
	}

	// Test Login via Username
	loggedInUser2, _, err := svc.Login(LoginRequest{
		Identifier: "budi",
		Password:   "secretpassword123",
	})
	if err != nil {
		t.Fatalf("login via username failed: %v", err)
	}
	if loggedInUser2.ID != user.ID {
		t.Errorf("login response mismatch")
	}

	// Test Login invalid password
	_, _, err = svc.Login(LoginRequest{
		Identifier: "budi",
		Password:   "wrongpassword",
	})
	if err != ErrInvalidCredentials {
		t.Errorf("expected ErrInvalidCredentials, got: %v", err)
	}
}

func TestForgotPasswordAndReset(t *testing.T) {
	_, mailer, svc := setupTestDB(t)

	// Register user
	user, _, err := svc.Register(RegisterRequest{
		Name:     "Dewi",
		Username: "dewi",
		Email:    "dewi@example.com",
		Password: "oldpassword",
	})
	if err != nil {
		t.Fatalf("failed to register: %v", err)
	}

	// Request Forgot Password
	err = svc.ForgotPassword(ForgotPasswordRequest{Email: user.Email})
	if err != nil {
		t.Fatalf("forgot password failed: %v", err)
	}
	if mailer.sendReset != 1 || mailer.lastToken == "" {
		t.Fatalf("expected mailer to send reset email, sent: %d", mailer.sendReset)
	}

	receivedToken := mailer.lastToken

	// Reset Password with wrong token
	err = svc.ResetPassword(ResetPasswordRequest{
		Email:       user.Email,
		Token:       "wrong-random-token",
		NewPassword: "newsecretpassword",
	})
	if err != ErrInvalidOrExpiredToken {
		t.Errorf("expected ErrInvalidOrExpiredToken, got: %v", err)
	}

	// Reset Password with correct token
	err = svc.ResetPassword(ResetPasswordRequest{
		Email:       user.Email,
		Token:       receivedToken,
		NewPassword: "newsecretpassword",
	})
	if err != nil {
		t.Fatalf("reset password failed: %v", err)
	}

	// Old password should now fail
	_, _, err = svc.Login(LoginRequest{
		Identifier: user.Email,
		Password:   "oldpassword",
	})
	if err != ErrInvalidCredentials {
		t.Errorf("expected old password to fail, got: %v", err)
	}

	// New password should succeed
	_, _, err = svc.Login(LoginRequest{
		Identifier: user.Email,
		Password:   "newsecretpassword",
	})
	if err != nil {
		t.Fatalf("login with new password failed: %v", err)
	}
}

func TestEmailVerification(t *testing.T) {
	db, mailer, _ := setupTestDB(t)

	cfg := Config{
		JWTSecret:                "test-secret-0123456789abcdef-0123456789",
		RequireEmailVerification: true,
		Mailer:                   mailer,
	}
	svc := New(db, cfg)

	user, _, err := svc.Register(RegisterRequest{
		Name:     "Citra",
		Username: "citra",
		Email:    "citra@example.com",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	// Should fail login because email is not verified yet
	_, _, err = svc.Login(LoginRequest{
		Identifier: "citra",
		Password:   "password123",
	})
	if err != ErrEmailUnverified {
		t.Errorf("expected ErrEmailUnverified, got: %v", err)
	}

	token := mailer.lastToken
	if token == "" {
		t.Fatal("expected verification token generated")
	}

	// Verify email
	err = svc.VerifyEmail(VerifyEmailRequest{
		UserID: user.ID,
		Token:  token,
	})
	if err != nil {
		t.Fatalf("verify email failed: %v", err)
	}

	// Login should succeed now
	_, _, err = svc.Login(LoginRequest{
		Identifier: "citra",
		Password:   "password123",
	})
	if err != nil {
		t.Fatalf("expected login to succeed after verification, got: %v", err)
	}
}

func TestUpdateProfileAndPassword(t *testing.T) {
	_, _, svc := setupTestDB(t)

	user, _, err := svc.Register(RegisterRequest{
		Name:     "Eko",
		Username: "eko",
		Email:    "eko@example.com",
		Password: "originalpassword",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	// Update Profile
	updated, err := svc.UpdateProfile(user.ID, UpdateProfileRequest{
		Name:     "Eko Prasetyo",
		Username: "ekoprasetyo",
	})
	if err != nil {
		t.Fatalf("update profile failed: %v", err)
	}
	if updated.Name != "Eko Prasetyo" || updated.Username != "ekoprasetyo" {
		t.Errorf("profile not updated properly")
	}

	// Update Password wrong current password
	err = svc.UpdatePassword(user.ID, UpdatePasswordRequest{
		CurrentPassword: "wrongpassword",
		NewPassword:     "newcoolpassword",
	})
	if err != ErrInvalidCurrentPassword {
		t.Errorf("expected ErrInvalidCurrentPassword, got: %v", err)
	}

	// Update Password success
	err = svc.UpdatePassword(user.ID, UpdatePasswordRequest{
		CurrentPassword: "originalpassword",
		NewPassword:     "newcoolpassword",
	})
	if err != nil {
		t.Fatalf("update password failed: %v", err)
	}

	// Verify login with new password
	_, _, err = svc.Login(LoginRequest{
		Identifier: "ekoprasetyo",
		Password:   "newcoolpassword",
	})
	if err != nil {
		t.Fatalf("login failed after update password: %v", err)
	}
}

func TestAuthMiddleware(t *testing.T) {
	_, _, svc := setupTestDB(t)

	user, token, err := svc.Register(RegisterRequest{
		Name:     "Fajar",
		Username: "fajar",
		Email:    "fajar@example.com",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := ClaimsFromContext(r.Context())
		if !ok || claims.UserID != user.ID {
			http.Error(w, "unauthorized context", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	protectedHandler := AuthMiddleware("test-secret-key-123-0123456789abcdef")(handler)

	// Request without header
	req := httptest.NewRequest("GET", "/protected", nil)
	rr := httptest.NewRecorder()
	protectedHandler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got: %d", rr.Code)
	}

	// Request with valid Bearer token
	req = httptest.NewRequest("GET", "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr = httptest.NewRecorder()
	protectedHandler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200, got: %d", rr.Code)
	}
}

func TestLogMailer(t *testing.T) {
	var buf bytes.Buffer
	mailer := NewLogMailer(&buf)

	err := mailer.SendPasswordReset("test@example.com", "http://example.com/reset?token=xyz", "xyz")
	if err != nil {
		t.Fatalf("log mailer send password reset failed: %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("test@example.com")) {
		t.Error("log mailer output missing email")
	}

	err = mailer.SendEmailVerification("test@example.com", "http://example.com/verify?token=abc", "abc")
	if err != nil {
		t.Fatalf("log mailer send email verification failed: %v", err)
	}
}

func TestThrottleAndSuspend10Minutes(t *testing.T) {
	_, _, svc := setupTestDB(t)

	user, _, err := svc.Register(RegisterRequest{
		Name:     "Gatot Kaca",
		Username: "gatot",
		Email:    "gatot@example.com",
		Password: "correctpassword",
	})
	if err != nil {
		t.Fatalf("failed to register user: %v", err)
	}

	// 1st failed attempt
	_, _, err = svc.Login(LoginRequest{Identifier: user.Username, Password: "wrong1"})
	if err != ErrInvalidCredentials {
		t.Fatalf("expected ErrInvalidCredentials on 1st attempt, got: %v", err)
	}

	// 2nd failed attempt
	_, _, err = svc.Login(LoginRequest{Identifier: user.Username, Password: "wrong2"})
	if err != ErrInvalidCredentials {
		t.Fatalf("expected ErrInvalidCredentials on 2nd attempt, got: %v", err)
	}

	// 3rd failed attempt -> MUST be suspended
	_, _, err = svc.Login(LoginRequest{Identifier: user.Username, Password: "wrong3"})
	if err != ErrAccountSuspended {
		t.Fatalf("expected ErrAccountSuspended on 3rd attempt, got: %v", err)
	}

	// 4th attempt with the CORRECT password -> STILL blocked because account is suspended!
	_, _, err = svc.Login(LoginRequest{Identifier: user.Username, Password: "correctpassword"})
	if err != ErrAccountSuspended {
		t.Fatalf("expected ErrAccountSuspended even with correct password during suspend, got: %v", err)
	}

	// Check suspend details as Dev
	info, err := svc.GetSuspendDetails(user.ID)
	if err != nil {
		t.Fatalf("failed to get suspend details: %v", err)
	}
	if !info.IsSuspended {
		t.Errorf("expected user to be suspended")
	}
	if info.SuspendReason == "" {
		t.Errorf("expected hidden suspend reason to be filled")
	}
	if info.RemainingSeconds <= 0 {
		t.Errorf("expected positive remaining seconds")
	}

	// Role dev unsuspends user
	err = svc.UnsuspendUser(user.ID)
	if err != nil {
		t.Fatalf("failed to unsuspend user: %v", err)
	}

	// Login with correct password now succeeds
	loggedIn, token, err := svc.Login(LoginRequest{Identifier: user.Username, Password: "correctpassword"})
	if err != nil {
		t.Fatalf("login should succeed after dev unsuspend: %v", err)
	}
	if loggedIn.ID != user.ID || token == "" {
		t.Errorf("login response invalid after unsuspend")
	}
}

func TestRememberMeTokenDuration(t *testing.T) {
	_, _, svc := setupTestDB(t)

	user, _, err := svc.Register(RegisterRequest{
		Name:     "Hani",
		Username: "hani",
		Email:    "hani@example.com",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	// Normal Login (RememberMe: false) -> duration 2h (from setupTestDB)
	_, tokenNormal, err := svc.Login(LoginRequest{
		Identifier: user.Username,
		Password:   "password123",
		RememberMe: false,
	})
	if err != nil {
		t.Fatalf("login normal failed: %v", err)
	}

	claimsNormal, err := ValidateJWT("test-secret-key-123-0123456789abcdef", tokenNormal)
	if err != nil {
		t.Fatalf("validate token failed: %v", err)
	}
	expNormal := claimsNormal.ExpiresAt.Time

	// RememberMe Login (RememberMe: true) -> duration 30 days
	_, tokenRemember, err := svc.Login(LoginRequest{
		Identifier: user.Username,
		Password:   "password123",
		RememberMe: true,
	})
	if err != nil {
		t.Fatalf("login remember-me failed: %v", err)
	}

	claimsRemember, err := ValidateJWT("test-secret-key-123-0123456789abcdef", tokenRemember)
	if err != nil {
		t.Fatalf("validate remember-me token failed: %v", err)
	}
	expRemember := claimsRemember.ExpiresAt.Time

	if !expRemember.After(expNormal.Add(24 * time.Hour)) {
		t.Errorf("expected remember me expiration to be significantly longer than normal, normal: %v, remember: %v", expNormal, expRemember)
	}
}

func TestXSSProtection(t *testing.T) {
	_, _, svc := setupTestDB(t)

	rawXSS := "<script>alert('pwned')</script>"
	user, _, err := svc.Register(RegisterRequest{
		Name:     rawXSS,
		Username: "cleanusername",
		Email:    "xss@example.com",
		Password: "password123",
	})
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	if strings.Contains(user.Name, "<script>") {
		t.Errorf("expected raw script tags to be escaped, got: %s", user.Name)
	}

	// Test Update Profile XSS
	updated, err := svc.UpdateProfile(user.ID, UpdateProfileRequest{
		Name: "<img src=x onerror=alert(1)>",
	})
	if err != nil {
		t.Fatalf("update profile failed: %v", err)
	}
	if strings.Contains(updated.Name, "<img") {
		t.Errorf("expected raw html tags to be escaped, got: %s", updated.Name)
	}
}



func TestRoleCheck(t *testing.T) {
	_, _, svc := setupTestDB(t)
	u, _, err := svc.Register(RegisterRequest{Name: "A", Username: "roleuser", Email: "role@example.com", Password: "pass12345"})
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != RoleUser {
		t.Fatalf("default role = %q, want %q", u.Role, RoleUser)
	}
	if err := svc.RequireRole(u.ID, RoleAdmin, RoleDeveloper); err != ErrForbidden {
		t.Fatalf("plain user must be forbidden, got %v", err)
	}
	if err := svc.SetRole(u.ID, "root"); err != ErrInvalidRole {
		t.Fatalf("want ErrInvalidRole, got %v", err)
	}
	if err := svc.SetRole(u.ID, RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := svc.RequireRole(u.ID, RoleAdmin, RoleDeveloper); err != nil {
		t.Fatalf("admin must pass, got %v", err)
	}
	if svc.HasRole("missing-id", RoleAdmin) {
		t.Fatal("unknown user must not match")
	}
}

func TestThrottleNoEnumerationAndNoCrossIPLock(t *testing.T) {
	_, _, svc := setupTestDB(t)
	u, _, err := svc.Register(RegisterRequest{Name: "V", Username: "victim", Email: "victim@example.com", Password: "correctpassword"})
	if err != nil {
		t.Fatal(err)
	}

	// Unknown and known identifiers must behave identically: 2x invalid, 3rd suspended.
	for _, ident := range []string{"ghost", u.Username} {
		for i := 1; i <= 3; i++ {
			_, _, err := svc.Login(LoginRequest{Identifier: ident, Password: "wrong", ClientIP: "6.6.6.6"})
			want := ErrInvalidCredentials
			if i == 3 {
				want = ErrAccountSuspended
			}
			if err != want {
				t.Fatalf("ident=%s attempt=%d: got %v, want %v", ident, i, err, want)
			}
		}
	}

	// Attacker IP is locked, but the real owner on another IP is not.
	if _, _, err := svc.Login(LoginRequest{Identifier: u.Username, Password: "correctpassword", ClientIP: "6.6.6.6"}); err != ErrAccountSuspended {
		t.Fatalf("attacker IP must stay locked, got %v", err)
	}
	if _, _, err := svc.Login(LoginRequest{Identifier: u.Username, Password: "correctpassword", ClientIP: "1.1.1.1"}); err != nil {
		t.Fatalf("owner on other IP must log in, got %v", err)
	}

	// Dev view still reports the lock + hidden reason; unsuspend clears it.
	info, err := svc.GetSuspendDetails(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if info.SuspendReason != "" {
		// owner login success clears reason; lock itself must still show
		t.Logf("reason after owner login: %q", info.SuspendReason)
	}
	if !info.IsSuspended {
		t.Fatal("active IP lock should show as suspended to dev")
	}
	if err := svc.UnsuspendUser(u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Login(LoginRequest{Identifier: u.Username, Password: "correctpassword", ClientIP: "6.6.6.6"}); err != nil {
		t.Fatalf("after unsuspend login must work, got %v", err)
	}
}

func TestAccountWideLockAcrossIPs(t *testing.T) {
	_, _, svc := setupTestDB(t)
	u, _, _ := svc.Register(RegisterRequest{Name: "V", Username: "multi", Email: "multi@example.com", Password: "correctpassword"})
	svc.config.AccountLockThreshold = 4

	var last error
	for i := 0; i < 4; i++ {
		_, _, last = svc.Login(LoginRequest{Identifier: u.Username, Password: "bad", ClientIP: string(rune('a' + i))})
	}
	if last != ErrAccountSuspended {
		t.Fatalf("4 fails across IPs must suspend account, got %v", last)
	}
	if _, _, err := svc.Login(LoginRequest{Identifier: u.Username, Password: "correctpassword", ClientIP: "z"}); err != ErrAccountSuspended {
		t.Fatalf("account-wide suspend must block any IP, got %v", err)
	}
}

func TestLoginLockMessageFollowsConfig(t *testing.T) {
	_, _, svc := setupTestDB(t)
	svc.config.MaxFailedLoginAttempts = 5
	svc.config.SuspendDuration = 15 * time.Minute
	got := svc.LoginLockMessage()
	if !strings.Contains(got, "15 menit") || !strings.Contains(got, "5 kali") {
		t.Fatalf("message ignores config: %q", got)
	}
}

func TestConfigValidateJWTSecret(t *testing.T) {
	for name, secret := range map[string]string{
		"empty":       "",
		"spaces":      "                                  ",
		"short":       "short-secret",
		"placeholder": "super-secret-jwt-key-change-this-in-production",
	} {
		if _, err := NewService(nil, Config{JWTSecret: secret}); !errors.Is(err, ErrWeakJWTSecret) {
			t.Errorf("%s: want ErrWeakJWTSecret, got %v", name, err)
		}
	}
	if _, err := NewService(nil); !errors.Is(err, ErrWeakJWTSecret) {
		t.Errorf("no cfg: want ErrWeakJWTSecret, got %v", err)
	}
	if _, err := NewService(nil, Config{JWTSecret: strings.Repeat("k", 32)}); err != nil {
		t.Errorf("valid secret rejected: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Error("New must panic on weak secret")
		}
	}()
	New(nil, Config{JWTSecret: "x"})
}

func TestTokenRevokedOnSuspendOrDeactivate(t *testing.T) {
	db, _, svc := setupTestDB(t)
	u, token, err := svc.Register(RegisterRequest{Name: "T", Username: "tokenuser", Email: "tok@example.com", Password: "correctpassword"})
	if err != nil {
		t.Fatal(err)
	}

	call := func() int {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		svc.AuthMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })).ServeHTTP(rr, req)
		return rr.Code
	}

	if c := call(); c != 200 {
		t.Fatalf("active user: got %d", c)
	}

	until := time.Now().Add(10 * time.Minute)
	db.Model(&User{}).Where("id = ?", u.ID).Update("suspended_until", until)
	if c := call(); c != 401 {
		t.Fatalf("suspended user token must be rejected, got %d", c)
	}

	if err := svc.UnsuspendUser(u.ID); err != nil {
		t.Fatal(err)
	}
	if c := call(); c != 200 {
		t.Fatalf("after unsuspend token must work, got %d", c)
	}

	db.Model(&User{}).Where("id = ?", u.ID).Update("is_active", 0)
	if c := call(); c != 401 {
		t.Fatalf("inactive user token must be rejected, got %d", c)
	}

}

func TestRegisterConcurrentDuplicate(t *testing.T) {
	db, _, svc := setupTestDB(t)
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1) // :memory: is per-connection
	}

	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			_, _, err := svc.Register(RegisterRequest{Name: "Race", Username: "racer", Email: "racer@example.com", Password: "correctpassword"})
			errs <- err
		}()
	}
	ok := 0
	for i := 0; i < n; i++ {
		switch err := <-errs; err {
		case nil:
			ok++
		case ErrUsernameTaken, ErrEmailTaken:
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("want exactly 1 success, got %d", ok)
	}
}

func TestMapUniqueViolation(t *testing.T) {
	_, _, svc := setupTestDB(t)
	a, _, _ := svc.Register(RegisterRequest{Name: "A", Username: "aaa", Email: "a@example.com", Password: "correctpassword"})
	boom := errors.New("driver unique violation")
	if err := svc.mapUniqueViolation(boom, "aaa", "x@example.com", ""); err != ErrUsernameTaken {
		t.Errorf("got %v", err)
	}
	if err := svc.mapUniqueViolation(boom, "zzz", "a@example.com", ""); err != ErrEmailTaken {
		t.Errorf("got %v", err)
	}
	if err := svc.mapUniqueViolation(boom, "aaa", "a@example.com", a.ID); err != boom {
		t.Errorf("own row must not count, got %v", err)
	}
}

func TestInputValidation(t *testing.T) {
	_, _, svc := setupTestDB(t)
	base := RegisterRequest{Name: "Ok", Username: "okuser", Email: "ok@example.com", Password: "goodpassword"}
	cases := []struct {
		name string
		mut  func(*RegisterRequest)
		want error
	}{
		{"username html", func(r *RegisterRequest) { r.Username = "<b>x</b>" }, ErrInvalidUsername},
		{"username short", func(r *RegisterRequest) { r.Username = "ab" }, ErrInvalidUsername},
		{"username space", func(r *RegisterRequest) { r.Username = "a b c" }, ErrInvalidUsername},
		{"email bad", func(r *RegisterRequest) { r.Email = "not-an-email" }, ErrInvalidEmail},
		{"email display name", func(r *RegisterRequest) { r.Email = "Bob <bob@example.com>" }, ErrInvalidEmail},
		{"name too long", func(r *RegisterRequest) { r.Name = strings.Repeat("a", 101) }, ErrInvalidName},
		{"password short", func(r *RegisterRequest) { r.Password = "short" }, ErrWeakPassword},
		{"password too long", func(r *RegisterRequest) { r.Password = strings.Repeat("a", 73) }, ErrWeakPassword},
		{"password = username", func(r *RegisterRequest) { r.Username = "samesame"; r.Password = "SameSame" }, ErrWeakPassword},
	}
	for _, c := range cases {
		r := base
		c.mut(&r)
		if _, _, err := svc.Register(r); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}

	u, _, err := svc.Register(base)
	if err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}
	if err := svc.UpdatePassword(u.ID, UpdatePasswordRequest{CurrentPassword: "goodpassword", NewPassword: "short"}); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("UpdatePassword weak: %v", err)
	}
	if _, err := svc.UpdateProfile(u.ID, UpdateProfileRequest{Username: "<x>"}); !errors.Is(err, ErrInvalidUsername) {
		t.Errorf("UpdateProfile username: %v", err)
	}
	if _, err := svc.UpdateProfile(u.ID, UpdateProfileRequest{Email: "bad"}); !errors.Is(err, ErrInvalidEmail) {
		t.Errorf("UpdateProfile email: %v", err)
	}
	if _, err := svc.UpdateProfile(u.ID, UpdateProfileRequest{Name: "New Name"}); err != nil {
		t.Errorf("name-only update must work: %v", err)
	}
}

func TestUnsuspendDoesNotReactivateInactive(t *testing.T) {
	db, _, svc := setupTestDB(t)
	u, _, _ := svc.Register(RegisterRequest{Name: "I", Username: "inactive1", Email: "in@example.com", Password: "correctpassword"})
	db.Model(&User{}).Where("id = ?", u.ID).Update("is_active", 0)

	if err := svc.UnsuspendUser(u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Login(LoginRequest{Identifier: u.Username, Password: "correctpassword"}); err != ErrUserInactive {
		t.Fatalf("deactivated account must stay inactive after unsuspend, got %v", err)
	}
	got, _ := svc.GetProfile(u.ID)
	if got.FailedLoginAttempts != 0 {
		t.Fatalf("counter must stay 0")
	}
	// wrong password on inactive account: no DB counter growth
	svc.Login(LoginRequest{Identifier: u.Username, Password: "wrongpass1"})
	got, _ = svc.GetProfile(u.ID)
	if got.FailedLoginAttempts != 0 {
		t.Fatalf("inactive account must not accrue DB failures, got %d", got.FailedLoginAttempts)
	}
}
