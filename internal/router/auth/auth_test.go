package auth

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Taterbro/notagram-v2/internal/config"
	"github.com/Taterbro/notagram-v2/internal/db/models"
	"github.com/gin-gonic/gin"
	"github.com/go-playground/assert/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

type fakeRedis struct {
	keyExists bool
	storedKey string
}

func (f *fakeRedis) Set(ctx context.Context, key string, value any, expiration time.Duration) *redis.StatusCmd {
	f.storedKey = key
	return redis.NewStatusResult("OK", nil)
}

func (f *fakeRedis) Get(ctx context.Context, key string) *redis.StringCmd {
	if f.keyExists {
		return redis.NewStringResult("revoked", nil)
	}
	return redis.NewStringResult("", redis.Nil)
}

type fakeQuerier struct {
	getUserErr               error
	getUserResult            models.User
	getUserByIDErr           error
	getUserByIDResult        models.User
	createUserResult         models.User
	createUserErr            error
	createEncErr             error
	updateUserPasswordErr    error
	updateEncryptionErr      error
	getEncryptionByUserIDErr error
	getEncryptionByUserIDRes models.UserEncryption
	deletedUserID            uuid.UUID

	getUserEmailArg string
	createUserArg   models.CreateUserParams

	updatePasswordCalls []models.UpdateUserPasswordParams
}

func (f *fakeQuerier) GetUserByEmail(ctx context.Context, email string) (models.User, error) {
	f.getUserEmailArg = email
	return f.getUserResult, f.getUserErr
}
func (f *fakeQuerier) GetUserByID(ctx context.Context, id uuid.UUID) (models.User, error) {
	return f.getUserByIDResult, f.getUserByIDErr
}
func (f *fakeQuerier) CreateUser(ctx context.Context, arg models.CreateUserParams) (models.User, error) {
	f.createUserArg = arg
	return f.createUserResult, f.createUserErr
}
func (f *fakeQuerier) CreateEncryption(ctx context.Context, arg models.CreateEncryptionParams) (models.UserEncryption, error) {
	return models.UserEncryption{}, f.createEncErr
}
func (f *fakeQuerier) UpdateUserPassword(ctx context.Context, arg models.UpdateUserPasswordParams) error {
	f.updatePasswordCalls = append(f.updatePasswordCalls, arg)
	return f.updateUserPasswordErr
}
func (f *fakeQuerier) UpdateEncryption(ctx context.Context, arg models.UpdateEncryptionParams) error {
	return f.updateEncryptionErr
}
func (f *fakeQuerier) GetEncryptionByUserID(ctx context.Context, id uuid.UUID) (models.UserEncryption, error) {
	return f.getEncryptionByUserIDRes, f.getEncryptionByUserIDErr
}
func (f *fakeQuerier) DeleteUserByID(ctx context.Context, id uuid.UUID) error {
	f.deletedUserID = id
	return nil
}

func validSignupBody() SignupBody {
	return SignupBody{
		Email:        "test@example.com",
		Moniker:      "tester",
		Password:     "supersecretpassword",
		PasswordSalt: "somesaltvalue",
		PasswordParams: CryptoParams{
			Memory:      65536,
			Iterations:  3,
			Parallelism: 4,
			Version:     19,
		},
		EncryptedMasterKeyPW: "encrypted-key-pw-blob",
	}
}

func signupBodyWithEmail(email string) SignupBody {
	body := validSignupBody()
	body.Email = email
	return body
}
func testConfig() *config.Config {
	fg := &config.Config{
		JwtSecret: "eiojdkafd0aufpoidsj",
	}
	return fg
}

func validSigninUser(passwordHash string) models.User {
	return models.User{
		ID:           uuid.New(),
		Email:        "test@example.com",
		Moniker:      sql.NullString{String: "tester", Valid: true},
		PasswordHash: passwordHash,
		CreatedAt:    time.Now(),
	}
}

func TestSignin(t *testing.T) {
	const password = "supersecretpassword"
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), 12)
	wrongHash, _ := bcrypt.GenerateFromPassword([]byte("completelydifferent"), 12)

	tests := []struct {
		name       string
		q          *fakeQuerier
		body       SigninBody
		wantStatus int
	}{
		{
			name:       "success",
			q:          &fakeQuerier{getUserResult: validSigninUser(string(hash))},
			body:       SigninBody{Email: "test@example.com", Password: password},
			wantStatus: http.StatusOK,
		},
		{
			name:       "email not found",
			q:          &fakeQuerier{getUserErr: sql.ErrNoRows},
			body:       SigninBody{Email: "nobody@example.com", Password: password},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "wrong password",
			q:          &fakeQuerier{getUserResult: validSigninUser(string(wrongHash))},
			body:       SigninBody{Email: "test@example.com", Password: password},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "db error",
			q:          &fakeQuerier{getUserErr: errors.New("boom")},
			body:       SigninBody{Email: "test@example.com", Password: password},
			wantStatus: http.StatusInternalServerError,
		},
		{
			name:       "invalid body - missing password",
			q:          &fakeQuerier{getUserErr: sql.ErrNoRows},
			body:       SigninBody{Email: "a@b.com"},
			wantStatus: http.StatusBadRequest,
		},
	}

	gin.SetMode(gin.TestMode)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHandler(testConfig(), tt.q, &fakeRedis{})

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)

			b, _ := json.Marshal(tt.body)
			c.Request = httptest.NewRequest(http.MethodPost, "/signin", bytes.NewReader(b))
			c.Request.Header.Set("Content-Type", "application/json")

			h.Signin(c)

			assert.Equal(t, tt.wantStatus, w.Code)
		})
	}
}

func TestSignup(t *testing.T) {
	successUser := models.User{
		ID:        uuid.New(),
		Email:     "test@example.com",
		Moniker:   sql.NullString{String: "tester", Valid: true},
		CreatedAt: time.Now(),
	}

	tests := []struct {
		name       string
		q          *fakeQuerier
		body       SignupBody
		wantStatus int
		check      func(t *testing.T, q *fakeQuerier, w *httptest.ResponseRecorder)
	}{
		{
			name:       "email already exists",
			q:          &fakeQuerier{getUserResult: successUser},
			body:       validSignupBody(),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "db error checking user",
			q:          &fakeQuerier{getUserErr: errors.New("connection reset")},
			body:       validSignupBody(),
			wantStatus: http.StatusInternalServerError,
		},
		{
			name:       "create user fails",
			q:          &fakeQuerier{getUserErr: sql.ErrNoRows, createUserErr: errors.New("boom")},
			body:       validSignupBody(),
			wantStatus: http.StatusInternalServerError,
		},
		{
			name:       "create encryption fails, rolls back user",
			q:          &fakeQuerier{getUserErr: sql.ErrNoRows, createUserResult: successUser, createEncErr: errors.New("boom")},
			body:       validSignupBody(),
			wantStatus: http.StatusInternalServerError,
			check: func(t *testing.T, q *fakeQuerier, w *httptest.ResponseRecorder) {
				assert.Equal(t, successUser.ID, q.deletedUserID)
			},
		},
		{
			name:       "success normalizes email and issues tokens",
			q:          &fakeQuerier{getUserErr: sql.ErrNoRows, createUserResult: successUser},
			body:       signupBodyWithEmail("Test@Example.COM"),
			wantStatus: http.StatusCreated,
			check: func(t *testing.T, q *fakeQuerier, w *httptest.ResponseRecorder) {
				assert.Equal(t, "test@example.com", q.getUserEmailArg)
				assert.Equal(t, "test@example.com", q.createUserArg.Email)
				assert.Equal(t, sql.NullString{String: "tester", Valid: true}, q.createUserArg.Moniker)
				assert.NotEqual(t, "supersecretpassword", q.createUserArg.PasswordHash)
				assert.Equal(t, nil, bcrypt.CompareHashAndPassword([]byte(q.createUserArg.PasswordHash), []byte("supersecretpassword")))

				var envelope struct {
					Success bool           `json:"success"`
					Data    SignupResponse `json:"data"`
				}
				assert.Equal(t, nil, json.Unmarshal(w.Body.Bytes(), &envelope))
				assert.Equal(t, true, envelope.Success)
				assert.Equal(t, successUser.ID.String(), envelope.Data.User.ID)
				assert.Equal(t, successUser.Email, envelope.Data.User.Email)
				assert.Equal(t, "tester", envelope.Data.User.Moniker)
				assert.Equal(t, successUser.CreatedAt.Format(time.RFC3339), envelope.Data.User.CreatedAt)
				assert.NotEqual(t, "", envelope.Data.AccessToken)
				assert.NotEqual(t, "", envelope.Data.RefreshToken)
			},
		},
		{
			name:       "invalid body — missing password",
			q:          &fakeQuerier{},
			body:       SignupBody{Email: "a@b.com"},
			wantStatus: http.StatusBadRequest,
		},
	}

	gin.SetMode(gin.TestMode)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHandler(testConfig(), tt.q, &fakeRedis{})

			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)

			b, _ := json.Marshal(tt.body)
			c.Request = httptest.NewRequest(http.MethodPost, "/signup", bytes.NewReader(b))
			c.Request.Header.Set("Content-Type", "application/json")

			h.Signup(c)

			assert.Equal(t, tt.wantStatus, w.Code)
			if tt.check != nil {
				tt.check(t, tt.q, w)
			}
		})
	}
}
