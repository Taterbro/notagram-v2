package auth

import (
	"strings"
	"testing"
	"time"

	"github.com/Taterbro/notagram-v2/internal/config"
	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
)

func tokenTestConfig() config.Config {
	return config.Config{JwtSecret: "characterization-test-secret"}
}

func mustParseToken(t *testing.T, raw, secret string) *jwt.Token {
	t.Helper()

	token, err := jwt.Parse(raw, func(token *jwt.Token) (any, error) {
		return []byte(secret), nil
	})
	if err != nil {
		t.Fatalf("parse token: %v", err)
	}
	if !token.Valid {
		t.Fatal("parsed token is not valid")
	}
	return token
}

func TestGenerateUserToken_Claims(t *testing.T) {
	cfg := tokenTestConfig()
	userID := uuid.New()

	tests := []struct {
		name      string
		tokenType TokenType
		ttl       time.Duration
	}{
		{name: "access", tokenType: Access, ttl: 15 * time.Minute},
		{name: "refresh", tokenType: Refresh, ttl: 15 * 24 * time.Hour},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := time.Now().Add(tt.ttl).Unix()
			raw, err := GenerateUserToken(userID, cfg, tt.tokenType)
			after := time.Now().Add(tt.ttl).Unix()
			if err != nil {
				t.Fatalf("GenerateUserToken() error = %v", err)
			}
			if raw == "" {
				t.Fatal("GenerateUserToken() returned an empty token")
			}

			token := mustParseToken(t, raw, cfg.JwtSecret)
			if got := token.Method.Alg(); got != jwt.SigningMethodHS256.Alg() {
				t.Errorf("signing algorithm = %q, want %q", got, jwt.SigningMethodHS256.Alg())
			}

			claims, ok := token.Claims.(jwt.MapClaims)
			if !ok {
				t.Fatalf("claims type = %T, want jwt.MapClaims", token.Claims)
			}

			if got := claims["iss"]; got != "api.notagram.app" {
				t.Errorf("iss = %v, want %q", got, "api.notagram.app")
			}
			if got := claims["user_id"]; got != userID.String() {
				t.Errorf("user_id = %v, want %q", got, userID.String())
			}
			if got := claims["type"]; got != string(tt.tokenType) {
				t.Errorf("type = %v, want %q", got, string(tt.tokenType))
			}

			jti, ok := claims["jti"].(string)
			if !ok {
				t.Fatalf("jti = %v (%T), want string", claims["jti"], claims["jti"])
			}
			if _, err := uuid.Parse(jti); err != nil {
				t.Errorf("jti %q is not a valid UUID: %v", jti, err)
			}

			exp, ok := claims["exp"].(float64)
			if !ok {
				t.Fatalf("exp = %v (%T), want float64", claims["exp"], claims["exp"])
			}
			if int64(exp) < before || int64(exp) > after {
				t.Errorf("exp = %d, want within [%d, %d] (about %s from now)", int64(exp), before, after, tt.ttl)
			}
		})
	}
}

func TestGenerateUserToken_UniqueJTI(t *testing.T) {
	cfg := tokenTestConfig()
	userID := uuid.New()

	first, err := GenerateUserToken(userID, cfg, Access)
	if err != nil {
		t.Fatalf("GenerateUserToken() first call error = %v", err)
	}
	second, err := GenerateUserToken(userID, cfg, Access)
	if err != nil {
		t.Fatalf("GenerateUserToken() second call error = %v", err)
	}
	if first == second {
		t.Fatal("two generated tokens are identical; expected unique jti/signature")
	}

	firstClaims := mustParseToken(t, first, cfg.JwtSecret).Claims.(jwt.MapClaims)
	secondClaims := mustParseToken(t, second, cfg.JwtSecret).Claims.(jwt.MapClaims)
	if firstClaims["jti"] == secondClaims["jti"] {
		t.Errorf("jti was reused across calls: %v", firstClaims["jti"])
	}
}

func TestGenerateUserToken_SigningKey(t *testing.T) {
	cfg := tokenTestConfig()
	other := config.Config{JwtSecret: "a-different-secret"}

	raw, err := GenerateUserToken(uuid.New(), cfg, Access)
	if err != nil {
		t.Fatalf("GenerateUserToken() error = %v", err)
	}

	if _, err := jwt.Parse(raw, func(token *jwt.Token) (any, error) {
		return []byte(other.JwtSecret), nil
	}); err == nil {
		t.Fatal("token verified with a different secret; expected a signature error")
	}
}

func TestGenerateUserToken_InvalidTokenType(t *testing.T) {
	cfg := tokenTestConfig()

	raw, err := GenerateUserToken(uuid.New(), cfg, TokenType("bogus"))
	if err == nil {
		t.Fatal("GenerateUserToken() error = nil, want error for unsupported token type")
	}
	if raw != "" {
		t.Errorf("token = %q, want empty string", raw)
	}
	if want := "invalid token type: bogus"; !strings.Contains(err.Error(), want) {
		t.Errorf("error = %q, want it to contain %q", err, want)
	}
}
