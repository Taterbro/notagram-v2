package posts

import (
	"context"
	"time"

	"github.com/Taterbro/notagram-v2/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

type PostQuery interface {
}
type Handler struct {
	cfg *config.Config
	q   PostQuery
}

type RedisClient interface {
	Set(ctx context.Context, key string, value any, expiration time.Duration) *redis.StatusCmd
	Get(ctx context.Context, key string) *redis.StringCmd
}

func NewHandler(cfg *config.Config, q PostQuery) *Handler {
	return &Handler{
		cfg: cfg,
		q:   q,
	}
}

func (h Handler) CreatePost(c *gin.Context) {}
