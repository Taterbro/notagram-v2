package posts

import (
	"context"
	"database/sql"
	"log/slog"
	"mime/multipart"
	"net/http"
	"time"

	"github.com/Taterbro/notagram-v2/internal/api"
	"github.com/Taterbro/notagram-v2/internal/config"
	"github.com/Taterbro/notagram-v2/internal/db/models"
	"github.com/Taterbro/notagram-v2/internal/utils"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

type PostQuery interface {
	CreatePost(ctx context.Context, arg models.CreatePostParams) (models.Post, error)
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

type CreatePostBody struct {
	EncryptedTitle    string `json:"encrypted_title"`
	EncryptedCaption  string `json:"encrypted_caption"`
	EncryptedMood     string `json:"encrypted_mood"`
	EncryptedEntryKey string `json:"encrypted_entry_key" binding:"required"`
}

func (h Handler) CreatePost(c *gin.Context) {
	userID, ok := c.Get("user_id")
	if !ok {
		api.Error(c, http.StatusUnauthorized, "missing user id", nil)
		return
	}
	userUUID, ok := userID.(uuid.UUID)
	if !ok {
		api.Error(c, http.StatusUnauthorized, "invalid user id", nil)
		return
	}

	var req CreatePostBody
	if err := c.ShouldBindJSON(&req); err != nil {
		errs := utils.FormatValidationErrors(err)
		api.Error(c, http.StatusBadRequest, "invalid body", errs)
		return
	}

	_, err := h.q.CreatePost(c, models.CreatePostParams{
		UserID:            userUUID,
		EncryptedTitle:    sql.NullString{String: req.EncryptedTitle, Valid: req.EncryptedTitle != ""},
		EncryptedCaption:  sql.NullString{String: req.EncryptedCaption, Valid: req.EncryptedCaption != ""},
		EncryptedMood:     sql.NullString{String: req.EncryptedMood, Valid: req.EncryptedMood != ""},
		EncryptedEntryKey: req.EncryptedEntryKey,
	})
	if err != nil {
		slog.Error("error while creating post", "err", err, "user_id", userUUID)
		api.Error(c, http.StatusInternalServerError, "something went horribly wrong", nil)
		return
	}

	api.Success(c, http.StatusCreated, nil)
}

type AddFileBody struct {
	PostID    string                `form:"file_id" binding:"required"`
	FileIndex int                   `form:"file_index" binding:"required"`
	MimeType  string                `form:"mime_type" binding:"required"`
	FileSize  int                   `form:"file_size" binding:"required"`
	File      *multipart.FileHeader `form:"file" binding:"required"`
}

func (h Handler) AddFile(c *gin.Context) {
	var req AddFileBody
	if err := c.ShouldBindJSON(&req); err != nil {
		errs := utils.FormatValidationErrors(err)
		api.Error(c, http.StatusBadRequest, "invalid body", errs)
		return
	}

}
