package posts

import (
	"database/sql"

	"github.com/Taterbro/notagram-v2/internal/config"
	"github.com/Taterbro/notagram-v2/internal/db/models"
	"github.com/Taterbro/notagram-v2/internal/middleware"
	"github.com/gin-gonic/gin"
)

func RegisterRoutes(r *gin.RouterGroup, cfg *config.Config, db *sql.DB, redis RedisClient) {
	q := models.New(db)
	h := NewHandler(cfg, q)

	r.POST("/", middleware.RequireTokenType(cfg, middleware.Access, redis), h.CreatePost)
	r.POST("/file", middleware.RequireTokenType(cfg, middleware.Access, redis), h.AddFile)

}
