package response

import (
	"log/slog"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/nexuswan/nexuswan/packages/go-pkg/apperr"
	"github.com/nexuswan/nexuswan/packages/go-pkg/logger"
	"github.com/nexuswan/nexuswan/server/internal/repo"
)

type Envelope struct {
	Success   bool          `json:"success"`
	Data      any           `json:"data,omitempty"`
	Error     *apperr.Error `json:"error,omitempty"`
	RequestID string        `json:"request_id"`
}

func OK(c *gin.Context, data any) {
	c.JSON(http.StatusOK, Envelope{
		Success:   true,
		Data:      data,
		RequestID: logger.RequestIDFromContext(c.Request.Context()),
	})
}

func Created(c *gin.Context, data any) {
	c.JSON(http.StatusCreated, Envelope{
		Success:   true,
		Data:      data,
		RequestID: logger.RequestIDFromContext(c.Request.Context()),
	})
}

func Fail(c *gin.Context, err error, baseLog *slog.Logger) {
	appErr := apperr.From(err)
	if appErr == nil {
		appErr = apperr.Internal("", nil)
	}

	if appErr.HTTPStatus >= http.StatusInternalServerError {
		logger.FromContext(c.Request.Context(), baseLog).Error("internal request failure",
			slog.String("code", string(appErr.Code)),
			slog.String("message", appErr.Message),
			slog.Any("cause", appErr.Cause),
			slog.String("path", c.Request.URL.Path),
		)
	}

	c.AbortWithStatusJSON(appErr.HTTPStatus, Envelope{
		Success:   false,
		Error:     appErr,
		RequestID: logger.RequestIDFromContext(c.Request.Context()),
	})
}

// BindJSON binds request JSON into dst or writes a standardized 400 INVALID_ARGUMENT envelope.
func BindJSON[T any](c *gin.Context, dst *T, baseLog *slog.Logger) bool {
	if err := c.ShouldBindJSON(dst); err != nil {
		Fail(c, apperr.BadRequest("请求参数格式不合法或缺少必填项").WithCause(err), baseLog)
		return false
	}
	return true
}

// ParsePageRequest extracts standardized page & page_size query parameters.
func ParsePageRequest(c *gin.Context) repo.PageRequest {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "20"))
	return repo.PageRequest{
		Page:     page,
		PageSize: pageSize,
	}
}
