package apperr

import (
	"errors"
	"fmt"
	"net/http"
)

// Code represents a stable, machine-readable business error identifier shared across Server, Agent, Panel, and Client.
type Code string

const (
	CodeInvalidArgument         Code = "INVALID_ARGUMENT"
	CodeAuthUnauthorized        Code = "AUTH_UNAUTHORIZED"
	CodeAuthInvalidCredentials  Code = "AUTH_INVALID_CREDENTIALS"
	CodeClientTokenRevoked      Code = "CLIENT_TOKEN_REVOKED"
	CodeAuthForbidden           Code = "AUTH_FORBIDDEN"
	CodeAccountExpired          Code = "ACCOUNT_EXPIRED"
	CodeQuotaDeviceLimitReached Code = "QUOTA_DEVICE_LIMIT_REACHED"
	CodeQuotaTrafficExhausted   Code = "QUOTA_TRAFFIC_EXHAUSTED"
	CodeCapabilityUnsupported   Code = "CAPABILITY_UNSUPPORTED"
	CodeResourceNotFound        Code = "RESOURCE_NOT_FOUND"
	CodeResourceConflict        Code = "RESOURCE_CONFLICT"
	CodeIPAMPoolExhausted       Code = "IPAM_POOL_EXHAUSTED"
	CodeRedeemCodeInvalid       Code = "REDEEM_CODE_INVALID"
	CodeRateLimited             Code = "RATE_LIMITED"
	CodeDriverSyncFailed        Code = "DRIVER_SYNC_FAILED"
	CodeInternalError           Code = "INTERNAL_ERROR"
)

// Error encapsulates a user-safe semantic error message alongside an internal Cause that is never exposed in HTTP responses.
type Error struct {
	Code       Code           `json:"code"`
	HTTPStatus int            `json:"-"`
	Message    string         `json:"message"`
	Details    map[string]any `json:"details,omitempty"`
	Cause      error          `json:"-"`
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("[%s] %s: %v", e.Code, e.Message, e.Cause)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error {
	return e.Cause
}

func (e *Error) WithCause(cause error) *Error {
	clone := *e
	clone.Cause = cause
	return &clone
}

func (e *Error) WithDetails(details map[string]any) *Error {
	clone := *e
	clone.Details = details
	return &clone
}

func New(code Code, status int, message string) *Error {
	return &Error{
		Code:       code,
		HTTPStatus: status,
		Message:    message,
	}
}

func BadRequest(message string) *Error {
	return New(CodeInvalidArgument, http.StatusBadRequest, message)
}

func Unauthorized(message string) *Error {
	if message == "" {
		message = "登录凭证缺失或已过期，请重新登录"
	}
	return New(CodeAuthUnauthorized, http.StatusUnauthorized, message)
}

func InvalidCredentials() *Error {
	return New(CodeAuthInvalidCredentials, http.StatusUnauthorized, "用户名或密码错误")
}

func ClientTokenRevoked() *Error {
	return New(CodeClientTokenRevoked, http.StatusUnauthorized, "设备同步凭证已失效或已被管理员吊销")
}

func Forbidden(message string) *Error {
	if message == "" {
		message = "当前账号缺少执行此操作的权限"
	}
	return New(CodeAuthForbidden, http.StatusForbidden, message)
}

func AccountExpired() *Error {
	return New(CodeAccountExpired, http.StatusForbidden, "当前账号套餐有效期已到期，请续期后使用")
}

func QuotaDeviceLimit(current, max int) *Error {
	return New(
		CodeQuotaDeviceLimitReached,
		http.StatusForbidden,
		fmt.Sprintf("当前账号可用设备配额已达上限（%d/%d），请先移除旧设备或扩容配额", current, max),
	).WithDetails(map[string]any{
		"current_devices": current,
		"max_devices":     max,
	})
}

func QuotaTrafficExhausted(usedBytes, limitBytes int64) *Error {
	return New(
		CodeQuotaTrafficExhausted,
		http.StatusForbidden,
		"当前统计周期可用流量已耗尽",
	).WithDetails(map[string]any{
		"traffic_used_bytes":  usedBytes,
		"traffic_limit_bytes": limitBytes,
	})
}

func CapabilityUnsupported(capability string) *Error {
	return New(
		CodeCapabilityUnsupported,
		http.StatusForbidden,
		fmt.Sprintf("当前网络的底层协议驱动不支持能力项: %s", capability),
	).WithDetails(map[string]any{"capability": capability})
}

func NotFound(resource string) *Error {
	return New(CodeResourceNotFound, http.StatusNotFound, fmt.Sprintf("%s不存在或已被删除", resource))
}

func Conflict(message string) *Error {
	return New(CodeResourceConflict, http.StatusConflict, message)
}

func IPAMPoolExhausted(cidr string) *Error {
	return New(CodeIPAMPoolExhausted, http.StatusConflict, fmt.Sprintf("网络地址池 %s 已无可用 IP 地址", cidr))
}

func RedeemInvalid(message string) *Error {
	return New(CodeRedeemCodeInvalid, http.StatusUnprocessableEntity, message)
}

func RateLimited(message string) *Error {
	if message == "" {
		message = "请求过于频繁，请稍后再试"
	}
	return New(CodeRateLimited, http.StatusTooManyRequests, message)
}

func DriverSyncFailed(cause error) *Error {
	return New(CodeDriverSyncFailed, http.StatusInternalServerError, "节点网络配置下发或调谐失败，请联系管理员查看日志").WithCause(cause)
}

func Internal(message string, cause error) *Error {
	if message == "" {
		message = "服务端内部处理异常，请稍后重试"
	}
	return New(CodeInternalError, http.StatusInternalServerError, message).WithCause(cause)
}

// From extracts a semantic *Error from any error value, wrapping unknown errors safely as CodeInternalError.
func From(err error) *Error {
	if err == nil {
		return nil
	}
	var target *Error
	if errors.As(err, &target) {
		return target
	}
	return Internal("", err)
}
