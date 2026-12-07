package pam

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cloud-idaas/idaas-go-core-sdk/cache"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	coreerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// ErrClosed identifies calls rejected after the client has been closed.
var ErrClosed = errors.New("PAM client is closed")

var credentialAssignment = regexp.MustCompile(`(?i)(api[_-]?key|access[_-]?key[_-]?id|secret[_-]?access[_-]?key|tmp[_-]?secret[_-]?key|tmp[_-]?secret[_-]?id|security[_-]?token|session[_-]?token|refresh[_-]?token|access[_-]?token|client[_-]?secret|token|password|secret|assertion)(["']?\s*[=:]\s*)("(?:[^"\\]|\\.)*"|'[^']*'|[^\s&,"'}]+)`)

func configError(message string) error {
	return coreerrors.NewConfigError("InvalidConfiguration", message, nil)
}

func required(value, field string) error {
	if strings.TrimSpace(value) == "" {
		return configError(field + " must not be empty")
	}
	return nil
}

func closedError() error {
	return coreerrors.NewConfigError("Closed", "PAM client is closed", ErrClosed)
}

func responseError(field string) error {
	return coreerrors.NewCredentialError("InvalidResponse", "Invalid PAM response field "+field, nil)
}

func safeText(value string, secrets ...string) string {
	// Normalize service descriptions for public diagnostics.
	value = credentialAssignment.ReplaceAllString(coreerrors.RedactDescription(value), "${1}${2}***")
	for _, secret := range secrets {
		if secret != "" {
			value = strings.ReplaceAll(value, secret, "***")
		}
	}
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	if len(value) > 512 {
		end := 512
		for !utf8.RuneStart(value[end]) {
			end--
		}
		value = value[:end]
	}
	return value
}

// dependencyError rebuilds Core errors with stable classifications and diagnostics.
func dependencyError(err error) (result error) {
	// Injected errors may contain typed nils whose Error or Unwrap methods panic.
	defer func() {
		if recover() != nil || result == nil {
			result = &diagnosticError{cause: coreerrors.NewHttpError("TransportError", "Invalid dependency error", 0, nil), display: "PAM dependency failed"}
		}
	}()
	budget := 64
	if !dependencyChainWithinBudget(err, &budget) {
		return nil
	}
	return &diagnosticError{cause: classifyDependencyError(err, 8), display: "PAM dependency failed"}
}

// Bound traversal before using errors.Is and errors.As on injected errors.
func dependencyChainWithinBudget(err error, budget *int) bool {
	if isNil(err) {
		return true
	}
	if *budget == 0 {
		return false
	}
	*budget = *budget - 1
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		causes := wrapped.Unwrap()
		if len(causes) > *budget {
			return false
		}
		for _, cause := range causes {
			if !dependencyChainWithinBudget(cause, budget) {
				return false
			}
		}
	case interface{ Unwrap() error }:
		return dependencyChainWithinBudget(wrapped.Unwrap(), budget)
	}
	return true
}

func classifyDependencyError(err error, depth int) error {
	const message = "PAM dependency failed"
	var cause error
	switch {
	case errors.Is(err, context.Canceled):
		cause = context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		cause = context.DeadlineExceeded
	}
	// Retain timeout classification when rebuilding the Core error.
	var networkError net.Error
	if cause == nil && errors.As(err, &networkError) && !isNil(networkError) && networkError.Timeout() {
		cause = safeTimeoutError{}
	}
	var source coreerrors.IDaaSError
	if errors.As(err, &source) && !isNil(source) {
		code := source.ErrorCode()
		requestID := source.RequestId()
		// The outermost SDK error determines the public classification.
		switch typed := source.(type) {
		case *coreerrors.CacheError:
			switch typed {
			case cache.ErrRefreshInBackoff, cache.ErrRefreshWaitTimeout, cache.ErrStaleCredentialReturned,
				cache.ErrRefreshInvalidated, cache.ErrNilRefreshResult, cache.ErrInvalidStaleValueBehavior:
				return typed
			}
			if typed.Is(cache.ErrRefreshInBackoff) {
				return coreerrors.NewCacheError(
					cache.ErrRefreshInBackoff.Code,
					cache.ErrRefreshInBackoff.Message,
					sanitizedDependencyCause(typed.Cause, cause, depth),
				)
			}
			if errors.Is(typed, cache.ErrStaleCredentialReturned) {
				return coreerrors.NewCacheError(
					cache.ErrStaleCredentialReturned.Code,
					cache.ErrStaleCredentialReturned.Message,
					sanitizedDependencyCause(typed.Cause, cause, depth),
				)
			}
			return coreerrors.NewCacheError(code, message, sanitizedDependencyCause(typed.Cause, cause, depth))
		case *coreerrors.IDaaSUnexpectedError:
			return coreerrors.NewUnexpectedError(message, sanitizedDependencyCause(typed.Cause, cause, depth))
		case *coreerrors.ConcurrentOperationError:
			result := coreerrors.NewConcurrentOperationError(message, cause).WithRequestId(requestID)
			result.Code = code
			return result
		case *coreerrors.ConfigError:
			result := coreerrors.NewConfigError(code, message, cause)
			return result.WithRequestId(requestID)
		case *coreerrors.CredentialError:
			return coreerrors.NewCredentialError(code, message, sanitizedDependencyCause(typed.Cause, cause, depth)).WithRequestId(requestID)
		case *coreerrors.EncodingError:
			return coreerrors.NewEncodingError(code, message, cause).WithRequestId(requestID)
		case *coreerrors.ServerError:
			// Core token endpoints classify 5xx causes as OAuth2Error or HttpError.
			var oauth *coreerrors.OAuth2Error
			var httpErr *coreerrors.HttpError
			if errors.As(typed.Cause, &oauth) && !isNil(oauth) {
				oauthID := oauth.RequestId()
				if oauthID == "" {
					oauthID = requestID
				}
				cause = coreerrors.NewOAuth2Error(oauth.HTTPStatus, oauth.OAuthCode, message, "", cause).WithRequestId(oauthID)
			} else if errors.As(typed.Cause, &httpErr) && httpErr != nil {
				cause = coreerrors.NewHttpError(httpErr.ErrorCode(), message, httpErr.StatusCode, cause).WithRequestId(httpErr.RequestId())
			}
			return coreerrors.NewServerError(code, message, typed.StatusCode, cause).WithRequestId(requestID)
		case *coreerrors.OAuth2Error:
			return coreerrors.NewOAuth2Error(typed.HTTPStatus, typed.OAuthCode, message, "", cause).WithRequestId(requestID)
		case *coreerrors.ClientError:
			return coreerrors.NewClientError(code, message, cause).WithRequestId(requestID)
		default:
			var httpError *coreerrors.HttpError
			status := 0
			if errors.As(err, &httpError) && httpError != nil {
				status = httpError.StatusCode
			}
			return coreerrors.NewHttpError(code, message, status, cause).WithRequestId(requestID)
		}
	}
	return coreerrors.NewHttpError("TransportError", message, 0, cause).WithRequestId(coreerrors.RequestIdOf(err))
}

// Rebuild only the bounded diagnostic chain, without retaining upstream error objects.
func sanitizedDependencyCause(err, fallback error, depth int) error {
	if depth == 0 {
		return fallback
	}
	var sdkError coreerrors.IDaaSError
	if errors.As(err, &sdkError) || coreerrors.RequestIdOf(err) != "" {
		return &diagnosticError{cause: classifyDependencyError(err, depth-1), display: "PAM dependency failed"}
	}
	return fallback
}

type safeTimeoutError struct{}

func (safeTimeoutError) Error() string   { return "PAM request timed out" }
func (safeTimeoutError) Timeout() bool   { return true }
func (safeTimeoutError) Temporary() bool { return true }

// Keep remote diagnostics available through Core accessors and errors.As.
// Default formatting uses only locally generated text.
type diagnosticError struct {
	cause   error
	display string
}

func (e *diagnosticError) Error() string    { return e.display }
func (e *diagnosticError) GoString() string { return e.display }
func (e *diagnosticError) Unwrap() error    { return e.cause }

func httpResponseError(response *domain.HttpResponse, secrets ...string) error {
	var wire struct {
		Code        string `json:"error"`
		Description string `json:"error_description"`
	}
	// Unparseable error bodies use fallback diagnostics with the HTTP classification.
	if err := json.Unmarshal(response.Body, &wire); err != nil {
		wire.Code, wire.Description = "", ""
	}
	code := wire.Code
	if code == "" {
		code = "PAMRequestFailed"
	}
	message := safeText(wire.Description, secrets...)
	if message == "" {
		message = "PAM API request failed"
	}
	requestID := response.RequestId()
	cause := coreerrors.NewHttpError(code, message, response.StatusCode, nil).WithRequestId(requestID)
	var classified error
	if response.StatusCode >= 500 {
		classified = coreerrors.NewServerError(code, message, response.StatusCode, cause).WithRequestId(requestID)
	} else {
		classified = coreerrors.NewClientError(code, message, cause).WithRequestId(requestID)
	}
	return &diagnosticError{cause: classified, display: "PAM request failed (HTTP " + strconv.Itoa(response.StatusCode) + ")"}
}
