package pam

import (
	"context"
	"errors"
	"net/http/httptrace"
	"sync/atomic"

	"github.com/cloud-idaas/idaas-go-core-sdk/constants"
	"github.com/cloud-idaas/idaas-go-core-sdk/domain"
	coreerrors "github.com/cloud-idaas/idaas-go-core-sdk/errors"
)

// Core owns wire encoding, TLS, origin restrictions, response limits and phase
// deadlines. PAM preserves its existing whole-HTTP-request timeout on top, after
// credential resolution. Injected transports retain their caller-owned policy.
func (c *Client) executeHTTP(ctx context.Context, request *domain.HttpRequest) (*domain.HttpResponse, error) {
	if !c.ownedHTTP {
		return c.http.ExecuteContext(ctx, request)
	}
	ctx, cancel := context.WithTimeout(ctx, c.httpTimeout)
	defer cancel()
	var connected int32
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { atomic.StoreInt32(&connected, 0) },
		GotConn: func(httptrace.GotConnInfo) { atomic.StoreInt32(&connected, 1) },
	})
	response, err := c.http.ExecuteContext(ctx, request)
	if errors.Is(err, context.DeadlineExceeded) && atomic.LoadInt32(&connected) == 1 {
		// A caller or PAM total deadline may fire before Core's phase timer.
		// Once connected, retain PAM's established ReadTimeOut classification.
		status := 0
		var target *coreerrors.HttpError
		if errors.As(err, &target) {
			status = target.StatusCode
		}
		return nil, coreerrors.NewHttpError(constants.ReadTimeOut, "PAM HTTP read deadline exceeded", status, context.DeadlineExceeded)
	}
	return response, err
}
