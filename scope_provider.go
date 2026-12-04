package pam

import (
	"context"
	"sync"

	"github.com/cloud-idaas/idaas-go-core-sdk/credential"
	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

type credentialGetter func(context.Context) (credential.IDaaSCredential, error)

type providerAttempt struct {
	done     chan struct{}
	provider provider.IDaaSCredentialProvider
	err      error
}

// Core can warm up a new scope during lookup. Share that bounded operation
// across callers while letting each caller stop waiting on its own context.
type scopeProvider struct {
	mu      sync.Mutex
	resolve func() (provider.IDaaSCredentialProvider, error)
	attempt *providerAttempt
}

func (p *scopeProvider) getCredential(ctx context.Context) (credential.IDaaSCredential, error) {
	p.mu.Lock()
	a := p.attempt
	if a == nil {
		a = &providerAttempt{done: make(chan struct{})}
		p.attempt = a
		go p.load(a)
	}
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-a.done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if a.err != nil {
			return nil, a.err
		}
		return a.provider.GetCredentialWithContext(ctx)
	}
}

func (p *scopeProvider) load(a *providerAttempt) {
	defer func() {
		if recover() != nil || (a.err == nil && isNil(a.provider)) {
			a.err = configError("Core could not resolve the PAM credential provider")
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if a.err != nil {
			p.attempt = nil
		} else {
			p.resolve = nil
		}
		close(a.done)
	}()
	a.provider, a.err = p.resolve()
}
