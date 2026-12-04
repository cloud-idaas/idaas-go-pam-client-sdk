package pam

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cloud-idaas/idaas-go-core-sdk/provider"
)

func TestScopeWaitCancellationAndFailedLoadRetry(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	offline := errors.New("offline")
	calls := 0
	p := &scopeProvider{resolve: func() (provider.IDaaSCredentialProvider, error) {
		calls++
		if calls == 1 {
			close(entered)
			<-release
			panic("synthetic provider failure")
		}
		return nil, offline
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waiter := make(chan error, 1)
	go func() {
		_, err := p.getCredential(ctx)
		waiter <- err
	}()
	<-entered
	p.mu.Lock()
	attempt := p.attempt
	p.mu.Unlock()
	cancel()
	select {
	case err := <-waiter:
		if !errors.Is(err, context.Canceled) {
			t.Error("caller cancellation was lost")
		}
	case <-time.After(time.Second):
		t.Error("canceled caller waited for the shared acquisition")
	}
	close(release)
	<-attempt.done
	if attempt.err == nil {
		t.Fatal("provider failure was lost")
	}
	if _, err := p.getCredential(context.Background()); !errors.Is(err, offline) || calls != 2 {
		t.Fatal("failed provider acquisition was not retried")
	}
}
