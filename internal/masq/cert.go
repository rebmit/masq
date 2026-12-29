package masq

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
)

// certReloader serves a TLS certificate from certPath/keyPath and reloads it
// automatically via OS file-change notifications (inotify/kqueue) whenever
// either file is updated or atomically replaced. If a reload fails mid-write,
// it logs a warning and continues serving the last known-good certificate.
type certReloader struct {
	certPath string
	keyPath  string
	log      *slog.Logger

	mu   sync.RWMutex
	cert *tls.Certificate

	cancel context.CancelFunc
	done   chan struct{}
}

func newCertReloader(certPath, keyPath string, log *slog.Logger) (*certReloader, error) {
	if log == nil {
		log = slog.Default()
	}
	cert, err := loadCertPair(certPath, keyPath, log)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	r := &certReloader{
		certPath: certPath,
		keyPath:  keyPath,
		log:      log,
		cert:     cert,
		cancel:   cancel,
		done:     make(chan struct{}),
	}

	// Verify watcher setup synchronously so invalid directories fail fast.
	ready := make(chan error, 1)
	go func() {
		defer close(r.done)
		err := watchFilesWithReady(ctx, []string{certPath, keyPath}, log, ready, r.reload)
		if err != nil {
			log.Warn("TLS certificate watcher stopped", "error", err)
		}
	}()
	if err := <-ready; err != nil {
		cancel()
		<-r.done
		return nil, err
	}
	return r, nil
}

func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	cert := r.cert
	r.mu.RUnlock()
	return cert, nil
}

func (r *certReloader) reload() {
	cert, err := loadCertPair(r.certPath, r.keyPath, r.log)
	if err != nil {
		r.log.Warn("reload TLS certificate failed; keeping cached certificate", "error", err)
		return
	}
	r.mu.Lock()
	r.cert = cert
	r.mu.Unlock()
	r.log.Info("reloaded TLS certificate", "cert", r.certPath)
}

func (r *certReloader) Close() {
	r.cancel()
	<-r.done
}

func loadCertPair(certPath, keyPath string, log *slog.Logger) (*tls.Certificate, error) {
	kInfo, err := os.Stat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("masq: stat TLS key %q: %w", keyPath, err)
	}
	if kInfo.Mode().IsRegular() && kInfo.Mode().Perm()&0o077 != 0 {
		log.Warn("external TLS private key is group/world accessible", "path", keyPath, "mode", fmt.Sprintf("%04o", kInfo.Mode().Perm()))
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("masq: load TLS key pair: %w", err)
	}
	return &pair, nil
}
