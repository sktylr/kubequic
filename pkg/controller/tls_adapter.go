package controller

import "github.com/go-logr/logr"

// A tlsAdapter acts as a bridge between events pushed by a [tls.Manager] and
// control plane logic. Its main functionality is to propagate changes to the
// data plane.
type tlsAdapter struct {
	log logr.Logger
}

// OnBackendChange is called whenever a backend's TLS setup changes per our
// internal TLS store.
func (a *tlsAdapter) OnBackendChange() {
	a.log.Info("Backend TLS change noticed, doing nothing ...")
}

// OnBackendChange is called whenever a CA certificate is modified by our
// internal TLS store.
func (a *tlsAdapter) OnCertificateChange() {
	a.log.Info("CA Certificate change noticed, doing nothing ...")
}
