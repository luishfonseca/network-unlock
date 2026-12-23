package lib

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatalf("allocate ipv6 loopback port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func makeClientCreds(t *testing.T, ips []net.IP) (certPEM, keyPEM []byte, fp [32]byte) {
	t.Helper()
	cert, err := GenerateCertificate("test-client", ips)
	if err != nil {
		t.Fatalf("generate client cert: %v", err)
	}
	certPEM, err = EncodeCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("encode client cert: %v", err)
	}
	keyPEM, err = EncodeKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("encode client key: %v", err)
	}
	fp = sha256.Sum256(cert.Certificate[0])
	return certPEM, keyPEM, fp
}

func startTestServer(t *testing.T, srv *Server, ttl time.Duration) (regAddr, unlockAddr string) {
	t.Helper()
	regAddr = freePort(t)
	unlockAddr = freePort(t)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	go func() {
		_ = srv.ServeRegister(ctx, regAddr)
	}()
	go func() {
		_ = srv.ServeUnlock(ctx, ttl, unlockAddr)
	}()

	// Wait until both listeners accept TCP connections.
	deadline := time.Now().Add(3 * time.Second)
	for _, addr := range []string{regAddr, unlockAddr} {
		for {
			c, err := net.DialTimeout("tcp6", addr, 50*time.Millisecond)
			if err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("listener %s did not start: %v", addr, err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	return regAddr, unlockAddr
}

func TestRegisterParseCertIPUnlockAndSingleUse(t *testing.T) {
	loopback := net.ParseIP("::1")
	srv := NewServer(func() (net.IP, error) { return loopback, nil })
	regAddr, unlockAddr := startTestServer(t, srv, time.Minute)

	certPEM, keyPEM, fp := makeClientCreds(t, []net.IP{loopback, loopback})
	want := []byte("super-secret-share-a")

	peerPEM, err := Register(context.Background(), loopback, regAddr, fp, want)
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	peerIP, err := ParseCertIP(peerPEM)
	if err != nil {
		t.Fatalf("ParseCertIP failed: %v", err)
	}
	if !peerIP.Equal(loopback) {
		t.Fatalf("expected peer IP ::1, got %s", peerIP)
	}

	got, err := Unlock(context.Background(), unlockAddr, certPEM, keyPEM, peerPEM)
	if err != nil {
		t.Fatalf("unlock failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("secret mismatch: got %q, want %q", got, want)
	}

	// Second unlock must fail (single-use delete-on-read).
	if _, err := Unlock(context.Background(), unlockAddr, certPEM, keyPEM, peerPEM); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 on replay unlock, got: %v", err)
	}
}

func TestUnlockUnknownCertReturns403WithoutPanic(t *testing.T) {
	loopback := net.ParseIP("::1")
	srv := NewServer(func() (net.IP, error) { return loopback, nil })
	_, unlockAddr := startTestServer(t, srv, time.Minute)

	serverCert, err := srv.EnsureCert()
	if err != nil {
		t.Fatalf("ensure cert: %v", err)
	}
	peerPEM, err := EncodeCertificate(serverCert.Certificate[0])
	if err != nil {
		t.Fatalf("encode server cert: %v", err)
	}

	certPEM, keyPEM, _ := makeClientCreds(t, []net.IP{loopback, loopback})
	if _, err := Unlock(context.Background(), unlockAddr, certPEM, keyPEM, peerPEM); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for unknown cert, got: %v", err)
	}
}

func TestUnlockExpiredTTLReturns403(t *testing.T) {
	loopback := net.ParseIP("::1")
	srv := NewServer(func() (net.IP, error) { return loopback, nil })
	regAddr, unlockAddr := startTestServer(t, srv, 50*time.Millisecond)

	certPEM, keyPEM, fp := makeClientCreds(t, []net.IP{loopback, loopback})
	peerPEM, err := Register(context.Background(), loopback, regAddr, fp, []byte("share"))
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	if _, err := Unlock(context.Background(), unlockAddr, certPEM, keyPEM, peerPEM); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for expired entry, got: %v", err)
	}
}

func TestUnlockIPMismatchReturns403(t *testing.T) {
	loopback := net.ParseIP("::1")
	srv := NewServer(func() (net.IP, error) { return loopback, nil })
	regAddr, unlockAddr := startTestServer(t, srv, time.Minute)

	wrongIP := net.ParseIP("2001:db8::1")
	certPEM, keyPEM, fp := makeClientCreds(t, []net.IP{loopback, wrongIP})
	peerPEM, err := Register(context.Background(), loopback, regAddr, fp, []byte("share"))
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}

	if _, err := Unlock(context.Background(), unlockAddr, certPEM, keyPEM, peerPEM); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for IP mismatch, got: %v", err)
	}
}

func TestDynamicIPv6CertRotation(t *testing.T) {
	var current atomic.Value
	ip1 := net.ParseIP("2001:db8::10")
	ip2 := net.ParseIP("2001:db8::20")
	current.Store(ip1)

	srv := NewServer(func() (net.IP, error) {
		return current.Load().(net.IP), nil
	})

	c1, err := srv.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate #1: %v", err)
	}
	pem1, _ := EncodeCertificate(c1.Certificate[0])
	got1, err := ParseCertIP(pem1)
	if err != nil || !got1.Equal(ip1) {
		t.Fatalf("expected %s, got %s (err=%v)", ip1, got1, err)
	}

	// Same IP reuses the cached certificate.
	c1Again, err := srv.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate #1 repeat: %v", err)
	}
	if !bytes.Equal(c1.Certificate[0], c1Again.Certificate[0]) {
		t.Fatalf("expected cached certificate to be reused when IP is unchanged")
	}

	// IP rotation regenerates the certificate with the new SAN.
	current.Store(ip2)
	c2, err := srv.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate #2: %v", err)
	}
	pem2, _ := EncodeCertificate(c2.Certificate[0])
	got2, err := ParseCertIP(pem2)
	if err != nil || !got2.Equal(ip2) {
		t.Fatalf("expected %s, got %s (err=%v)", ip2, got2, err)
	}
	if bytes.Equal(c1.Certificate[0], c2.Certificate[0]) {
		t.Fatalf("expected certificate to rotate when IP changed")
	}
}
