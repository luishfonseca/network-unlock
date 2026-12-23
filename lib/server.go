package lib

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type Fingerprint [32]byte

type Entry struct {
	secret []byte
	remote net.IP
	when   time.Time
}

// Server holds registered ephemeral shares and rotates its self-signed TLS
// certificate automatically whenever the host's detected IPv6 changes.
type Server struct {
	mu     sync.Mutex
	stored map[Fingerprint]*Entry

	certMu    sync.Mutex
	currentIP net.IP
	cert      tls.Certificate
	detectIP  func() (net.IP, error)
}

func NewServer(detectIP func() (net.IP, error)) *Server {
	return &Server{
		stored:   map[Fingerprint]*Entry{},
		detectIP: detectIP,
	}
}

// EnsureCert returns a TLS certificate valid for the server's current public IP,
// regenerating it only if the detected IP has changed.
func (s *Server) EnsureCert() (tls.Certificate, error) {
	ip, err := s.detectIP()
	if err != nil {
		return tls.Certificate{}, err
	}

	s.certMu.Lock()
	defer s.certMu.Unlock()

	if len(s.cert.Certificate) > 0 && s.currentIP.Equal(ip) {
		return s.cert, nil
	}

	cert, err := GenerateCertificate("network-unlock-server", []net.IP{ip})
	if err != nil {
		return tls.Certificate{}, err
	}

	if s.currentIP != nil {
		log.Printf("serve: rotated server certificate %s -> %s", s.currentIP, ip)
	} else {
		log.Printf("serve: generated server certificate for %s", ip)
	}

	s.currentIP = ip
	s.cert = cert
	return cert, nil
}

// GetCertificate implements tls.Config.GetCertificate so the unlock listener
// serves the latest rotated certificate without restarting.
func (s *Server) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, err := s.EnsureCert()
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

// ServeRegister runs on the trusted internal network over plain HTTP.
// Clients deposit their secret share here before rebooting; the server
// returns its current certificate so the client can pin it and read its
// live unlock IP from the certificate's SAN.
func (s *Server) ServeRegister(ctx context.Context, addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/register/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			log.Printf("register: method not allowed: %s", r.Method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		arg := strings.TrimPrefix(r.URL.Path, "/register/")
		fp, err := hex.DecodeString(arg)
		if err != nil || len(fp) != 32 {
			log.Printf("register: bad fingerprint: %s", arg)
			http.Error(w, "bad fingerprint", http.StatusBadRequest)
			return
		}

		remote, err := parseIP(r.RemoteAddr)
		if err != nil {
			log.Printf("register: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		secret, err := io.ReadAll(io.LimitReader(r.Body, 1024))
		if err != nil {
			log.Printf("register: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		cert, err := s.EnsureCert()
		if err != nil {
			log.Printf("register: ensure certificate: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		certPem, err := EncodeCertificate(cert.Certificate[0])
		if err != nil {
			log.Printf("register: encode certificate: %v", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		// Reject duplicates: each fingerprint is single-use, so a second
		// registration with the same fingerprint means something is wrong.
		s.mu.Lock()
		if _, exists := s.stored[Fingerprint(fp)]; exists {
			s.mu.Unlock()
			log.Printf("register: rejected duplicate fingerprint: %x", fp)
			http.Error(w, "duplicate registration", http.StatusConflict)
			return
		}
		s.stored[Fingerprint(fp)] = &Entry{
			secret: secret,
			remote: remote,
			when:   time.Now(),
		}
		s.mu.Unlock()

		log.Printf("register: remote=%s fingerprint=%x", r.RemoteAddr, fp)
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(certPem); err != nil {
			log.Printf("register: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	})

	ln, err := listen(ctx, addr)
	if err != nil {
		return err
	}

	return http.Serve(ln, mux)
}

// ServeUnlock runs on the external/public network over mTLS.
// The client authenticates with the ephemeral cert it generated during prepare;
// the server identifies it by the cert's fingerprint and returns the stored share.
func (s *Server) ServeUnlock(ctx context.Context, ttl time.Duration, addr string) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/unlock", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		cert := r.TLS.PeerCertificates[0]
		fp := sha256.Sum256(cert.Raw)

		// Delete-on-read: each share can only be retrieved once.
		// This limits the window for replay if the TLS session is somehow compromised.
		s.mu.Lock()
		entry, found := s.stored[fp]
		if found {
			delete(s.stored, fp)
			if time.Since(entry.when) > ttl {
				found = false
			}
		}
		s.mu.Unlock()

		if !found {
			log.Printf("unlock: rejected, no entry for %x", fp)
			http.Error(w, "no entry found", http.StatusForbidden)
			return
		}

		remote, err := parseIP(r.RemoteAddr)
		if err != nil {
			log.Printf("unlock: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// The client's cert was issued with its internal + public IPs as SANs.
		// Verify that the IPs the server has actually seen (registration source
		// and current connection source) match those claimed SANs -- this binds
		// the cert to the network identity observed by the server on both networks.
		remoteAddrs := []net.IP{remote, entry.remote}
		certAddrs := slices.Clone(cert.IPAddresses)
		if !equalAddrs(remoteAddrs, certAddrs) {
			log.Printf("unlock: rejected, IP mismatch: remote=%v cert=%v", remoteAddrs, certAddrs)
			http.Error(w, "IP mismatch", http.StatusForbidden)
			return
		}

		log.Printf("unlock: remote=%s fingerprint=%x", r.RemoteAddr, fp)
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := w.Write(entry.secret); err != nil {
			log.Printf("unlock: %v", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	})

	ln, err := listen(ctx, addr)
	if err != nil {
		return err
	}

	return (&http.Server{
		Handler: mux,
		TLSConfig: &tls.Config{
			GetCertificate: s.GetCertificate,
			// RequireAnyClientCert, not RequireAndVerify -- the client certs are
			// self-signed, so there's no CA to verify against. Authentication is
			// done by matching the cert fingerprint to a registered entry instead.
			ClientAuth: tls.RequireAnyClientCert,
			MinVersion: tls.VersionTLS13,
		},
	}).ServeTLS(ln, "", "")
}

func (s *Server) CleanupEntries(ttl time.Duration) int {
	count := 0

	s.mu.Lock()
	for fp, entry := range s.stored {
		if time.Since(entry.when) > ttl {
			delete(s.stored, fp)
			count++
		}
	}
	s.mu.Unlock()

	return count
}

// listen creates a TCP listener with IP_FREEBIND / IPV6_FREEBIND so the server
// can bind to an address before the interface is fully configured. This lets the
// service start early at boot, even before the network stack has assigned IPs.
func listen(ctx context.Context, addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	v6 := ip != nil && ip.To4() == nil

	network := "tcp"
	if v6 {
		network = "tcp6"
	}

	return (&net.ListenConfig{
		// https://systemd.io/NETWORK_ONLINE/
		// https://iximiuz.com/en/posts/go-net-http-setsockopt-example/
		Control: func(network, addr string, conn syscall.RawConn) error {
			var operr error
			if err := conn.Control(func(fd uintptr) {
				if v6 {
					operr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1)
				} else {
					operr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1)
				}
			}); err != nil {
				return err
			}
			return operr
		},
	}).Listen(ctx, network, addr)
}

func parseIP(addr string) (net.IP, error) {
	addr, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	ip := net.ParseIP(addr)
	if ip == nil {
		return nil, fmt.Errorf("parse ip %s", addr)
	}

	return ip, nil
}

func normalizeIPs(addrs []net.IP) []net.IP {
	out := make([]net.IP, len(addrs))
	for i, ip := range addrs {
		out[i] = ip.To16()
	}
	return out
}

func equalAddrs(remoteAddrs []net.IP, certAddrs []net.IP) bool {
	remoteAddrs = normalizeIPs(remoteAddrs)
	certAddrs = normalizeIPs(certAddrs)

	slices.SortFunc(remoteAddrs, func(i, j net.IP) int {
		return bytes.Compare(i, j)
	})

	slices.SortFunc(certAddrs, func(i, j net.IP) int {
		return bytes.Compare(i, j)
	})

	return slices.EqualFunc(remoteAddrs, certAddrs, func(i, j net.IP) bool {
		return i.Equal(j)
	})
}
