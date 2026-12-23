package lib

import (
	"fmt"
	"net"
)

// DetectGlobalIPv6 performs a non-sending UDP6 route lookup to determine the
// host's current global unicast IPv6 address.
func DetectGlobalIPv6() (net.IP, error) {
	conn, err := net.Dial("udp6", "[2606:4700:4700::1111]:443")
	if err != nil {
		return nil, fmt.Errorf("detect global ipv6: %w", err)
	}
	defer conn.Close()

	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil {
		return nil, fmt.Errorf("detect global ipv6: unexpected local address %v", conn.LocalAddr())
	}

	if addr.IP.To4() != nil || !addr.IP.IsGlobalUnicast() || addr.IP.IsPrivate() {
		return nil, fmt.Errorf("detect global ipv6: address %s is not global unicast IPv6", addr.IP)
	}

	return addr.IP, nil
}

// DetectSourceIP performs a non-sending UDP route lookup to determine the local
// source IP the kernel selects for reaching remote (host:port).
func DetectSourceIP(remote string) (net.IP, error) {
	conn, err := net.Dial("udp", remote)
	if err != nil {
		return nil, fmt.Errorf("detect source ip for %s: %w", remote, err)
	}
	defer conn.Close()

	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil {
		return nil, fmt.Errorf("detect source ip for %s: unexpected local address %v", remote, conn.LocalAddr())
	}

	return addr.IP, nil
}
