#!/usr/bin/env python3
"""Patch throneproj/xray-core inside ThroneCore build to support sockopt.dialMode
(Decoy222.<ttl|auto>.<sni> SNI spoofing, oob.<b>[,...], ttl.<n>).
"""
import os
import re
import subprocess
import sys

DIAL_MODE_LINUX_GO = r'''//go:build linux

package internet

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

type dialModeConn struct {
	net.Conn
	mode string
	once sync.Once
}

func wrapDialModeConn(conn net.Conn, sockopt *SocketConfig) net.Conn {
	if conn == nil || sockopt == nil {
		return conn
	}
	mode := strings.TrimSpace(sockopt.DialMode)
	if mode == "" {
		return conn
	}
	if _, ok := conn.(*net.TCPConn); !ok {
		return conn
	}
	return &dialModeConn{Conn: conn, mode: mode}
}

func (c *dialModeConn) Write(p []byte) (int, error) {
	c.once.Do(func() {
		c.applyBeforeFirstWrite()
	})
	return c.Conn.Write(p)
}

func (c *dialModeConn) applyBeforeFirstWrite() {
	tcpConn, ok := c.Conn.(*net.TCPConn)
	if !ok {
		return
	}
	lower := strings.ToLower(c.mode)
	switch {
	case strings.HasPrefix(lower, "oob."):
		c.applyOOB(tcpConn, c.mode[4:])
	case strings.HasPrefix(lower, "ttl."):
		if ttl, err := strconv.Atoi(strings.TrimSpace(c.mode[4:])); err == nil && ttl >= 1 && ttl <= 255 {
			setConnTTL(tcpConn, ttl)
		}
	case strings.HasPrefix(lower, "decoy222."):
		c.applyDecoySNI(tcpConn, c.mode[9:])
	}
}

func (c *dialModeConn) applyOOB(tcpConn *net.TCPConn, spec string) {
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return
	}
	parts := strings.Split(spec, ",")
	for _, part := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || v < 0 || v > 255 {
			continue
		}
		b := []byte{byte(v)}
		_ = raw.Control(func(fd uintptr) {
			_ = syscall.Sendto(int(fd), b, syscall.MSG_OOB, nil)
		})
	}
}

func (c *dialModeConn) applyDecoySNI(tcpConn *net.TCPConn, spec string) {
	// Format: <ttl|auto>.<sni> or <sni>
	ttl := 4
	sni := strings.TrimSpace(spec)
	if idx := strings.IndexByte(sni, '.'); idx > 0 {
		prefix := sni[:idx]
		rest := sni[idx+1:]
		if strings.EqualFold(prefix, "auto") {
			ttl = 4
			sni = rest
		} else if n, err := strconv.Atoi(prefix); err == nil && n >= 1 && n <= 32 {
			ttl = n
			sni = rest
		}
	}
	if sni == "" {
		return
	}
	_ = tcpConn.SetNoDelay(true)
	origTTL := getConnTTL(tcpConn)
	if origTTL <= 0 {
		origTTL = 64
	}
	decoy := buildDecoyClientHello(sni)
	if setConnTTL(tcpConn, ttl) {
		_, _ = tcpConn.Write(decoy)
		setConnTTL(tcpConn, origTTL)
	}
}

func isIPv6Conn(tcpConn *net.TCPConn) bool {
	if addr, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok && addr.IP != nil {
		return addr.IP.To4() == nil
	}
	return false
}

func getConnTTL(tcpConn *net.TCPConn) int {
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return 64
	}
	v6 := isIPv6Conn(tcpConn)
	ttl := 64
	_ = raw.Control(func(fd uintptr) {
		if v6 {
			if v, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS); err == nil && v > 0 {
				ttl = v
			}
		} else {
			if v, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL); err == nil && v > 0 {
				ttl = v
			}
		}
	})
	return ttl
}

func setConnTTL(tcpConn *net.TCPConn, ttl int) bool {
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return false
	}
	v6 := isIPv6Conn(tcpConn)
	ok := false
	_ = raw.Control(func(fd uintptr) {
		if v6 {
			ok = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl) == nil
		} else {
			ok = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl) == nil
		}
	})
	return ok
}

func buildDecoyClientHello(sni string) []byte {
	sniBytes := []byte(sni)
	// SNI extension (type 0x0000)
	sniEntryLen := 1 + 2 + len(sniBytes)
	sniListLen := sniEntryLen
	sniExt := make([]byte, 4+2+sniListLen)
	binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(2+sniListLen))
	binary.BigEndian.PutUint16(sniExt[4:6], uint16(sniListLen))
	sniExt[6] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniExt[7:9], uint16(len(sniBytes)))
	copy(sniExt[9:], sniBytes)

	// Handshake body: version(2) + random(32) + sessionID(1) + ciphers(2+4) + comp(2) + exts(2+len)
	body := make([]byte, 0, 64+len(sniExt))
	body = append(body, 0x03, 0x03) // TLS 1.2
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	body = append(body, rnd...)
	body = append(body, 0x00)                         // session_id len = 0
	body = append(body, 0x00, 0x04, 0x13, 0x01, 0xc0, 0x2f) // 2 cipher suites
	body = append(body, 0x01, 0x00)                   // compression: null
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(sniExt)))
	body = append(body, extLen...)
	body = append(body, sniExt...)

	// Handshake header: type=1 (ClientHello) + 3-byte length
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS record header: type=22 (Handshake), version=0x0301, 2-byte length
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}
'''

DIAL_MODE_OTHER_GO = r'''//go:build !linux

package internet

import "net"

func wrapDialModeConn(conn net.Conn, sockopt *SocketConfig) net.Conn {
	return conn
}
'''


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <THRONE_DIR>", file=sys.stderr)
        sys.exit(1)

    throne_dir = os.path.abspath(sys.argv[1])
    go_mod_path = os.path.join(throne_dir, "core", "go.mod")
    with open(go_mod_path, "r", encoding="utf-8") as f:
        go_mod = f.read()

    m = re.search(
        r"replace\s+github\.com/xtls/xray-core\s*=>\s*github\.com/throneproj/xray-core\s+v[\d.]+-\d+-([0-9a-f]+)",
        go_mod,
    )
    if not m:
        raise RuntimeError("Could not find throneproj/xray-core replace directive in core/go.mod")
    xray_rev = m.group(1)
    print(f"Patching throneproj/xray-core at {xray_rev} for sockopt.dialMode...")

    xray_dir = os.path.join(throne_dir, "xray-core-patched")
    if os.path.exists(xray_dir):
        subprocess.run(["rm", "-rf", xray_dir], check=True)
    os.makedirs(xray_dir, exist_ok=True)
    subprocess.run(["git", "init", "-q", xray_dir], check=True)
    subprocess.run(["git", "-C", xray_dir, "remote", "add", "origin", "https://github.com/throneproj/xray-core"], check=True)
    subprocess.run(["git", "-C", xray_dir, "fetch", "-q", "--depth", "1", "origin", xray_rev], check=True)
    subprocess.run(["git", "-C", xray_dir, "checkout", "-q", "--detach", "FETCH_HEAD"], check=True)

    # 1. infra/conf/transport_sockopt.go
    sockopt_go = os.path.join(xray_dir, "infra", "conf", "transport_sockopt.go")
    with open(sockopt_go, "r", encoding="utf-8") as f:
        s = f.read()
    assert 'TCPUserTimeout        int32' in s, "TCPUserTimeout field not found"
    s = s.replace(
        '\tTCPUserTimeout        int32                  `json:"tcpUserTimeout"`\n',
        '\tTCPUserTimeout        int32                  `json:"tcpUserTimeout"`\n\tDialMode              string                 `json:"dialMode"`\n',
        1,
    )
    s = s.replace(
        '\t\tTcpUserTimeout:       c.TCPUserTimeout,\n',
        '\t\tTcpUserTimeout:       c.TCPUserTimeout,\n\t\tDialMode:             c.DialMode,\n',
        1,
    )
    with open(sockopt_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 2. transport/internet/config.pb.go
    pb_go = os.path.join(xray_dir, "transport", "internet", "config.pb.go")
    with open(pb_go, "r", encoding="utf-8") as f:
        s = f.read()
    target_pb = '\tTcpUserTimeout             int32                `protobuf:"varint,16,opt,name=tcp_user_timeout,json=tcpUserTimeout,proto3" json:"tcp_user_timeout,omitempty"`\n'
    assert target_pb in s, "TcpUserTimeout field not found in config.pb.go"
    s = s.replace(
        target_pb,
        target_pb + '\tDialMode                   string               `json:"dialMode,omitempty"`\n',
        1,
    )
    with open(pb_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 3. transport/internet/system_dialer.go
    dialer_go = os.path.join(xray_dir, "transport", "internet", "system_dialer.go")
    with open(dialer_go, "r", encoding="utf-8") as f:
        s = f.read()
    target_dial = '\treturn dialer.DialContext(ctx, dest.Network.SystemString(), dest.NetAddr())\n'
    assert target_dial in s, "DialContext return not found in system_dialer.go"
    s = s.replace(
        target_dial,
        '\tconn, err := dialer.DialContext(ctx, dest.Network.SystemString(), dest.NetAddr())\n'
        '\tif err != nil {\n'
        '\t\treturn nil, err\n'
        '\t}\n'
        '\treturn wrapDialModeConn(conn, sockopt), nil\n',
        1,
    )
    with open(dialer_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 4. Write dial_mode_linux.go and dial_mode_other.go
    with open(os.path.join(xray_dir, "transport", "internet", "dial_mode_linux.go"), "w", encoding="utf-8") as f:
        f.write(DIAL_MODE_LINUX_GO)
    with open(os.path.join(xray_dir, "transport", "internet", "dial_mode_other.go"), "w", encoding="utf-8") as f:
        f.write(DIAL_MODE_OTHER_GO)

    # 5. Point core/go.mod replace to ../xray-core-patched
    go_mod_new = re.sub(
        r"replace\s+github\.com/xtls/xray-core\s*=>\s*github\.com/throneproj/xray-core\s+\S+",
        "replace github.com/xtls/xray-core => ../xray-core-patched",
        go_mod,
        count=1,
    )
    assert go_mod_new != go_mod, "Failed to update core/go.mod replace directive"
    with open(go_mod_path, "w", encoding="utf-8") as f:
        f.write(go_mod_new)
    print("Successfully patched xray-core with dialMode (Decoy222 / oob / ttl) support!")


if __name__ == "__main__":
    main()
