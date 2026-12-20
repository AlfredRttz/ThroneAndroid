#!/usr/bin/env python3
"""Patch throneproj/xray-core inside ThroneCore build with the full SniMirage (Decoy222)
+ dialMode (oob / ttl / Decoy222) implementation from parsa222/Xray-core (Decoy222 branch).
"""
import os
import re
import shutil
import subprocess
import sys

SNIMIRAGE_REPO = "https://github.com/parsa222/Xray-core"
SNIMIRAGE_REV = "6f1785b05f4a53d96c8c3fb3c9a68b2d3072d83a"
SNIMIRAGE_BRANCH = "Decoy222"

DECOY_FILES = [
    "transport/internet/decoy/conn_linux.go",
    "transport/internet/decoy/conn_other.go",
    "transport/internet/decoy/decoy.go",
    "transport/internet/decoy/hops.go",
    "transport/internet/decoy/own.go",
    "transport/internet/dialmode.go",
    "transport/internet/dialmode_ack_darwin.go",
    "transport/internet/dialmode_ack_linux.go",
    "transport/internet/dialmode_ack_other.go",
    "transport/internet/dialmode_ack_windows.go",
    "transport/internet/dialmode_conn.go",
    "transport/internet/dialmode_dns.go",
    "transport/internet/dialmode_embed.go",
    "transport/internet/dialmode_oob_unix.go",
    "transport/internet/dialmode_oob_windows.go",
    "transport/internet/dialmode_other.go",
    "transport/internet/dialmode_ttl_linux.go",
    "transport/internet/dialmode_ttl_nocheck.go",
    "transport/internet/dialmode_ttl_unix.go",
    "transport/internet/dialmode_ttl_windows.go",
]

DIALMODE_PROTO_GO = r'''package internet

import (
	"google.golang.org/protobuf/encoding/protowire"
)

// Field 199 avoids colliding with any upstream SocketConfig protobuf field number.
// Storing dialMode in unknownFields lets it survive proto.Marshal / proto.Unmarshal / proto.Clone
// without modifying the generated raw descriptor bytes.
const dialModeProtoFieldNumber protowire.Number = 199

func (x *SocketConfig) SetDialMode(mode string) {
	if x == nil {
		return
	}
	x.DialMode = mode
	if mode == "" {
		return
	}
	var buf []byte
	for b := x.unknownFields; len(b) > 0; {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		m := protowire.ConsumeFieldValue(num, typ, b[n:])
		if m < 0 {
			break
		}
		if num != dialModeProtoFieldNumber {
			buf = append(buf, b[:n+m]...)
		}
		b = b[n+m:]
	}
	buf = protowire.AppendTag(buf, dialModeProtoFieldNumber, protowire.BytesType)
	buf = protowire.AppendString(buf, mode)
	x.unknownFields = buf
}

func (x *SocketConfig) WithDialMode(mode string) *SocketConfig {
	x.SetDialMode(mode)
	return x
}

func (x *SocketConfig) readDialModeFromUnknown() string {
	if x == nil || len(x.unknownFields) == 0 {
		return ""
	}
	for b := x.unknownFields; len(b) > 0; {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return ""
		}
		b = b[n:]
		if num == dialModeProtoFieldNumber && typ == protowire.BytesType {
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return ""
			}
			return s
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return ""
		}
		b = b[m:]
	}
	return ""
}
'''

TLS_EMBED_DECOY_GO = r'''
// decoyHello is a ClientHello of fingerprint id for name, shorter than below, preferably
// one with name early enough to be in the first packet.
func decoyHello(name string, id utls.ClientHelloID, below int) (fits []byte) {
	for range 24 {
		u := utls.UClient(nil, &utls.Config{ServerName: name, InsecureSkipVerify: true}, id)
		if u.BuildHandshakeState() != nil {
			break
		}
		raw := u.HandshakeState.Hello.Raw
		hello := append([]byte{0x16, 3, 1, byte(len(raw) >> 8), byte(len(raw))}, raw...)
		if len(hello) < below {
			fits = hello
			if bytes.Index(hello, []byte(name)) < 1000 {
				break
			}
		}
		id.Seed = nil // a new shape for the randomized fingerprints
	}
	return fits
}

// EmbedDecoy gives a Decoy222 conn under c a decoy ClientHello in u's fingerprint. For
// embed it goes inside u's ClientHello as an unknown extension, before a pre_shared_key,
// which must stay last.
func EmbedDecoy(c net.Conn, u *utls.UConn) {
	id := u.ClientHelloID
	if id == utls.HelloGolang {
		return
	}
	for {
		switch d := c.(type) {
		case interface {
			SetDecoyHello(func(name string, below int) []byte)
		}:
			d.SetDecoyHello(func(name string, below int) []byte { return decoyHello(name, id, below) })
			return
		case interface {
			DecoyName() string
			SetDecoy([]byte)
		}:
			config := *utils.AccessField[*utls.Config](u, "config")
			defer func(protos []string) { config.NextProtos = protos }(config.NextProtos)
			hello := decoyHello(d.DecoyName(), id, math.MaxInt)
			if hello == nil || u.BuildHandshakeState() != nil {
				return
			}
			at := len(u.Extensions)
			if at > 0 {
				if _, psk := u.Extensions[at-1].(utls.PreSharedKeyExtension); psk {
					at--
				}
			}
			ext := uint16(0xff02 + dice.Roll(0xfc))
			if ext >= 0xffce { // skip the old ESNI type
				ext++
			}
			u.Extensions = slices.Insert(u.Extensions, at, utls.TLSExtension(&utls.GenericExtension{Id: ext, Data: hello}))
			if u.BuildHandshakeState() == nil {
				d.SetDecoy(hello)
			}
			return
		case interface{ RawConn() net.Conn }:
			c = d.RawConn()
		default:
			return
		}
	}
}
'''

SYSTEM_DIALER_WRAPPER = r'''
var decoyUDPWarning sync.Once

func (d *DefaultSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	var dialOpts *dialModeOptions
	if dialMode := sockopt.GetDialMode(); dialMode != "" {
		opts, err := parseDialMode(dialMode)
		if err != nil {
			return nil, err
		}
		dialOpts = opts
	}

	if dialOpts != nil && dialOpts.fakeSni != nil && dialOpts.fakeSni.DNS() && dest.Network == net.Network_TCP {
		name := dialOpts.fakeSni.EmbedName()
		if ip, err := decoyAddress(ctx, d.dns, name, dest.Address); err == nil {
			errors.LogInfo(ctx, "Decoy222 dns: dialing ", ip, ", an address of ", name, ", in place of ", dest.Address)
			dest.Address = net.IPAddress(ip)
		} else if dialOpts.fakeSni.Strict() {
			return nil, errors.New("Decoy222 dns: no address for ", name).Base(err)
		} else {
			errors.LogWarning(ctx, "Decoy222 dns: no address for ", name, ", dialing ", dest.Address, ": ", err)
		}
	}

	conn, err := d.DialInitial(ctx, src, dest, sockopt)
	if err != nil {
		return conn, err
	}

	if dialOpts != nil && dialOpts.fakeSni != nil {
		if dest.Network != net.Network_TCP {
			decoyUDPWarning.Do(func() {
				errors.LogWarning(ctx, `dialMode "Decoy222" acts on TCP only: UDP and QUIC connections (h3, Hysteria) are sent as they are`)
			})
			return conn, nil
		}
		var wrapped net.Conn
		if dialOpts.fakeSni.Embedded() {
			wrapped, err = newEmbedConn(ctx, conn, dialOpts.fakeSni)
		} else {
			ControllersLock.Lock()
			controllers := slices.Clone(Controllers)
			ControllersLock.Unlock()
			wrapped, err = decoy.NewConn(ctx, conn, dialOpts.fakeSni, controllers)
		}
		if err != nil {
			conn.Close()
			return nil, err
		}
		return wrapped, nil
	}

	if dialOpts != nil && dest.Network == net.Network_TCP {
		ipv6 := addrIsIPv6(conn.RemoteAddr())
		oob, ttl := forFamily(dialOpts.oob, ipv6), forFamily(dialOpts.ttl, ipv6)
		if len(oob) > 0 || len(ttl) > 0 {
			conn = newDialModeConn(conn, oob, ttl, ipv6)
		}
	}
	return conn, err
}

func (d *DefaultSystemDialer) DialInitial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {'''


def clone_shallow(repo_url, ref, dest_dir):
    if os.path.exists(dest_dir):
        shutil.rmtree(dest_dir)
    if re.fullmatch(r"[0-9a-f]{7,39}", ref):
        # Short SHA: clone recent history and checkout the exact commit
        subprocess.run(["git", "clone", "-q", "--depth", "50", repo_url, dest_dir], check=True)
        subprocess.run(["git", "-C", dest_dir, "checkout", "-q", "--detach", ref], check=True)
    else:
        os.makedirs(dest_dir, exist_ok=True)
        subprocess.run(["git", "init", "-q", dest_dir], check=True)
        subprocess.run(["git", "-C", dest_dir, "remote", "add", "origin", repo_url], check=True)
        subprocess.run(["git", "-C", dest_dir, "fetch", "-q", "--depth", "1", "origin", ref], check=True)
        subprocess.run(["git", "-C", dest_dir, "checkout", "-q", "--detach", "FETCH_HEAD"], check=True)


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <THRONE_DIR>", file=sys.stderr)
        sys.exit(1)

    throne_dir = os.path.abspath(sys.argv[1])
    go_mod_path = os.path.join(throne_dir, "core", "go.mod")
    with open(go_mod_path, "r", encoding="utf-8") as f:
        go_mod = f.read()

    m = re.search(
        r"replace\s+github\.com/xtls/xray-core\s*=>\s*github\.com/throneproj/xray-core\s+v\S+-([0-9a-f]+)",
        go_mod,
    )
    if not m:
        raise RuntimeError("Could not find throneproj/xray-core replace directive in core/go.mod")
    xray_rev = m.group(1)
    print(f"Patching throneproj/xray-core ({xray_rev}) with parsa222/SniMirage Decoy222...")

    xray_dir = os.path.join(throne_dir, "xray-core-patched")
    clone_shallow("https://github.com/throneproj/xray-core", xray_rev, xray_dir)

    mirage_dir = os.path.join(throne_dir, "snimirage-src")
    clone_shallow(SNIMIRAGE_REPO, SNIMIRAGE_BRANCH, mirage_dir)

    # 1. Copy full SniMirage decoy + dialmode packages from parsa222/Xray-core
    for rel in DECOY_FILES:
        src = os.path.join(mirage_dir, rel)
        dst = os.path.join(xray_dir, rel)
        if not os.path.exists(src):
            raise FileNotFoundError(f"Missing SniMirage file: {rel}")
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)
    shutil.rmtree(mirage_dir)

    # Adapt dialmode_dns.go to throneproj/xray-core's features/dns package (no app/dns/types)
    with open(os.path.join(xray_dir, "transport", "internet", "dialmode_dns.go"), "w", encoding="utf-8") as f:
        f.write(r'''package internet

import (
	"context"
	gonet "net"
	"time"

	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
)

func decoyAddress(ctx context.Context, client dns.Client, name string, configured net.Address) (net.IP, error) {
	v6 := configured.Family().IsIPv6()
	var ips []net.IP
	var err error
	if client != nil {
		ips, _, err = client.LookupIP(name, dns.IPOption{IPv4Enable: !v6, IPv6Enable: v6})
	}
	if len(ips) == 0 {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		network := "ip4"
		if v6 {
			network = "ip6"
		}
		var sys []gonet.IP
		if sys, err = gonet.DefaultResolver.LookupIP(ctx, network, name); err == nil {
			ips = sys
		}
	}
	if len(ips) == 0 {
		if err == nil {
			err = errors.New("empty answer")
		}
		return nil, err
	}
	return ips[dice.Roll(len(ips))], nil
}
''')

    # Write protobuf-safe dialMode carrier helper (survives proto.Marshal / proto.Unmarshal / proto.Clone)
    with open(os.path.join(xray_dir, "transport", "internet", "dialmode_proto.go"), "w", encoding="utf-8") as f:
        f.write(DIALMODE_PROTO_GO)

    # 2. infra/conf/transport_sockopt.go
    sockopt_go = os.path.join(xray_dir, "infra", "conf", "transport_sockopt.go")
    with open(sockopt_go, "r", encoding="utf-8") as f:
        s = f.read()
    assert '\tTCPUserTimeout        int32' in s, "TCPUserTimeout field not found"
    s = s.replace(
        '\tTCPUserTimeout        int32                  `json:"tcpUserTimeout"`\n',
        '\tTCPUserTimeout        int32                  `json:"tcpUserTimeout"`\n\tDialMode              string                 `json:"dialMode"`\n',
        1,
    )
    anchor = '\t\tTcpUserTimeout:       c.TCPUserTimeout,\n'
    assert anchor in s, "TcpUserTimeout assignment not found in transport_sockopt.go"
    s = s.replace(
        anchor,
        '\t\tTcpUserTimeout:       c.TCPUserTimeout,\n\t\tDialMode:             c.DialMode,\n',
        1,
    )
    # Wrap the SocketConfig return in Build() so WithDialMode encodes dialMode into protobuf unknownFields.
    ret_idx = s.rfind('return &internet.SocketConfig{', 0, s.index('DialMode:             c.DialMode'))
    if ret_idx >= 0:
        brace_start = s.index('{', ret_idx)
        depth = 0
        end_idx = -1
        for i in range(brace_start, len(s)):
            if s[i] == '{':
                depth += 1
            elif s[i] == '}':
                depth -= 1
                if depth == 0:
                    end_idx = i
                    break
        assert end_idx > brace_start, "Could not find closing brace of SocketConfig literal in transport_sockopt.go"
        s = (
            s[:ret_idx]
            + 'return (&internet.SocketConfig{'
            + s[brace_start + 1 : end_idx + 1]
            + ').WithDialMode(c.DialMode)'
            + s[end_idx + 1 :]
        )
    else:
        raise RuntimeError("Could not locate return &internet.SocketConfig{ in transport_sockopt.go")
    with open(sockopt_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 3. transport/internet/config.pb.go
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
    getter_anchor = 'func (x *SocketConfig) GetTcpUserTimeout() int32 {'
    assert getter_anchor in s, "GetTcpUserTimeout getter not found in config.pb.go"
    s = s.replace(
        getter_anchor,
        'func (x *SocketConfig) GetDialMode() string {\n\tif x != nil {\n\t\tif x.DialMode != "" {\n\t\t\treturn x.DialMode\n\t\t}\n\t\treturn x.readDialModeFromUnknown()\n\t}\n\treturn ""\n}\n\n' + getter_anchor,
        1,
    )
    with open(pb_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 4. transport/internet/system_dialer.go
    dialer_go = os.path.join(xray_dir, "transport", "internet", "system_dialer.go")
    with open(dialer_go, "r", encoding="utf-8") as f:
        s = f.read()
    assert '\t"sync"\n' in s, "sync import not found in system_dialer.go"
    s = s.replace('\t"sync"\n', '\t"slices"\n\t"sync"\n', 1)
    s = s.replace(
        '\t"github.com/xtls/xray-core/features/outbound"\n',
        '\t"github.com/xtls/xray-core/features/outbound"\n\t"github.com/xtls/xray-core/transport/internet/decoy"\n',
        1,
    )
    dial_sig = 'func (d *DefaultSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {'
    assert dial_sig in s, "DefaultSystemDialer.Dial signature not found"
    s = s.replace(dial_sig, SYSTEM_DIALER_WRAPPER, 1)
    with open(dialer_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 5. transport/internet/tls/tls.go
    tls_go = os.path.join(xray_dir, "transport", "internet", "tls", "tls.go")
    with open(tls_go, "r", encoding="utf-8") as f:
        s = f.read()
    s = s.replace('\t"context"\n', '\t"bytes"\n\t"context"\n', 1)
    s = s.replace('\t"math/big"\n', '\t"math"\n\t"math/big"\n', 1)
    s = s.replace(
        '\t"github.com/xtls/xray-core/common/buf"\n',
        '\t"github.com/xtls/xray-core/common/buf"\n\t"github.com/xtls/xray-core/common/dice"\n',
        1,
    )
    uclient_target = 'func UClient(c net.Conn, config *tls.Config, fingerprint *utls.ClientHelloID) net.Conn {\n\tutlsConn := utls.UClient(c, copyConfig(config), *fingerprint)\n\treturn &UConn{UConn: utlsConn}\n}'
    assert uclient_target in s, "UClient not found in tls.go"
    s = s.replace(
        uclient_target,
        TLS_EMBED_DECOY_GO + '\nfunc UClient(c net.Conn, config *tls.Config, fingerprint *utls.ClientHelloID) net.Conn {\n\tutlsConn := utls.UClient(c, copyConfig(config), *fingerprint)\n\tEmbedDecoy(c, utlsConn)\n\treturn &UConn{UConn: utlsConn}\n}',
        1,
    )
    with open(tls_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 6. transport/internet/reality/reality.go
    reality_go = os.path.join(xray_dir, "transport", "internet", "reality", "reality.go")
    with open(reality_go, "r", encoding="utf-8") as f:
        s = f.read()
    reality_target = '\tuConn.UConn = utls.UClient(c, utlsConfig, *fingerprint)\n'
    assert reality_target in s, "uConn.UConn = utls.UClient not found in reality.go"
    s = s.replace(
        reality_target,
        reality_target + '\ttls.EmbedDecoy(c, uConn.UConn)\n',
        1,
    )
    with open(reality_go, "w", encoding="utf-8") as f:
        f.write(s)

    # 7. Point core/go.mod replace to ../xray-core-patched
    go_mod_new = re.sub(
        r"replace\s+github\.com/xtls/xray-core\s*=>\s*github\.com/throneproj/xray-core\s+\S+",
        "replace github.com/xtls/xray-core => ../xray-core-patched",
        go_mod,
        count=1,
    )
    assert go_mod_new != go_mod, "Failed to update core/go.mod replace directive"
    with open(go_mod_path, "w", encoding="utf-8") as f:
        f.write(go_mod_new)
    print("Successfully integrated full parsa222/SniMirage (Decoy222) into xray-core!")


if __name__ == "__main__":
    main()
