// SPDX-License-Identifier: Apache-2.0
// Build inside a sing-shadowsocks v0.2.14 checkout with go build -o ss-peer /path/to/server.go.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	S "github.com/metacubex/sing-shadowsocks/shadowaead_2022"
	"github.com/metacubex/sing/common/buf"
	singbufio "github.com/metacubex/sing/common/bufio"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

type service interface {
	N.TCPConnectionHandler
	N.UDPHandler
}

// Each upstream RelayService authenticates and strips exactly one identity
// header. Pass its output straight to the next service in the same process.
type handler struct {
	next service
}

func (handler) NewError(ctx context.Context, err error) { fmt.Fprintln(os.Stderr, err) }

func (h handler) NewConnection(ctx context.Context, conn net.Conn, m M.Metadata) error {
	if h.next != nil {
		return h.next.NewConnection(ctx, conn, m)
	}
	fmt.Println("tcp", m.Destination)
	_, err := io.Copy(conn, conn)
	return err
}

func (h handler) NewPacketConnection(ctx context.Context, conn N.PacketConn, m M.Metadata) error {
	for {
		b := buf.NewSize(68000)
		b.Resize(1100, 0)
		dst, err := conn.ReadPacket(b)
		if err != nil {
			b.Release()
			return err
		}
		if h.next != nil {
			if err := h.next.NewPacket(ctx, conn, b, m); err != nil {
				return err
			}
			continue
		}
		fmt.Println("udp", dst, b.Len())
		if err = conn.WritePacket(b, dst); err != nil {
			return err
		}
	}
}

func check(e error) {
	if e != nil {
		panic(e)
	}
}

func chain(cipher string, keys []string) service {
	if len(keys) == 1 {
		single, err := S.NewServiceWithPassword(cipher, keys[0], 120, handler{}, nil)
		check(err)
		return single
	}
	last := len(keys) - 1
	multi, err := S.NewMultiServiceWithPassword[string](cipher, keys[last-1], 120, handler{}, nil)
	check(err)
	check(multi.UpdateUsersWithPasswords([]string{"test"}, keys[last:]))
	var next service = multi
	for i := last - 2; i >= 0; i-- {
		relay, err := S.NewRelayServiceWithPassword[string](cipher, keys[i], 120, handler{next: next})
		check(err)
		check(relay.UpdateUsersWithPasswords([]string{"next"}, keys[i+1:i+2], []M.Socksaddr{M.ParseSocksaddr("127.0.0.1:0")}))
		next = relay
	}
	return next
}

func main() {
	if len(os.Args) != 2 {
		panic("usage: ss-peer cipher (password via stdin)")
	}
	password, err := bufio.NewReader(os.Stdin).ReadString('\n')
	check(err)
	password = strings.TrimSpace(password)
	upstream := chain(os.Args[1], strings.Split(password, ":"))
	addr := "127.0.0.1:0"

	l, e := net.Listen("tcp4", addr)
	check(e)
	u, e := net.ListenPacket("udp4", l.Addr().String())
	check(e)
	fmt.Println(l.Addr())
	go func() {
		for {
			c, e := l.Accept()
			check(e)
			go func() {
				defer c.Close()
				if err := upstream.NewConnection(context.Background(), c, M.Metadata{Source: M.SocksaddrFromNet(c.RemoteAddr())}); err != nil {
					fmt.Fprintln(os.Stderr, err)
				}
			}()
		}
	}()
	pc := singbufio.NewPacketConn(u)
	for {
		b := buf.NewSize(65536)
		src, e := pc.ReadPacket(b)
		check(e)
		if err := upstream.NewPacket(context.Background(), pc, b, M.Metadata{Source: src}); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
}
