// SPDX-License-Identifier: Apache-2.0

// Loopback-only Snell v6 peer. Build inside the upstream mihomo module.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/metacubex/mihomo/transport/snell"
)

type exchange struct {
	Request, Reply []byte
}

type scenario struct {
	PSK, UserKey    []byte
	Target          netip.AddrPort
	Packets         []exchange
	Mode            string
	CloseAfterReply bool
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func (s scenario) serve(conn net.Conn, mode snell.V6Mode) {
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(30 * time.Second)))
	stream := snell.ServerStreamConnV6(conn, s.PSK, mode)
	header := append([]byte{snell.Version, snell.CommandUDP, byte(len(s.UserKey))}, s.UserKey...)
	buf := make([]byte, 65535)
	_, err := io.ReadFull(stream, buf[:len(header)])
	check(err)
	if !bytes.Equal(buf[:len(header)], header) {
		log.Fatal("invalid UDP handshake")
	}
	reply := []byte{snell.CommandTunnel}
	if len(s.Packets) == 0 {
		reply = []byte{snell.CommandError, 1, 0}
	}
	_, err = stream.Write(reply)
	check(err)
	for i, packet := range s.Packets {
		n, err := stream.Read(buf)
		check(err)
		req, err := snell.ParseUDPRequest(buf[:n])
		check(err)
		if netip.AddrPortFrom(req.Ip, req.Port) != s.Target || !bytes.Equal(req.Payload, packet.Request) {
			log.Fatalf("datagram %d: got %v:%d (%d bytes), expected %v (%d bytes)", i, req.Ip, req.Port, len(req.Payload), s.Target, len(packet.Request))
		}
		_, err = snell.WritePacketResponse(stream, net.UDPAddrFromAddrPort(s.Target), packet.Reply)
		check(err)
	}
	if s.CloseAfterReply {
		return
	}
	// Wait for the client to expire the flow. Extra records fail the test.
	if n, err := stream.Read(buf); n != 0 || err != io.EOF {
		log.Fatalf("expected close after %d packets, got %d bytes, %v", len(s.Packets), n, err)
	}
}

func (s scenario) client(addr string, mode snell.V6Mode) {
	conn, err := net.DialTimeout("tcp4", addr, 5*time.Second)
	check(err)
	defer conn.Close()
	check(conn.SetDeadline(time.Now().Add(10 * time.Second)))
	stream := snell.StreamConnV6(conn, s.PSK, mode)
	check(snell.WriteUDPHeader(stream, snell.Version6, s.UserKey))
	udp := snell.PacketConn(stream)
	buf := make([]byte, 65535)
	for i, packet := range s.Packets {
		_, err = udp.WriteTo(packet.Request, net.UDPAddrFromAddrPort(s.Target))
		check(err)
		n, from, err := udp.ReadFrom(buf)
		check(err)
		if from.String() != s.Target.String() || !bytes.Equal(buf[:n], packet.Reply) {
			log.Fatalf("incorrect UDP reply %d from %v (%d bytes)", i, from, n)
		}
	}
	if _, err := udp.WriteTo(make([]byte, 16375), net.UDPAddrFromAddrPort(s.Target)); err == nil {
		log.Fatal("upstream accepted oversized IPv4 request")
	}
}

func main() {
	self := flag.Bool("self", false, "use upstream client for peer self-test")
	flag.Parse()
	var s scenario
	check(json.NewDecoder(os.Stdin).Decode(&s))
	check(snell.ValidateV6PSK(s.PSK))
	mode, err := snell.ParseV6Mode(s.Mode)
	check(err)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	defer listener.Close()
	check(listener.SetDeadline(time.Now().Add(10 * time.Second)))
	if *self {
		go s.client(listener.Addr().String(), mode)
	} else {
		fmt.Println(listener.Addr().(*net.TCPAddr).Port)
	}
	conn, err := listener.Accept()
	check(err)
	s.serve(conn, mode)
	fmt.Printf("upstream %s handshake and %d datagrams verified\n", mode, len(s.Packets))
}
