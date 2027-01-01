// SPDX-License-Identifier: Apache-2.0

// Build from the read-only Xray-core module with go build -mod=readonly.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/testing/servers/tcp"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func readFile(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	return data
}

func echo(conn stat.Connection) {
	defer conn.Close()
	data := make([]byte, 100003)
	if _, err := io.ReadFull(conn, data); err != nil {
		log.Fatal(err)
	}
	for i, b := range data {
		if b != byte(i%251) {
			log.Fatalf("unexpected upload byte at %d", i)
		}
	}
	if _, err := io.Copy(conn, bytes.NewReader(data)); err != nil {
		log.Fatal(err)
	}
}

func main() {
	settings := &internet.MemoryStreamConfig{
		ProtocolName: "xhttp",
		ProtocolSettings: &splithttp.Config{
			Host:               "test.example",
			Path:               "/lab",
			Mode:               "packet-up",
			ScMaxEachPostBytes: &splithttp.RangeConfig{From: 32768, To: 32768},
		},
		SecurityType: "tls",
		SecuritySettings: &tls.Config{
			NextProtocol:     []string{"h2"},
			RejectUnknownSni: true,
			Certificate: []*tls.Certificate{{
				Certificate: readFile("cert.pem"),
				Key:         readFile("key.pem"),
			}},
		},
	}
	port := tcp.PickPort()
	listener, err := splithttp.ListenXH(context.Background(), net.LocalHostIP, port, settings,
		func(_ context.Context, conn stat.Connection) { go echo(conn) })
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	fmt.Println(port)
	// The controller owns stdin and closes it after checking VPP's counters.
	io.Copy(io.Discard, os.Stdin)
}
