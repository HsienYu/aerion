package smtp_test

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	aerionsmtp "github.com/hkdb/aerion/internal/smtp"
)

func TestConnectFailsClosedWhenStartTLSRequiredButUnavailable(t *testing.T) {
	t.Parallel()

	host, port, cleanup := startMockSMTPServer(t, []string{"AUTH PLAIN LOGIN"})
	defer cleanup()

	client := aerionsmtp.NewClient(aerionsmtp.ClientConfig{
		Host:           host,
		Port:           port,
		Security:       aerionsmtp.SecurityStartTLS,
		ConnectTimeout: 2 * time.Second,
		ReadTimeout:    2 * time.Second,
		WriteTimeout:   2 * time.Second,
	})

	err := client.Connect()
	if err == nil {
		t.Fatal("Connect() expected error when STARTTLS is unavailable, got nil")
	}
	if !strings.Contains(err.Error(), "does not support STARTTLS") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestConnectSucceedsWhenNoTLSUpgradeIsRequested(t *testing.T) {
	t.Parallel()

	host, port, cleanup := startMockSMTPServer(t, []string{"AUTH PLAIN LOGIN"})
	defer cleanup()

	client := aerionsmtp.NewClient(aerionsmtp.ClientConfig{
		Host:           host,
		Port:           port,
		Security:       aerionsmtp.SecurityNone,
		ConnectTimeout: 2 * time.Second,
		ReadTimeout:    2 * time.Second,
		WriteTimeout:   2 * time.Second,
	})

	if err := client.Connect(); err != nil {
		t.Fatalf("Connect() returned error: %v", err)
	}
	_ = client.Close()
}

func startMockSMTPServer(t *testing.T, ehloCapabilities []string) (string, int, func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		reader := bufio.NewReader(conn)
		writer := bufio.NewWriter(conn)
		writeLine := func(line string) {
			_, _ = writer.WriteString(line + "\r\n")
			_ = writer.Flush()
		}

		writeLine("220 localhost ESMTP ready")

		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.TrimSpace(line)
			upper := strings.ToUpper(cmd)

			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				if len(ehloCapabilities) == 0 {
					writeLine("250 localhost")
					continue
				}
				writeLine("250-localhost")
				for i, cap := range ehloCapabilities {
					if i == len(ehloCapabilities)-1 {
						writeLine("250 " + cap)
					} else {
						writeLine("250-" + cap)
					}
				}
			case strings.HasPrefix(upper, "QUIT"):
				writeLine("221 Bye")
				return
			default:
				writeLine("250 OK")
			}
		}
	}()

	cleanup := func() {
		_ = ln.Close()
		<-done
	}

	addr := ln.Addr().String()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		cleanup()
		t.Fatalf("failed to parse listen address %q: %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		cleanup()
		t.Fatalf("failed to parse port %q: %v", portStr, err)
	}

	return host, port, cleanup
}
