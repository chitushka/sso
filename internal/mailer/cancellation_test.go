package mailer

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSMTPCancellationAfterConnect(t *testing.T) {
	for _, stage := range []string{"приветствие", "STARTTLS", "DATA", "deadline"} {
		t.Run(stage, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			reached := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				if stage == "приветствие" || stage == "deadline" {
					close(reached)
					_, _ = bufio.NewReader(conn).ReadByte()
					return
				}
				_, _ = fmt.Fprint(conn, "220 test\r\n")
				reader := bufio.NewReader(conn)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						if stage == "STARTTLS" {
							_, _ = fmt.Fprint(conn, "250-test\r\n250 STARTTLS\r\n")
						} else {
							_, _ = fmt.Fprint(conn, "250 test\r\n")
						}
					case strings.HasPrefix(line, "STARTTLS"), strings.HasPrefix(line, "DATA"):
						close(reached)
						_, _ = reader.ReadByte()
						return
					default:
						_, _ = fmt.Fprint(conn, "250 ok\r\n")
					}
				}
			}()
			host, portRaw, _ := net.SplitHostPort(listener.Addr().String())
			port, _ := strconv.Atoi(portRaw)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if stage == "deadline" {
				ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
				defer cancel()
			}
			m := &SMTPMailer{cfg: Config{Host: host, Port: port, From: "sso@example.org", StartTLS: stage == "STARTTLS"}}
			result := make(chan error, 1)
			go func() { result <- m.Send(ctx, "user@example.org", "Проверка", "Тестовое письмо") }()
			select {
			case <-reached:
			case <-time.After(2 * time.Second):
				t.Fatal("SMTP не достиг проверяемой стадии")
			}
			if stage != "deadline" {
				cancel()
			}
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("отмена представлена успешной доставкой")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("SMTP не прерван контекстом")
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("SMTP-соединение не закрыто")
			}
		})
	}
}
