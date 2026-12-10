package mailer

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewSelectsMailerFromConfiguration(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, ok := New(Config{}, logger).(*DisabledMailer); !ok {
		t.Fatal("без SMTP должен использоваться DisabledMailer")
	}
	if _, ok := New(Config{Host: "smtp.example.org", Port: 587, From: "sso@example.org"}, logger).(*SMTPMailer); !ok {
		t.Fatal("при полной конфигурации должен использоваться SMTPMailer")
	}
}

func TestSMTPDeliversRussianSubjectAndBody(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	message := make(chan []byte, 1)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = fmt.Fprint(conn, "220 test\r\n")
		reader := textproto.NewReader(bufio.NewReader(conn))
		for {
			line, err := reader.ReadLine()
			if err != nil {
				serverErr <- err
				return
			}
			switch {
			case strings.HasPrefix(line, "DATA"):
				_, _ = fmt.Fprint(conn, "354 Send message\r\n")
				data, err := reader.ReadDotBytes()
				if err != nil {
					serverErr <- err
					return
				}
				message <- data
				_, _ = fmt.Fprint(conn, "250 ok\r\n")
			case strings.HasPrefix(line, "QUIT"):
				_, _ = fmt.Fprint(conn, "221 bye\r\n")
				serverErr <- nil
				return
			default:
				_, _ = fmt.Fprint(conn, "250 ok\r\n")
			}
		}
	}()
	host, portRaw, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portRaw)
	m := &SMTPMailer{cfg: Config{Host: host, Port: port, From: "sso@example.org"}}
	const subject = "Подтверждение электронной почты"
	const body = "Здравствуйте, Иван!\n\nПодтвердите адрес в течение 24 часов:\nhttps://sso.example.org/verify-email?token=example"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Send(ctx, "ivan@example.org", subject, body); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(string(<-message)))
	if err != nil {
		t.Fatal(err)
	}
	decodedSubject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil || decodedSubject != subject {
		t.Fatalf("русская тема повреждена: %v", err)
	}
	if msg.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
		t.Fatal("не задана кодировка тела")
	}
	decodedBody, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if err != nil || strings.TrimSuffix(strings.ReplaceAll(string(decodedBody), "\r\n", "\n"), "\n") != body {
		t.Fatalf("тело письма повреждено: %v", err)
	}
}

func TestSMTPMailerRejectsHeaderInjectionBeforeConnecting(t *testing.T) {
	m := &SMTPMailer{cfg: Config{Host: "smtp.example.org", Port: 587, From: "sso@example.org"}}
	err := m.Send(context.Background(), "user@example.org", "Тема\r\nBcc: attacker@example.org", "body")
	if err == nil || !strings.Contains(err.Error(), "invalid SMTP recipient or subject") {
		t.Fatalf("инъекция заголовка не отклонена: %v", err)
	}
}
