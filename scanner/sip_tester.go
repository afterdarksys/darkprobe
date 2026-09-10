package scanner

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type SIPResult struct {
	Target    string `json:"target"`
	Transport string `json:"transport"`
	Status    string `json:"status"`
	Server    string `json:"server,omitempty"`
	Allow     string `json:"allow,omitempty"`
}

func InspectSIP(ctx context.Context, target string, port int, udp bool) (SIPResult, error) {
	result := SIPResult{Target: net.JoinHostPort(target, strconv.Itoa(port)), Transport: "tcp"}
	if udp {
		result.Transport = "udp"
	}
	if target == "" || port < 1 || port > 65535 {
		return result, fmt.Errorf("target and port 1-65535 are required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, result.Transport, result.Target)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return result, err
	}
	callID := strconv.FormatInt(time.Now().UnixNano(), 10)
	payload := fmt.Sprintf("OPTIONS sip:%s SIP/2.0\r\nVia: SIP/2.0/%s %s;branch=z9hG4bK-%s\r\nMax-Forwards: 70\r\nFrom: <sip:darkprobe@localhost>;tag=%s\r\nTo: <sip:%s>\r\nCall-ID: %s\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n", result.Target, strings.ToUpper(result.Transport), conn.LocalAddr(), callID, callID, result.Target, callID)
	if _, err = conn.Write([]byte(payload)); err != nil {
		return result, err
	}
	var reader io.Reader = io.LimitReader(conn, 65536)
	if udp {
		buf := make([]byte, 65536)
		n, e := conn.Read(buf)
		if e != nil {
			if ctx.Err() != nil {
				return result, ctx.Err()
			}
			return result, e
		}
		reader = strings.NewReader(string(buf[:n]))
	}
	scan := bufio.NewScanner(reader)
	if !scan.Scan() {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		return result, fmt.Errorf("no SIP response: %v", scan.Err())
	}
	result.Status = scan.Text()
	if !strings.HasPrefix(result.Status, "SIP/2.0 ") {
		return result, fmt.Errorf("invalid SIP status line")
	}
	for scan.Scan() {
		line := scan.Text()
		if line == "" {
			return result, nil
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "server", "user-agent":
			result.Server = strings.TrimSpace(value)
		case "allow":
			result.Allow = strings.TrimSpace(value)
		}
	}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if err := scan.Err(); err != nil {
		return result, err
	}
	return result, fmt.Errorf("incomplete SIP headers")
}
func TestSIPOptions(target string, port int, udp bool) error {
	_, err := InspectSIP(context.Background(), target, port, udp)
	return err
}
