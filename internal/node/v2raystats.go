package node

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// v2rayStats is a minimal gRPC client for sing-box's V2Ray stats API using
// raw HTTP/2 (h2c) and hand-encoded protobuf messages. This avoids pulling in
// the full grpc-go dependency tree for a single unary RPC.
type v2rayStats struct {
	addr   string
	client *http.Client
}

func newV2RayStats(addr string) *v2rayStats {
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
	return &v2rayStats{addr: addr, client: &http.Client{Transport: tr, Timeout: 10 * time.Second}}
}

const queryStatsPath = "/v2ray.core.app.stats.command.StatsService/QueryStats"

// queryStats calls QueryStats with reset=true and no pattern filter, returning
// every counter. The caller filters for user traffic counters.
func (v *v2rayStats) queryStats(ctx context.Context) (map[string]int64, error) {
	// QueryStatsRequest{reset: true}: field 2, varint 1.
	reqMsg := []byte{0x10, 0x01}
	frame := make([]byte, 5+len(reqMsg))
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(reqMsg)))
	copy(frame[5:], reqMsg)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+v.addr+queryStatsPath, bytes.NewReader(frame))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", "flame-node")

	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if st := resp.Header.Get("Grpc-Status"); st != "" && st != "0" {
		return nil, fmt.Errorf("grpc status %s: %s", st, resp.Header.Get("Grpc-Message"))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("stats rpc: unexpected http status %d", resp.StatusCode)
	}
	// Strip the 5-byte gRPC message prefix.
	if len(body) < 5 {
		if st := resp.Trailer.Get("Grpc-Status"); st != "" && st != "0" {
			return nil, fmt.Errorf("grpc status %s: %s", st, resp.Trailer.Get("Grpc-Message"))
		}
		return map[string]int64{}, nil
	}
	msg := body[5:]
	stats, err := decodeQueryStatsResponse(msg)
	if err != nil {
		return nil, err
	}
	return stats, nil
}

// decodeQueryStatsResponse parses QueryStatsResponse{repeated Stat stat = 1}.
func decodeQueryStatsResponse(b []byte) (map[string]int64, error) {
	out := map[string]int64{}
	for len(b) > 0 {
		tag, n := consumeVarint(b)
		if n == 0 {
			return nil, errors.New("truncated protobuf tag")
		}
		b = b[n:]
		switch tag >> 3 {
		case 1: // length-delimited Stat
			l, n := consumeVarint(b)
			if n == 0 || uint64(len(b)-n) < l {
				return nil, errors.New("truncated stat message")
			}
			b = b[n:]
			name, val, err := decodeStat(b[:l])
			if err != nil {
				return nil, err
			}
			b = b[l:]
			if name != "" {
				out[name] = val
			}
		default:
			// Unknown field: skip.
			switch tag & 7 {
			case 0:
				_, n := consumeVarint(b)
				if n == 0 {
					return nil, errors.New("truncated varint field")
				}
				b = b[n:]
			case 2:
				l, n := consumeVarint(b)
				if n == 0 || uint64(len(b)-n) < l {
					return nil, errors.New("truncated length-delimited field")
				}
				b = b[n+int(l):]
			case 1:
				if len(b) < 8 {
					return nil, errors.New("truncated fixed64")
				}
				b = b[8:]
			case 5:
				if len(b) < 4 {
					return nil, errors.New("truncated fixed32")
				}
				b = b[4:]
			default:
				return nil, errors.New("unsupported protobuf wire type")
			}
		}
	}
	return out, nil
}

func decodeStat(b []byte) (string, int64, error) {
	var name string
	var val int64
	for len(b) > 0 {
		tag, n := consumeVarint(b)
		if n == 0 {
			return "", 0, errors.New("truncated stat tag")
		}
		b = b[n:]
		switch tag >> 3 {
		case 1:
			l, n := consumeVarint(b)
			if n == 0 || uint64(len(b)-n) < l {
				return "", 0, errors.New("truncated stat name")
			}
			b = b[n:]
			name = string(b[:l])
			b = b[l:]
		case 2:
			v, n := consumeVarint(b)
			if n == 0 {
				return "", 0, errors.New("truncated stat value")
			}
			b = b[n:]
			val = int64(v)
		default:
			return "", 0, fmt.Errorf("unexpected stat field %d", tag>>3)
		}
	}
	return name, val, nil
}

func consumeVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}

// ParseUserCounters converts sing-box stats names into (email -> up/down bytes).
// Counter names look like "user>>>alice@example.com>>>traffic>>>uplink" and
// "user>>>alice@example.com>>>traffic>>>downlink".
func ParseUserCounters(stats map[string]int64) []usageDelta {
	byEmail := map[string]*usageDelta{}
	for name, val := range stats {
		if !strings.HasPrefix(name, "user>>>") || val == 0 {
			continue
		}
		parts := strings.Split(name, ">>>")
		if len(parts) != 4 || parts[2] != "traffic" {
			continue
		}
		email := parts[1]
		d := byEmail[email]
		if d == nil {
			d = &usageDelta{Email: email}
			byEmail[email] = d
		}
		switch parts[3] {
		case "uplink":
			d.Up += val
		case "downlink":
			d.Down += val
		}
	}
	out := make([]usageDelta, 0, len(byEmail))
	for _, d := range byEmail {
		if d.Up != 0 || d.Down != 0 {
			out = append(out, *d)
		}
	}
	return out
}

// usageDelta is traffic consumed by one client (email) since the last report.
type usageDelta struct {
	Email string
	Up    int64
	Down  int64
}

// mergeUsage accumulates per-email deltas so that every sample is reported
// exactly once across retries or partially failed polls.
type usageAccumulator struct {
	byEmail map[string]*usageDelta
}

func newUsageAccumulator() *usageAccumulator {
	return &usageAccumulator{byEmail: map[string]*usageDelta{}}
}

func (a *usageAccumulator) add(deltas []usageDelta) {
	for _, d := range deltas {
		cur := a.byEmail[d.Email]
		if cur == nil {
			cur = &usageDelta{Email: d.Email}
			a.byEmail[d.Email] = cur
		}
		cur.Up += d.Up
		cur.Down += d.Down
	}
}

// snapshot returns the accumulated deltas and clears the accumulator.
func (a *usageAccumulator) snapshot() []usageDelta {
	out := make([]usageDelta, 0, len(a.byEmail))
	for email, d := range a.byEmail {
		if d.Up != 0 || d.Down != 0 {
			out = append(out, *d)
		}
		delete(a.byEmail, email)
	}
	return out
}

// restore puts deltas back after a failed report.
func (a *usageAccumulator) restore(deltas []usageDelta) {
	a.add(deltas)
}
