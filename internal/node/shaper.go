package node

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"flame/internal/protocol"
)

// ratelimit is a shared token bucket. A nil *ratelimit means unlimited.
// All clients assigned to the same speed profile share one bucket, so the
// configured limit applies to the profile as a whole (per-user profiles are
// created automatically when a client has a unique limit).
type ratelimit struct {
	mu     sync.Mutex
	rate   float64 // bytes per second
	burst  float64
	tokens float64
	last   time.Time
}

func newRateLimit(mbps int) *ratelimit {
	if mbps <= 0 {
		return nil
	}
	rate := float64(mbps) * 1e6 / 8
	burst := rate / 4
	if burst < 32*1024 {
		burst = 32 * 1024
	}
	if burst > 4*1024*1024 {
		burst = 4 * 1024 * 1024
	}
	return &ratelimit{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

func (r *ratelimit) chunk() int {
	if r == nil {
		return 32 * 1024
	}
	c := int(r.burst / 2)
	if c < 1024 {
		c = 1024
	}
	if c > 32*1024 {
		c = 32 * 1024
	}
	return c
}

// wait blocks until n bytes may be sent, or ctx is cancelled. Requests larger
// than the bucket capacity are processed in burst-sized parts.
func (r *ratelimit) wait(ctx context.Context, n int) error {
	if r == nil || n <= 0 {
		return nil
	}
	for n > 0 {
		part := n
		if float64(part) > r.burst {
			part = int(r.burst)
		}
		if err := r.waitPart(ctx, part); err != nil {
			return err
		}
		n -= part
	}
	return nil
}

func (r *ratelimit) waitPart(ctx context.Context, n int) error {
	for {
		r.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(r.last).Seconds()
		if elapsed > 0 {
			r.tokens += elapsed * r.rate
			if r.tokens > r.burst {
				r.tokens = r.burst
			}
			r.last = now
		}
		if r.tokens >= float64(n) {
			r.tokens -= float64(n)
			r.mu.Unlock()
			return nil
		}
		deficit := float64(n) - r.tokens
		wait := time.Duration(deficit / r.rate * float64(time.Second))
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		r.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// shaperServer is a local authenticated SOCKS5 proxy applying shared download
// and upload limits for one speed profile.
type shaperServer struct {
	key      string
	username string
	password string
	down     *ratelimit
	up       *ratelimit
	ln       net.Listener
	port     int
	closed   atomic.Bool
	wg       sync.WaitGroup

	downMbpsVal atomic.Int64
	upMbpsVal   atomic.Int64
}

func (s *shaperServer) downMbps() int { return int(s.downMbpsVal.Load()) }
func (s *shaperServer) upMbps() int   { return int(s.upMbpsVal.Load()) }

func startShaper(p protocol.ShaperProfile) (*shaperServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &shaperServer{
		key:      p.Key,
		username: "u" + p.Key,
		password: protocol.RandomToken(18),
		down:     newRateLimit(p.DownMbps),
		up:       newRateLimit(p.UpMbps),
		ln:       ln,
		port:     ln.Addr().(*net.TCPAddr).Port,
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *shaperServer) endpoint() protocol.ShaperEndpoint {
	return protocol.ShaperEndpoint{Port: s.port, Username: s.username, Password: s.password}
}

func (s *shaperServer) stop() {
	if s.closed.Swap(true) {
		return
	}
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *shaperServer) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(c)
		}()
	}
}

func (s *shaperServer) handle(c net.Conn) {
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := s.handshake(c); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	cmd, dest, err := readSocksRequest(c)
	if err != nil {
		return
	}
	switch cmd {
	case 0x01: // CONNECT
		s.handleConnect(ctx, c, dest)
	case 0x03: // UDP ASSOCIATE
		s.handleUDP(ctx, c)
	default:
		writeSocksReply(c, 0x07, nil)
	}
}

func (s *shaperServer) handshake(c net.Conn) error {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return err
	}
	if hdr[0] != 5 {
		return errors.New("not socks5")
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}
	hasUserPass := false
	for _, m := range methods {
		if m == 0x02 {
			hasUserPass = true
		}
	}
	if !hasUserPass {
		_, _ = c.Write([]byte{5, 0xff})
		return errors.New("username/password auth required")
	}
	if _, err := c.Write([]byte{5, 0x02}); err != nil {
		return err
	}
	ver := make([]byte, 2)
	if _, err := io.ReadFull(c, ver); err != nil {
		return err
	}
	if ver[0] != 1 {
		return errors.New("bad auth version")
	}
	user := make([]byte, int(ver[1]))
	if _, err := io.ReadFull(c, user); err != nil {
		return err
	}
	plen := make([]byte, 1)
	if _, err := io.ReadFull(c, plen); err != nil {
		return err
	}
	pass := make([]byte, int(plen[0]))
	if _, err := io.ReadFull(c, pass); err != nil {
		return err
	}
	if string(user) != s.username || string(pass) != s.password {
		_, _ = c.Write([]byte{1, 1})
		return errors.New("bad credentials")
	}
	_, err := c.Write([]byte{1, 0})
	return err
}

func readSocksAddr(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(r, l); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return "", err
		}
		host = net.IP(b).String()
	default:
		return "", errors.New("unsupported address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(r, pb); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb)))), nil
}

func readSocksRequest(c net.Conn) (cmd byte, dest string, err error) {
	hdr := make([]byte, 4)
	if _, err = io.ReadFull(c, hdr); err != nil {
		return 0, "", err
	}
	if hdr[0] != 5 {
		return 0, "", errors.New("bad request version")
	}
	dest, err = readSocksAddr(c, hdr[3])
	return hdr[1], dest, err
}

func writeSocksReply(w io.Writer, rep byte, addr net.Addr) error {
	ip := net.IPv4(127, 0, 0, 1).To4()
	port := 0
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a != nil {
			if v4 := a.IP.To4(); v4 != nil {
				ip = v4
			}
			port = a.Port
		}
	case *net.UDPAddr:
		if a != nil {
			if v4 := a.IP.To4(); v4 != nil {
				ip = v4
			}
			port = a.Port
		}
	}
	msg := []byte{5, rep, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
	_, err := w.Write(msg)
	return err
}

func (s *shaperServer) handleConnect(ctx context.Context, c net.Conn, dest string) {
	upstream, err := net.DialTimeout("tcp", dest, 10*time.Second)
	if err != nil {
		writeSocksReply(c, 0x05, nil)
		return
	}
	defer upstream.Close()
	if err := writeSocksReply(c, 0x00, upstream.LocalAddr()); err != nil {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	// client -> upstream (upload)
	go func() {
		defer wg.Done()
		defer cancel()
		_ = relay(ctx, upstream, c, s.up)
	}()
	// upstream -> client (download)
	go func() {
		defer wg.Done()
		defer cancel()
		_ = relay(ctx, c, upstream, s.down)
	}()
	wg.Wait()
}

// relay copies src to dst applying the shared bucket. Half-close is propagated
// when the source reaches EOF.
func relay(ctx context.Context, dst, src net.Conn, limit *ratelimit) error {
	buf := make([]byte, limit.chunk())
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if err := limit.wait(ctx, n); err != nil {
				return err
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			}
			return rerr
		}
	}
}

const (
	udpMaxDatagram = 65535
	udpIdleTimeout = 60 * time.Second
)

func (s *shaperServer) handleUDP(ctx context.Context, c net.Conn) {
	bind, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		writeSocksReply(c, 0x01, nil)
		return
	}
	defer bind.Close()
	if err := writeSocksReply(c, 0x00, bind.LocalAddr()); err != nil {
		return
	}
	// A single unconnected socket is used for all remote destinations so that
	// replies from any server are relayed back to the client.
	remote, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		return
	}
	defer remote.Close()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var clientMu sync.RWMutex
	var clientAddr *net.UDPAddr
	setClient := func(a *net.UDPAddr) {
		clientMu.Lock()
		clientAddr = a
		clientMu.Unlock()
	}
	getClient := func() *net.UDPAddr {
		clientMu.RLock()
		defer clientMu.RUnlock()
		return clientAddr
	}

	// Control connection: closing it ends the association.
	go func() {
		_, _ = io.Copy(io.Discard, c)
		cancel()
	}()
	go func() {
		<-ctx.Done()
		_ = c.Close()
		_ = bind.Close()
		_ = remote.Close()
	}()

	// remote -> client (download)
	go func() {
		buf := make([]byte, udpMaxDatagram)
		for {
			n, from, err := remote.ReadFromUDP(buf)
			if err != nil {
				return
			}
			cl := getClient()
			if cl == nil {
				continue
			}
			if err := s.down.wait(ctx, n); err != nil {
				return
			}
			hdr := encodeUDPHeader(from)
			pkt := append(hdr, buf[:n]...)
			_, _ = bind.WriteToUDP(pkt, cl)
		}
	}()

	// client -> remote (upload)
	buf := make([]byte, udpMaxDatagram)
	for {
		_ = bind.SetReadDeadline(time.Now().Add(udpIdleTimeout))
		n, from, err := bind.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				cancel()
				return
			}
			cancel()
			return
		}
		setClient(from)
		payload, host, port, err := decodeUDPRequest(buf[:n])
		if err != nil {
			continue
		}
		dst, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			continue
		}
		if err := s.up.wait(ctx, len(payload)); err != nil {
			return
		}
		if _, err := remote.WriteToUDP(payload, dst); err != nil {
			continue
		}
	}
}

// encodeUDPHeader builds a SOCKS5 UDP response header for the source address.
func encodeUDPHeader(addr *net.UDPAddr) []byte {
	hdr := []byte{0, 0, 0}
	ip4 := addr.IP.To4()
	if ip4 != nil {
		hdr = append(hdr, 0x01)
		hdr = append(hdr, ip4...)
	} else {
		hdr = append(hdr, 0x04)
		hdr = append(hdr, addr.IP.To16()...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(addr.Port))
	return append(hdr, p[0], p[1])
}

// decodeUDPRequest parses a SOCKS5 UDP request datagram and returns the payload,
// destination host and port.
func decodeUDPRequest(pkt []byte) (payload []byte, host string, port int, err error) {
	if len(pkt) < 4 {
		return nil, "", 0, errors.New("short udp packet")
	}
	if pkt[2] != 0 {
		return nil, "", 0, errors.New("fragmented udp is not supported")
	}
	switch pkt[3] {
	case 0x01:
		if len(pkt) < 10 {
			return nil, "", 0, errors.New("short udp ipv4 packet")
		}
		host = net.IP(pkt[4:8]).String()
		port = int(binary.BigEndian.Uint16(pkt[8:10]))
		payload = pkt[10:]
	case 0x03:
		if len(pkt) < 5 {
			return nil, "", 0, errors.New("short udp domain packet")
		}
		l := int(pkt[4])
		if len(pkt) < 5+l+2 {
			return nil, "", 0, errors.New("short udp domain packet")
		}
		host = string(pkt[5 : 5+l])
		port = int(binary.BigEndian.Uint16(pkt[5+l : 5+l+2]))
		payload = pkt[5+l+2:]
	case 0x04:
		if len(pkt) < 22 {
			return nil, "", 0, errors.New("short udp ipv6 packet")
		}
		host = net.IP(pkt[4:20]).String()
		port = int(binary.BigEndian.Uint16(pkt[20:22]))
		payload = pkt[22:]
	default:
		return nil, "", 0, fmt.Errorf("unsupported udp atyp %d", pkt[3])
	}
	return payload, host, port, nil
}

// shaperManager owns the set of running shaper proxies for the current state.
type shaperManager struct {
	mu      sync.Mutex
	servers map[string]*shaperServer
}

func newShaperManager() *shaperManager {
	return &shaperManager{servers: map[string]*shaperServer{}}
}

// sync ensures exactly the profiles in want are running, and returns the
// endpoint map needed for sing-box rendering. It reports whether anything
// changed (which requires re-rendering the sing-box config).
func (m *shaperManager) sync(want []protocol.ShaperProfile) (map[string]protocol.ShaperEndpoint, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	wanted := map[string]bool{}
	changed := false
	for _, p := range want {
		wanted[p.Key] = true
		if existing, ok := m.servers[p.Key]; ok {
			// Preserve the endpoint (and therefore the sing-box config) when
			// the limits for the profile did not change; update limits live.
			if existing.downMbps() != p.DownMbps || existing.upMbps() != p.UpMbps {
				existing.stop()
				delete(m.servers, p.Key)
			}
		}
		if _, ok := m.servers[p.Key]; !ok {
			srv, err := startShaper(p)
			if err != nil {
				return nil, changed, err
			}
			srv.downMbpsVal.Store(int64(p.DownMbps))
			srv.upMbpsVal.Store(int64(p.UpMbps))
			m.servers[p.Key] = srv
			changed = true
		}
	}
	for key, srv := range m.servers {
		if !wanted[key] {
			srv.stop()
			delete(m.servers, key)
			changed = true
		}
	}
	out := make(map[string]protocol.ShaperEndpoint, len(m.servers))
	for key, srv := range m.servers {
		out[key] = srv.endpoint()
	}
	return out, changed, nil
}

func (m *shaperManager) stopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key, srv := range m.servers {
		srv.stop()
		delete(m.servers, key)
	}
}
