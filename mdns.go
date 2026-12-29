package main

// A small DNS-SD / mDNS responder (RFC 6762, RFC 6763) that advertises one
// service on the local network over IPv4. It answers queries and announces
// itself; it does not browse, probe, or resolve conflicts.

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	dnsTypeA    = 1
	dnsTypePTR  = 12
	dnsTypeTXT  = 16
	dnsTypeSRV  = 33
	dnsTypeANY  = 255
	dnsClassIN  = 1
	dnsFlushBit = 0x8000

	ttlShared = 4500 // PTR and TXT
	ttlHost   = 120  // SRV and A
)

var mdnsDebug = os.Getenv("L2M_DEBUG") != ""

var (
	mdnsGroup     = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	serviceLabels = []string{"_live2motion", "_tcp", "local"}
	metaLabels    = []string{"_services", "_dns-sd", "_udp", "local"}
)

type lanAddr struct {
	ifi   net.Interface
	ip    net.IP
	ipnet *net.IPNet
}

// lanAddrs lists the IPv4 address of every interface that is up and can do multicast.
func lanAddrs() []lanAddr {
	var out []lanAddr
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagMulticast == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipn.IP.To4()
			if ip4 == nil || ip4.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, lanAddr{ifi: ifi, ip: ip4, ipnet: &net.IPNet{IP: ip4.Mask(ipn.Mask), Mask: ipn.Mask}})
			break
		}
	}
	return out
}

type mdnsLink struct {
	conn  *net.UDPConn
	ip    net.IP
	ipnet *net.IPNet

	mu   sync.Mutex
	last time.Time
}

type mdnsResponder struct {
	instance string // service instance name, one DNS label
	host     string // host name, one DNS label
	port     int
	logf     func(string, ...any)

	mu    sync.Mutex
	links []*mdnsLink
	sig   string
	stop  chan struct{}
	done  chan struct{}
}

func newMDNSResponder(instance, host string, port int, logf func(string, ...any)) *mdnsResponder {
	return &mdnsResponder{
		instance: truncateLabel(instance),
		host:     truncateLabel(host),
		port:     port,
		logf:     logf,
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
}

// truncateLabel cuts s to the 63-byte limit of a DNS label without splitting a UTF-8 character.
func truncateLabel(s string) string {
	if len(s) <= 63 {
		return s
	}
	cut := 63
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut]
}

func (m *mdnsResponder) instanceLabels() []string {
	return append([]string{m.instance}, serviceLabels...)
}

func (m *mdnsResponder) hostLabels() []string { return []string{m.host, "local"} }

// Start begins advertising and keeps following network changes until Close.
func (m *mdnsResponder) Start() {
	m.refresh()
	go func() {
		defer close(m.done)
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-m.stop:
				return
			case <-t.C:
				m.refresh()
			}
		}
	}()
}

// Close withdraws the advertisement and releases the sockets.
func (m *mdnsResponder) Close() {
	close(m.stop)
	<-m.done
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.links {
		msg := buildMessage(0, 0x8400, nil, m.records(l.ip, false, true))
		_, _ = l.conn.WriteToUDP(msg, mdnsGroup)
		_ = l.conn.Close()
	}
	m.links = nil
}

// refresh reopens the sockets when the set of network addresses has changed.
func (m *mdnsResponder) refresh() {
	addrs := lanAddrs()
	parts := make([]string, 0, len(addrs))
	for _, a := range addrs {
		parts = append(parts, a.ifi.Name+"="+a.ipnet.String()+"/"+a.ip.String())
	}
	sort.Strings(parts)
	sig := strings.Join(parts, ",")

	m.mu.Lock()
	defer m.mu.Unlock()
	if sig == m.sig && (len(m.links) > 0 || len(addrs) == 0) {
		return
	}
	for _, l := range m.links {
		_ = l.conn.Close()
	}
	m.links = nil
	m.sig = sig
	for _, a := range addrs {
		l, err := m.openLink(a)
		if err != nil {
			m.logf("Discovery is unavailable on %s: %v", a.ifi.Name, err)
			continue
		}
		m.links = append(m.links, l)
		go m.serve(l)
		go m.announce(l)
	}
}

func (m *mdnsResponder) openLink(a lanAddr) (*mdnsLink, error) {
	ifi := a.ifi
	conn, err := net.ListenMulticastUDP("udp4", &ifi, mdnsGroup)
	if err != nil {
		return nil, err
	}
	enableMulticastLoop(conn)
	return &mdnsLink{conn: conn, ip: a.ip, ipnet: a.ipnet}, nil
}

func (m *mdnsResponder) announce(l *mdnsLink) {
	msg := buildMessage(0, 0x8400, nil, m.records(l.ip, false, false))
	for i := 0; i < 3; i++ {
		if _, err := l.conn.WriteToUDP(msg, mdnsGroup); err != nil {
			if i == 0 {
				m.logf("Could not announce this receiver on %v: %v", l.ip, err)
				m.logf("The app may not list it. You can still type in the address and port.")
			}
			return
		}
		select {
		case <-m.stop:
			return
		case <-time.After(time.Second):
		}
	}
}

func (m *mdnsResponder) serve(l *mdnsLink) {
	buf := make([]byte, 9000)
	for {
		n, src, err := l.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if mdnsDebug {
			_, qs, perr := parseQuery(buf[:n])
			m.logf("mdns: %d bytes from %v on %v, questions %v, err %v", n, src, l.ip, qs, perr)
		}
		// Several sockets can receive the same packet. Only the one on the sender's subnet answers.
		if src == nil || !l.ipnet.Contains(src.IP) {
			continue
		}
		m.handle(l, buf[:n], src)
	}
}

func (m *mdnsResponder) handle(l *mdnsLink, pkt []byte, src *net.UDPAddr) {
	id, questions, err := parseQuery(pkt)
	if err != nil || len(questions) == 0 {
		return
	}
	service := strings.Join(serviceLabels, ".")
	instance := strings.ToLower(strings.Join(m.instanceLabels(), "."))
	host := strings.ToLower(strings.Join(m.hostLabels(), "."))
	meta := strings.Join(metaLabels, ".")

	var wantFull, wantMeta bool
	for _, q := range questions {
		any := q.qtype == dnsTypeANY
		switch q.name {
		case service:
			wantFull = wantFull || any || q.qtype == dnsTypePTR
		case instance:
			wantFull = wantFull || any || q.qtype == dnsTypeSRV || q.qtype == dnsTypeTXT
		case host:
			wantFull = wantFull || any || q.qtype == dnsTypeA
		case meta:
			wantMeta = wantMeta || any || q.qtype == dnsTypePTR
		}
	}
	if !wantFull && !wantMeta {
		return
	}

	legacy := src.Port != 5353
	var answers [][]byte
	if wantMeta {
		ttl := uint32(ttlShared)
		if legacy {
			ttl = 10
		}
		answers = append(answers, buildRR(encodeName(metaLabels), dnsTypePTR, dnsClassIN, ttl, encodeName(serviceLabels)))
	}
	if wantFull {
		answers = append(answers, m.records(l.ip, legacy, false)...)
	}

	if legacy {
		// A one-shot query from an ordinary DNS client: answer it directly and echo the question.
		var qs [][]byte
		for _, q := range questions {
			qs = append(qs, q.raw)
		}
		_, _ = l.conn.WriteToUDP(buildMessage(id, 0x8400, qs, answers), src)
		return
	}

	l.mu.Lock()
	tooSoon := time.Since(l.last) < 100*time.Millisecond
	if !tooSoon {
		l.last = time.Now()
	}
	l.mu.Unlock()
	if tooSoon {
		return
	}
	_, werr := l.conn.WriteToUDP(buildMessage(0, 0x8400, nil, answers), mdnsGroup)
	if mdnsDebug {
		m.logf("mdns: answered on %v, err %v", l.ip, werr)
	}
}

// records returns the PTR, SRV, TXT and A records that describe the service.
func (m *mdnsResponder) records(ip net.IP, legacy, goodbye bool) [][]byte {
	shared, hostTTL := uint32(ttlShared), uint32(ttlHost)
	unique := uint16(dnsClassIN | dnsFlushBit)
	if legacy {
		shared, hostTTL, unique = 10, 10, dnsClassIN
	}
	if goodbye {
		shared, hostTTL = 0, 0
	}
	service := encodeName(serviceLabels)
	instance := encodeName(m.instanceLabels())
	host := encodeName(m.hostLabels())

	srv := make([]byte, 6, 6+len(host))
	binary.BigEndian.PutUint16(srv[4:], uint16(m.port))
	srv = append(srv, host...)

	var txt []byte
	for _, kv := range []string{"txtvers=1", "proto=1"} {
		txt = append(txt, byte(len(kv)))
		txt = append(txt, kv...)
	}

	return [][]byte{
		buildRR(service, dnsTypePTR, dnsClassIN, shared, instance),
		buildRR(instance, dnsTypeSRV, unique, hostTTL, srv),
		buildRR(instance, dnsTypeTXT, unique, shared, txt),
		buildRR(host, dnsTypeA, unique, hostTTL, ip.To4()),
	}
}

func encodeName(labels []string) []byte {
	var b []byte
	for _, l := range labels {
		l = truncateLabel(l)
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func buildRR(name []byte, typ, class uint16, ttl uint32, rdata []byte) []byte {
	b := make([]byte, 0, len(name)+10+len(rdata))
	b = append(b, name...)
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, class)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

func buildMessage(id, flags uint16, questions, answers [][]byte) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[2:], flags)
	binary.BigEndian.PutUint16(b[4:], uint16(len(questions)))
	binary.BigEndian.PutUint16(b[6:], uint16(len(answers)))
	for _, q := range questions {
		b = append(b, q...)
	}
	for _, a := range answers {
		b = append(b, a...)
	}
	return b
}

type dnsQuestion struct {
	name  string // lower case, labels joined with dots, no trailing dot
	qtype uint16
	raw   []byte // the question re-encoded without compression
}

var errBadPacket = errors.New("malformed DNS packet")

// parseQuery reads the questions of a DNS query. Responses are reported as having no questions.
func parseQuery(pkt []byte) (id uint16, qs []dnsQuestion, err error) {
	if len(pkt) < 12 {
		return 0, nil, errBadPacket
	}
	id = binary.BigEndian.Uint16(pkt[0:])
	if binary.BigEndian.Uint16(pkt[2:])&0x8000 != 0 {
		return id, nil, nil
	}
	count := int(binary.BigEndian.Uint16(pkt[4:]))
	if count > 64 {
		return 0, nil, errBadPacket
	}
	off := 12
	for i := 0; i < count; i++ {
		labels, next, err := readName(pkt, off)
		if err != nil {
			return 0, nil, err
		}
		if next+4 > len(pkt) {
			return 0, nil, errBadPacket
		}
		qtype := binary.BigEndian.Uint16(pkt[next:])
		raw := encodeName(labels)
		raw = binary.BigEndian.AppendUint16(raw, qtype)
		raw = binary.BigEndian.AppendUint16(raw, dnsClassIN)
		qs = append(qs, dnsQuestion{name: strings.ToLower(strings.Join(labels, ".")), qtype: qtype, raw: raw})
		off = next + 4
	}
	return id, qs, nil
}

// readName decodes a possibly compressed domain name starting at off and
// returns its labels and the offset just past the name in the original position.
func readName(pkt []byte, off int) (labels []string, next int, err error) {
	next = -1
	total := 0
	for hops := 0; ; {
		if off >= len(pkt) {
			return nil, 0, errBadPacket
		}
		c := int(pkt[off])
		switch {
		case c == 0:
			if next < 0 {
				next = off + 1
			}
			return labels, next, nil
		case c&0xC0 == 0xC0:
			if off+1 >= len(pkt) {
				return nil, 0, errBadPacket
			}
			if next < 0 {
				next = off + 2
			}
			if hops++; hops > 16 {
				return nil, 0, errBadPacket
			}
			off = (c&0x3F)<<8 | int(pkt[off+1])
		case c&0xC0 != 0:
			return nil, 0, errBadPacket
		default:
			if off+1+c > len(pkt) {
				return nil, 0, errBadPacket
			}
			if total += c + 1; total > 255 {
				return nil, 0, errBadPacket
			}
			labels = append(labels, string(pkt[off+1:off+1+c]))
			off += 1 + c
		}
	}
}
