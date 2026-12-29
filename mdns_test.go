package main

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func question(labels []string, qtype uint16) []byte {
	q := encodeName(labels)
	q = binary.BigEndian.AppendUint16(q, qtype)
	return binary.BigEndian.AppendUint16(q, dnsClassIN|0x8000) // unicast-response bit set
}

func TestParseQuery(t *testing.T) {
	pkt := buildMessage(7, 0, [][]byte{question([]string{"_Live2Motion", "_tcp", "local"}, dnsTypePTR)}, nil)
	// Second question whose name is a compression pointer to the first name (offset 12).
	pkt = append(pkt, 0xC0, 12, 0, dnsTypeANY, 0, dnsClassIN)
	binary.BigEndian.PutUint16(pkt[4:], 2)

	id, qs, err := parseQuery(pkt)
	if err != nil || id != 7 || len(qs) != 2 {
		t.Fatalf("id=%d questions=%d err=%v", id, len(qs), err)
	}
	if qs[0].name != "_live2motion._tcp.local" || qs[0].qtype != dnsTypePTR {
		t.Errorf("first question: %+v", qs[0])
	}
	if qs[1].name != "_live2motion._tcp.local" || qs[1].qtype != dnsTypeANY {
		t.Errorf("second question: %+v", qs[1])
	}
}

func TestParseQueryIgnoresResponsesAndRejectsGarbage(t *testing.T) {
	resp := buildMessage(0, 0x8400, nil, nil)
	if _, qs, err := parseQuery(resp); err != nil || qs != nil {
		t.Errorf("response: %v %v", qs, err)
	}
	loop := buildMessage(0, 0, nil, nil)
	binary.BigEndian.PutUint16(loop[4:], 1)
	loop = append(loop, 0xC0, 12, 0, 1, 0, 1) // a pointer to itself
	truncated := buildMessage(0, 0, nil, nil)
	binary.BigEndian.PutUint16(truncated[4:], 1)
	truncated = append(truncated, 9, 'a') // a label that claims 9 bytes but has 1
	for name, pkt := range map[string][]byte{"pointer loop": loop, "truncated": truncated} {
		if _, _, err := parseQuery(pkt); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	if _, _, err := parseQuery([]byte{1, 2, 3}); err == nil {
		t.Errorf("short packet: expected an error")
	}
}

func TestRecordsDescribeTheService(t *testing.T) {
	m := newMDNSResponder("Joe's Mac", "live2motion-abcd1234", 8787, func(string, ...any) {})
	recs := m.records(net.IPv4(192, 168, 1, 5), false, false)
	if len(recs) != 4 {
		t.Fatalf("%d records", len(recs))
	}
	msg := buildMessage(0, 0x8400, nil, recs)
	if binary.BigEndian.Uint16(msg[6:]) != 4 {
		t.Errorf("answer count wrong")
	}

	// PTR: name is the service type, data is the instance name.
	labels, off, err := readName(msg, 12)
	if err != nil || strings.Join(labels, ".") != "_live2motion._tcp.local" {
		t.Fatalf("PTR name: %v %v", labels, err)
	}
	if binary.BigEndian.Uint16(msg[off:]) != dnsTypePTR {
		t.Errorf("first record is not PTR")
	}
	target, _, err := readName(msg, off+10)
	if err != nil || target[0] != "Joe's Mac" {
		t.Errorf("PTR target: %v %v", target, err)
	}

	// SRV carries the port and the host name; A carries the address.
	srv := recs[1]
	nameLen := len(encodeName(m.instanceLabels()))
	if port := binary.BigEndian.Uint16(srv[nameLen+10+4:]); port != 8787 {
		t.Errorf("SRV port %d", port)
	}
	a := recs[3]
	if got := net.IP(a[len(a)-4:]).String(); got != "192.168.1.5" {
		t.Errorf("A record %s", got)
	}

	// A goodbye has TTL 0 on every record.
	for _, r := range m.records(net.IPv4(192, 168, 1, 5), false, true) {
		_, o, _ := readName(r, 0)
		if ttl := binary.BigEndian.Uint32(r[o+4:]); ttl != 0 {
			t.Errorf("goodbye TTL %d", ttl)
		}
	}
}

func TestTruncateLabelKeepsWholeCharacters(t *testing.T) {
	long := strings.Repeat("照", 30) // 90 bytes
	got := truncateLabel(long)
	if len(got) > 63 || len(got)%3 != 0 {
		t.Errorf("length %d", len(got))
	}
}

// TestResponderAnswersOverLoopback runs a real query and answer over multicast on the loopback interface.
func TestResponderAnswersOverLoopback(t *testing.T) {
	var lo *net.Interface
	ifaces, _ := net.Interfaces()
	for i := range ifaces {
		if ifaces[i].Flags&net.FlagLoopback != 0 && ifaces[i].Flags&net.FlagMulticast != 0 && ifaces[i].Flags&net.FlagUp != 0 {
			lo = &ifaces[i]
			break
		}
	}
	if lo == nil {
		t.Skip("no loopback interface with multicast")
	}
	loAddr := lanAddr{ifi: *lo, ip: net.IPv4(127, 0, 0, 1).To4(), ipnet: &net.IPNet{IP: net.IPv4(127, 0, 0, 0).To4(), Mask: net.CIDRMask(8, 32)}}

	m := newMDNSResponder("Loopback Test", "live2motion-test0001", 18787, t.Logf)
	link, err := m.openLink(loAddr)
	if err != nil {
		t.Skipf("multicast on loopback is unavailable: %v", err)
	}
	defer link.conn.Close()
	go m.serve(link)

	client, err := net.ListenMulticastUDP("udp4", lo, mdnsGroup)
	if err != nil {
		t.Skipf("multicast on loopback is unavailable: %v", err)
	}
	defer client.Close()
	enableMulticastLoop(client)

	query := buildMessage(0, 0, [][]byte{question(serviceLabels, dnsTypePTR)}, nil)
	if _, err := client.WriteToUDP(query, mdnsGroup); err != nil {
		t.Skipf("could not send multicast on loopback: %v", err)
	}

	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 9000)
	for {
		n, _, err := client.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("no answer: %v", err)
		}
		pkt := buf[:n]
		if n < 12 || binary.BigEndian.Uint16(pkt[2:])&0x8000 == 0 || binary.BigEndian.Uint16(pkt[6:]) != 4 {
			continue // our own query, or someone else's traffic
		}
		name, off, err := readName(pkt, 12)
		if err != nil || strings.Join(name, ".") != "_live2motion._tcp.local" {
			continue
		}
		target, _, err := readName(pkt, off+10)
		if err != nil || target[0] != "Loopback Test" {
			continue
		}
		return
	}
}
