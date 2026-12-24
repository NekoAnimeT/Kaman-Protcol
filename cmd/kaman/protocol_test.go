package main

import (
	"bytes"
	"testing"
	"time"
)

func testSetup(t *testing.T) (clientSess, serverSess *session) {
	t.Helper()
	serverPriv, err := genKey()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, err := genKey()
	if err != nil {
		t.Fatal(err)
	}
	users := &usersFile{Users: []*User{{
		Name: "amir", PublicKey: pubB64(clientPriv.PublicKey()),
		IP: "10.77.0.2", Enabled: true, CreatedAt: time.Now(),
	}}}
	msg1, hs, err := buildMsg1(clientPriv, serverPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]time.Time{}
	serverSess, msg2, err := acceptMsg1(msg1, serverPriv, users, seen)
	if err != nil {
		t.Fatal(err)
	}
	// Replay of the same msg1 must be rejected.
	if _, _, err := acceptMsg1(msg1, serverPriv, users, seen); err == nil {
		t.Fatal("msg1 replay was accepted")
	}
	clientSess, ip, err := finishMsg2(msg2, hs)
	if err != nil {
		t.Fatal(err)
	}
	if ip != "10.77.0.2" {
		t.Fatalf("assigned ip = %s", ip)
	}
	return clientSess, serverSess
}

func TestHandshakeAndData(t *testing.T) {
	clientSess, serverSess := testSetup(t)
	payload := []byte{0x45, 0, 0, 28, 1, 2, 3, 4}
	pkt := clientSess.seal(pktData, payload, "light")
	typ, got, err := serverSess.open(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if typ != pktData || !bytes.Equal(got, payload) {
		t.Fatalf("roundtrip mismatch typ=%d got=%v", typ, got)
	}
	// Replay must fail.
	if _, _, err := serverSess.open(pkt); err == nil {
		t.Fatal("data replay was accepted")
	}
	// Reverse direction.
	pkt2 := serverSess.seal(pktData, payload, "full")
	if _, got2, err := clientSess.open(pkt2); err != nil || !bytes.Equal(got2, payload) {
		t.Fatalf("reverse roundtrip: %v %v", got2, err)
	}
	// Tampering must fail.
	pkt3 := clientSess.seal(pktData, payload, "off")
	pkt3[len(pkt3)-1] ^= 0xff
	if _, _, err := serverSess.open(pkt3); err == nil {
		t.Fatal("tampered packet was accepted")
	}
}

func TestUnknownUserRejected(t *testing.T) {
	serverPriv, _ := genKey()
	stranger, _ := genKey()
	msg1, _, err := buildMsg1(stranger, serverPriv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := acceptMsg1(msg1, serverPriv, &usersFile{}, map[string]time.Time{}); err == nil {
		t.Fatal("unknown user was accepted")
	}
}

func TestHandshakeSizesVary(t *testing.T) {
	serverPriv, _ := genKey()
	clientPriv, _ := genKey()
	sizes := map[int]bool{}
	for i := 0; i < 20; i++ {
		msg1, _, err := buildMsg1(clientPriv, serverPriv.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		sizes[len(msg1)] = true
	}
	if len(sizes) < 5 {
		t.Fatalf("handshake sizes barely vary: %v", sizes)
	}
}

func TestLinkRoundtrip(t *testing.T) {
	l := &ClientLink{V: 1, Name: "amir", Server: "203.0.113.10", Port: 443,
		ServerKey: "AAAA", PrivateKey: "BBBB", IP: "10.77.0.2"}
	got, err := decodeLink(l.encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.Server != l.Server || got.Port != 443 || got.IP != l.IP || got.DNS != "1.1.1.1" {
		t.Fatalf("link mismatch: %+v", got)
	}
}
