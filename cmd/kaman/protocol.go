package main

// Kaman/1 wire protocol (v0.1.0, experimental — see docs/PROTOCOL-fa.md).
//
// Design goals: no magic bytes, no fixed packet sizes, silent server,
// authenticated handshake with forward secrecy, replay protection,
// endpoint roaming. Cryptography is built only from proven primitives:
// X25519, HKDF-SHA256 and ChaCha20-Poly1305.
//
// Handshake (2 messages, client speaks first):
//   msg1 = e_pub(32) || AEAD(k1, c_pub || unix_time(8) || pad)
//          k1 = HKDF(ECDH(e, S), salt=e_pub, info="msg1")
//   msg2 = session_id(8) || AEAD(k2, assigned_ip(4) || unix_time(8) || pad)
//          k2 = HKDF(ECDH(e,S) || ECDH(c,S), salt=e_pub||session_id, info="msg2")
// Session keys are HKDF-derived from both DH outputs with direction
// labels, so compromising one static key later does not expose past
// sessions (the ephemeral secret is deleted after the handshake).
//
// Data packet:
//   header = session_id(8) || counter(8, big endian)
//   body   = AEAD(dir_key, nonce=0^4||counter, type(1)||len(2)||payload||pad, AD=header)

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	pktData      = 0x01
	pktKeepalive = 0x02
	pktClose     = 0x03

	sessionIDLen = 8
	headerLen    = sessionIDLen + 8
	maxPacket    = 65535
)

type session struct {
	id       [sessionIDLen]byte
	sendKey  []byte
	recvKey  []byte
	padKey   []byte
	user     *User // server side only
	peerIP   string
	endpoint *net.UDPAddr

	mu       sync.Mutex
	sendCtr  uint64
	recvMax  uint64
	recvBits [16]uint64 // 1024-packet replay window
	lastSeen time.Time
}

func newSession(id [sessionIDLen]byte, secret, salt []byte, clientSide bool) (*session, error) {
	c2s, err := derive(secret, salt, "data c2s", chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	s2c, err := derive(secret, salt, "data s2c", chacha20poly1305.KeySize)
	if err != nil {
		return nil, err
	}
	padKey, err := derive(secret, salt, "pad", 32)
	if err != nil {
		return nil, err
	}
	s := &session{id: id, padKey: padKey, lastSeen: time.Now()}
	if clientSide {
		s.sendKey, s.recvKey = c2s, s2c
	} else {
		s.sendKey, s.recvKey = s2c, c2s
	}
	return s, nil
}

func aead(key []byte) interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	Overhead() int
} {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	return a
}

func nonceFor(counter uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(n[4:], counter)
	return n
}

// seal builds one data packet. payload is an IP packet for pktData.
func (s *session) seal(typ byte, payload []byte, padProfile string) []byte {
	s.mu.Lock()
	s.sendCtr++
	ctr := s.sendCtr
	s.mu.Unlock()

	plain := make([]byte, 3, 3+len(payload)+512)
	plain[0] = typ
	binary.BigEndian.PutUint16(plain[1:3], uint16(len(payload)))
	plain = append(plain, payload...)
	if pad := randPadLen(padProfile, s.padKey, ctr); pad > 0 {
		plain = append(plain, randBytes(pad)...)
	}

	out := make([]byte, headerLen, headerLen+len(plain)+chacha20poly1305.Overhead)
	copy(out[:sessionIDLen], s.id[:])
	binary.BigEndian.PutUint64(out[sessionIDLen:headerLen], ctr)
	return aead(s.sendKey).Seal(out, nonceFor(ctr), plain, out[:headerLen])
}

var errReplay = errors.New("replayed packet")

// open verifies and decrypts one data packet, enforcing the replay window.
func (s *session) open(pkt []byte) (typ byte, payload []byte, err error) {
	if len(pkt) < headerLen+chacha20poly1305.Overhead+3 {
		return 0, nil, errors.New("short packet")
	}
	ctr := binary.BigEndian.Uint64(pkt[sessionIDLen:headerLen])
	plain, err := aead(s.recvKey).Open(nil, nonceFor(ctr), pkt[headerLen:], pkt[:headerLen])
	if err != nil {
		return 0, nil, err
	}
	if len(plain) < 3 {
		return 0, nil, errors.New("short plaintext")
	}
	if err := s.checkReplay(ctr); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(plain[1:3]))
	if 3+n > len(plain) {
		return 0, nil, errors.New("bad payload length")
	}
	s.mu.Lock()
	s.lastSeen = time.Now()
	s.mu.Unlock()
	return plain[0], plain[3 : 3+n], nil
}

func (s *session) checkReplay(ctr uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctr == 0 {
		return errReplay
	}
	if ctr > s.recvMax {
		shift := ctr - s.recvMax
		if shift >= 1024 {
			s.recvBits = [16]uint64{}
		} else {
			// shift window left by `shift` bits
			wordShift := int(shift / 64)
			bitShift := uint(shift % 64)
			var next [16]uint64
			for i := 15; i >= 0; i-- {
				var v uint64
				if i-wordShift >= 0 {
					v = s.recvBits[i-wordShift] << bitShift
					if bitShift > 0 && i-wordShift-1 >= 0 {
						v |= s.recvBits[i-wordShift-1] >> (64 - bitShift)
					}
				}
				next[i] = v
			}
			s.recvBits = next
		}
		s.recvMax = ctr
		s.recvBits[0] |= 1
		return nil
	}
	diff := s.recvMax - ctr
	if diff >= 1024 {
		return errReplay
	}
	word, bit := diff/64, diff%64
	if s.recvBits[word]&(1<<bit) != 0 {
		return errReplay
	}
	s.recvBits[word] |= 1 << bit
	return nil
}

// --- handshake ---

type clientHandshake struct {
	ephemeral *ecdh.PrivateKey
	secret    []byte // DH1 || DH2, filled after msg1 is built
	saltBase  []byte // e_pub
}

// buildMsg1 creates the first handshake packet. Its total length is
// randomised so the handshake has no fixed size fingerprint.
func buildMsg1(clientPriv *ecdh.PrivateKey, serverPub *ecdh.PublicKey) ([]byte, *clientHandshake, error) {
	eph, err := genKey()
	if err != nil {
		return nil, nil, err
	}
	dh1, err := dh(eph, serverPub)
	if err != nil {
		return nil, nil, err
	}
	dh2, err := dh(clientPriv, serverPub)
	if err != nil {
		return nil, nil, err
	}
	ePub := eph.PublicKey().Bytes()
	k1, err := derive(dh1, ePub, "msg1", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	plain := make([]byte, 0, 32+8+256)
	plain = append(plain, clientPriv.PublicKey().Bytes()...)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().Unix()))
	plain = append(plain, ts[:]...)
	plain = append(plain, randBytes(16+int(randBytes(1)[0])%180)...)
	msg := append([]byte{}, ePub...)
	msg = aead(k1).Seal(msg, make([]byte, chacha20poly1305.NonceSize), plain, ePub)
	hs := &clientHandshake{
		ephemeral: eph,
		secret:    append(append([]byte{}, dh1...), dh2...),
		saltBase:  ePub,
	}
	return msg, hs, nil
}

// acceptMsg1 verifies msg1 on the server. It returns the authenticated
// user, the session, and msg2 to send back. Any failure is silent:
// the caller simply drops the packet.
func acceptMsg1(msg []byte, serverPriv *ecdh.PrivateKey, users *usersFile, seenEphemeral map[string]time.Time) (*session, []byte, error) {
	if len(msg) < 32+chacha20poly1305.Overhead+40 || len(msg) > 2048 {
		return nil, nil, errors.New("bad msg1 size")
	}
	ePubRaw := msg[:32]
	ePub, err := x25519.NewPublicKey(ePubRaw)
	if err != nil {
		return nil, nil, err
	}
	dh1, err := dh(serverPriv, ePub)
	if err != nil {
		return nil, nil, err
	}
	k1, err := derive(dh1, ePubRaw, "msg1", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	plain, err := aead(k1).Open(nil, make([]byte, chacha20poly1305.NonceSize), msg[32:], ePubRaw)
	if err != nil {
		return nil, nil, err
	}
	if len(plain) < 40 {
		return nil, nil, errors.New("short msg1 plaintext")
	}
	cPubRaw := plain[:32]
	ts := int64(binary.BigEndian.Uint64(plain[32:40]))
	if delta := time.Now().Unix() - ts; delta > 300 || delta < -300 {
		return nil, nil, errors.New("msg1 timestamp out of window")
	}
	if seenEphemeral != nil {
		key := string(ePubRaw)
		if _, dup := seenEphemeral[key]; dup {
			return nil, nil, errors.New("msg1 replay")
		}
		seenEphemeral[key] = time.Now()
	}
	cPub, err := x25519.NewPublicKey(cPubRaw)
	if err != nil {
		return nil, nil, err
	}
	user := users.byPub(pubB64(cPub))
	if user == nil {
		return nil, nil, errors.New("unknown client key")
	}
	dh2, err := dh(serverPriv, cPub)
	if err != nil {
		return nil, nil, err
	}
	secret := append(append([]byte{}, dh1...), dh2...)
	var sid [sessionIDLen]byte
	copy(sid[:], randBytes(sessionIDLen))
	salt := append(append([]byte{}, ePubRaw...), sid[:]...)
	sess, err := newSession(sid, secret, salt, false)
	if err != nil {
		return nil, nil, err
	}
	sess.user = user
	sess.peerIP = user.IP

	k2, err := derive(secret, salt, "msg2", chacha20poly1305.KeySize)
	if err != nil {
		return nil, nil, err
	}
	ip := net.ParseIP(user.IP).To4()
	if ip == nil {
		return nil, nil, fmt.Errorf("user %s has bad tunnel IP %q", user.Name, user.IP)
	}
	plain2 := append([]byte{}, ip...)
	var ts2 [8]byte
	binary.BigEndian.PutUint64(ts2[:], uint64(time.Now().Unix()))
	plain2 = append(plain2, ts2[:]...)
	plain2 = append(plain2, randBytes(16+int(randBytes(1)[0])%180)...)
	msg2 := append([]byte{}, sid[:]...)
	msg2 = aead(k2).Seal(msg2, make([]byte, chacha20poly1305.NonceSize), plain2, salt)
	return sess, msg2, nil
}

// finishMsg2 verifies msg2 on the client and returns the session.
func finishMsg2(msg []byte, hs *clientHandshake) (*session, string, error) {
	if len(msg) < sessionIDLen+chacha20poly1305.Overhead+12 || len(msg) > 2048 {
		return nil, "", errors.New("bad msg2 size")
	}
	var sid [sessionIDLen]byte
	copy(sid[:], msg[:sessionIDLen])
	salt := append(append([]byte{}, hs.saltBase...), sid[:]...)
	k2, err := derive(hs.secret, salt, "msg2", chacha20poly1305.KeySize)
	if err != nil {
		return nil, "", err
	}
	plain, err := aead(k2).Open(nil, make([]byte, chacha20poly1305.NonceSize), msg[sessionIDLen:], salt)
	if err != nil {
		return nil, "", err
	}
	if len(plain) < 12 {
		return nil, "", errors.New("short msg2 plaintext")
	}
	ip := net.IPv4(plain[0], plain[1], plain[2], plain[3]).String()
	sess, err := newSession(sid, hs.secret, salt, true)
	if err != nil {
		return nil, "", err
	}
	sess.peerIP = ip
	// Delete ephemeral material; the session keys are already derived.
	hs.ephemeral = nil
	hs.secret = bytes.Repeat([]byte{0}, len(hs.secret))
	return sess, ip, nil
}
