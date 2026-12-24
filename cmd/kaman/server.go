package main

import (
	"crypto/ecdh"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"
)

type server struct {
	cfg     *ServerConfig
	conn    *net.UDPConn
	tun     *tunDevice
	mu      sync.Mutex
	byID    map[[sessionIDLen]byte]*session
	byIP    map[string]*session
	seenEph map[string]time.Time
	users   *usersFile
	usersMT time.Time
}

func runServer(configPath string) error {
	cfg, err := loadServerConfig(configPath)
	if err != nil {
		return err
	}
	priv, err := parsePriv(cfg.PrivateKey)
	if err != nil {
		return fmt.Errorf("server private key: %w", err)
	}
	users, err := loadUsers(cfg.UsersFile)
	if err != nil {
		return err
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	tun, err := openTUN("kaman0")
	if err != nil {
		return err
	}
	if err := configureTUN(tun.name, cfg.TunnelCIDR, cfg.MTU); err != nil {
		return err
	}
	s := &server{
		cfg: cfg, conn: conn, tun: tun,
		byID: map[[sessionIDLen]byte]*session{},
		byIP: map[string]*session{},
		seenEph: map[string]time.Time{},
		users: users,
	}
	if st, err := os.Stat(cfg.UsersFile); err == nil {
		s.usersMT = st.ModTime()
	}
	log.Printf("kaman %s server listening on %s, tunnel %s mtu %d pad %s, %d users",
		version, cfg.Listen, cfg.TunnelCIDR, cfg.MTU, cfg.PadProfile, len(users.Users))
	log.Printf("server public key: %s", pubB64(priv.PublicKey()))

	go s.tunToNet()
	go s.janitor()
	buf := make([]byte, maxPacket)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		pkt := append([]byte(nil), buf[:n]...)
		go s.handle(pkt, remote, priv)
	}
}

func (s *server) reloadUsers() {
	st, err := os.Stat(s.cfg.UsersFile)
	if err != nil || !st.ModTime().After(s.usersMT) {
		return
	}
	users, err := loadUsers(s.cfg.UsersFile)
	if err != nil {
		log.Printf("reload users: %v", err)
		return
	}
	s.mu.Lock()
	s.users = users
	s.usersMT = st.ModTime()
	// Drop sessions of removed/disabled users.
	for id, sess := range s.byID {
		if sess.user == nil || s.users.byPub(sess.user.PublicKey) == nil {
			delete(s.byID, id)
			delete(s.byIP, sess.peerIP)
		}
	}
	s.mu.Unlock()
	log.Printf("users reloaded: %d", len(users.Users))
}

func (s *server) handle(pkt []byte, remote *net.UDPAddr, priv *ecdh.PrivateKey) {
	// Data packets start with a known session id; anything else is
	// treated as a handshake attempt and dropped silently on failure.
	if len(pkt) >= headerLen {
		var id [sessionIDLen]byte
		copy(id[:], pkt[:sessionIDLen])
		s.mu.Lock()
		sess := s.byID[id]
		s.mu.Unlock()
		if sess != nil {
			typ, payload, err := sess.open(pkt)
			if err != nil {
				return
			}
			// Roaming: endpoint follows authenticated packets.
			sess.mu.Lock()
			sess.endpoint = remote
			sess.mu.Unlock()
			switch typ {
			case pktData:
				if srcIP(payload) != sess.peerIP {
					return // anti-spoof: source must be the assigned IP
				}
				if _, err := s.tun.Write(payload); err != nil {
					log.Printf("tun write: %v", err)
				}
			case pktKeepalive:
				// reply so the client knows the path is alive
				_, _ = s.conn.WriteToUDP(sess.seal(pktKeepalive, nil, s.cfg.PadProfile), remote)
			case pktClose:
				s.mu.Lock()
				delete(s.byID, sess.id)
				if s.byIP[sess.peerIP] == sess {
					delete(s.byIP, sess.peerIP)
				}
				s.mu.Unlock()
			}
			return
		}
	}
	s.reloadUsers()
	s.mu.Lock()
	users := s.users
	s.mu.Unlock()
	sess, msg2, err := acceptMsg1(pkt, priv, users, s.seenEph)
	if err != nil {
		return // silent drop: no fingerprint for probers
	}
	sess.endpoint = remote
	s.mu.Lock()
	if old := s.byIP[sess.peerIP]; old != nil {
		delete(s.byID, old.id)
	}
	s.byID[sess.id] = sess
	s.byIP[sess.peerIP] = sess
	s.mu.Unlock()
	log.Printf("session up: user=%s ip=%s from=%s", sess.user.Name, sess.peerIP, remote)
	_, _ = s.conn.WriteToUDP(msg2, remote)
}

func (s *server) tunToNet() {
	buf := make([]byte, maxPacket)
	for {
		n, err := s.tun.Read(buf)
		if err != nil {
			log.Printf("tun read: %v", err)
			return
		}
		pkt := buf[:n]
		dst := dstIP(pkt)
		if dst == "" {
			continue
		}
		s.mu.Lock()
		sess := s.byIP[dst]
		s.mu.Unlock()
		if sess == nil {
			continue
		}
		sess.mu.Lock()
		endpoint := sess.endpoint
		sess.mu.Unlock()
		if endpoint == nil {
			continue
		}
		_, _ = s.conn.WriteToUDP(sess.seal(pktData, append([]byte(nil), pkt...), s.cfg.PadProfile), endpoint)
	}
}

func (s *server) janitor() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for range t.C {
		s.reloadUsers()
		now := time.Now()
		s.mu.Lock()
		for id, sess := range s.byID {
			sess.mu.Lock()
			idle := now.Sub(sess.lastSeen)
			sess.mu.Unlock()
			if idle > 3*time.Minute {
				delete(s.byID, id)
				if s.byIP[sess.peerIP] == sess {
					delete(s.byIP, sess.peerIP)
				}
				log.Printf("session expired: user=%s ip=%s", sess.user.Name, sess.peerIP)
			}
		}
		for k, ts := range s.seenEph {
			if now.Sub(ts) > 10*time.Minute {
				delete(s.seenEph, k)
			}
		}
		s.mu.Unlock()
	}
}

func srcIP(pkt []byte) string {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return ""
	}
	return net.IPv4(pkt[12], pkt[13], pkt[14], pkt[15]).String()
}

func dstIP(pkt []byte) string {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return ""
	}
	return net.IPv4(pkt[16], pkt[17], pkt[18], pkt[19]).String()
}

