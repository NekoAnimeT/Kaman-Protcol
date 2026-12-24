package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type client struct {
	link *ClientLink
	conn *net.UDPConn
	tun  *tunDevice
	mu   sync.Mutex
	sess *session
}

func runClient(linkStr string, fullTunnel bool) error {
	link, err := decodeLink(linkStr)
	if err != nil {
		return err
	}
	serverAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(link.Server, fmt.Sprint(link.Port)))
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, serverAddr)
	if err != nil {
		return err
	}
	tun, err := openTUN("kaman0")
	if err != nil {
		return err
	}
	if err := configureTUN(tun.name, link.IP+"/24", link.MTU); err != nil {
		return err
	}
	c := &client{link: link, conn: conn, tun: tun}
	if err := c.handshake(); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	log.Printf("kaman %s connected: %s -> %s:%d, tunnel ip %s, dns %s",
		version, link.Name, link.Server, link.Port, link.IP, link.DNS)

	var cleanup func()
	if fullTunnel {
		serverIP := serverAddr.IP.String()
		cleanup, err = setupFullTunnel(tun.name, serverIP)
		if err != nil {
			return fmt.Errorf("full tunnel routes: %w", err)
		}
		log.Printf("full tunnel on (server %s kept via original gateway); set DNS to %s if needed", serverIP, link.DNS)
	}

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		c.mu.Lock()
		sess := c.sess
		c.mu.Unlock()
		if sess != nil {
			_, _ = conn.Write(sess.seal(pktClose, nil, link.Pad))
		}
		if cleanup != nil {
			cleanup()
		}
		os.Exit(0)
	}()

	go c.netToTun()
	go c.keepaliveLoop()
	go c.rehandshakeLoop()

	buf := make([]byte, maxPacket)
	for {
		n, err := tun.Read(buf)
		if err != nil {
			return fmt.Errorf("tun read: %w", err)
		}
		c.mu.Lock()
		sess := c.sess
		c.mu.Unlock()
		if sess == nil {
			continue
		}
		if _, err := conn.Write(sess.seal(pktData, append([]byte(nil), buf[:n]...), link.Pad)); err != nil {
			log.Printf("send: %v", err)
		}
	}
}

func (c *client) handshake() error {
	priv, err := parsePriv(c.link.PrivateKey)
	if err != nil {
		return err
	}
	serverPub, err := parsePub(c.link.ServerKey)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		msg1, hs, err := buildMsg1(priv, serverPub)
		if err != nil {
			return err
		}
		if _, err := c.conn.Write(msg1); err != nil {
			lastErr = err
			continue
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 2048)
		for {
			n, err := c.conn.Read(buf)
			if err != nil {
				lastErr = err
				break
			}
			sess, ip, err := finishMsg2(buf[:n], hs)
			if err != nil {
				continue // not our msg2 (stale data packet); keep waiting
			}
			if ip != c.link.IP {
				log.Printf("server assigned ip %s (link says %s)", ip, c.link.IP)
			}
			_ = c.conn.SetReadDeadline(time.Time{})
			c.mu.Lock()
			c.sess = sess
			c.mu.Unlock()
			return nil
		}
	}
	_ = c.conn.SetReadDeadline(time.Time{})
	return fmt.Errorf("no answer from server after retries: %v", lastErr)
}

func (c *client) netToTun() {
	buf := make([]byte, maxPacket)
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		c.mu.Lock()
		sess := c.sess
		c.mu.Unlock()
		if sess == nil || len(pkt) < sessionIDLen {
			continue
		}
		typ, payload, err := sess.open(pkt)
		if err != nil {
			continue
		}
		if typ == pktData {
			if _, err := c.tun.Write(payload); err != nil {
				log.Printf("tun write: %v", err)
			}
		}
	}
}

func (c *client) keepaliveLoop() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for range t.C {
		c.mu.Lock()
		sess := c.sess
		c.mu.Unlock()
		if sess != nil {
			_, _ = c.conn.Write(sess.seal(pktKeepalive, nil, c.link.Pad))
		}
	}
}

// rehandshakeLoop rotates session keys every 8 minutes. The new
// session replaces the old one without touching the TUN device.
func (c *client) rehandshakeLoop() {
	t := time.NewTicker(8 * time.Minute)
	defer t.Stop()
	for range t.C {
		// Pause netToTun reads briefly by using a short deadline race:
		// handshake() reads msg2 itself; data packets arriving meanwhile
		// are skipped by finishMsg2 and recovered by TCP/QUIC above us.
		if err := c.handshake(); err != nil {
			log.Printf("re-handshake failed (keeping old session): %v", err)
		} else {
			log.Printf("session keys rotated")
		}
	}
}
