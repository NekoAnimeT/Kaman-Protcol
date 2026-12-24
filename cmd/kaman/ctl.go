package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const defaultConfigDir = "/etc/kaman"

func configPaths(dir string) (serverPath, usersPath string) {
	return filepath.Join(dir, "server.json"), filepath.Join(dir, "users.json")
}

// ctlInit creates server config + first user if they do not exist.
// It is idempotent: existing keys and users are preserved (update-safe).
func ctlInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dir := fs.String("dir", defaultConfigDir, "config directory")
	port := fs.Int("port", 443, "UDP listen port")
	host := fs.String("host", "", "public host/IP for client links (auto-detected if empty)")
	user := fs.String("user", "amir", "first user name")
	pad := fs.String("pad", "light", "padding profile: off|light|full")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	serverPath, usersPath := configPaths(*dir)
	var cfg *ServerConfig
	if existing, err := loadServerConfig(serverPath); err == nil {
		cfg = existing
		fmt.Println("existing server config kept:", serverPath)
	} else {
		priv, err := genKey()
		if err != nil {
			return err
		}
		cfg = &ServerConfig{
			Listen:     ":" + strconv.Itoa(*port),
			PrivateKey: privB64(priv),
			TunnelCIDR: "10.77.0.1/24",
			MTU:        1280,
			PadProfile: *pad,
			UsersFile:  usersPath,
			PublicHost: *host,
		}
		if err := saveJSON(serverPath, cfg, 0o600); err != nil {
			return err
		}
		fmt.Println("server config created:", serverPath)
	}
	if *host != "" && cfg.PublicHost != *host {
		cfg.PublicHost = *host
		_ = saveJSON(serverPath, cfg, 0o600)
	}
	users, err := loadUsers(usersPath)
	if err != nil {
		return err
	}
	if users.byName(*user) == nil {
		if err := addUser(cfg, users, usersPath, *user); err != nil {
			return err
		}
	}
	return printLink(cfg, users, *user, *host)
}

func addUser(cfg *ServerConfig, users *usersFile, usersPath, name string) error {
	if users.byName(name) != nil {
		return fmt.Errorf("user %q already exists", name)
	}
	priv, err := genKey()
	if err != nil {
		return err
	}
	ip, err := users.nextIP(cfg.TunnelCIDR)
	if err != nil {
		return err
	}
	users.Users = append(users.Users, &User{
		Name: name, PublicKey: pubB64(priv.PublicKey()), PrivateKey: privB64(priv),
		IP: ip, Enabled: true, CreatedAt: time.Now().UTC(),
	})
	if err := saveJSON(usersPath, users, 0o600); err != nil {
		return err
	}
	fmt.Printf("user %s created, tunnel ip %s\n", name, ip)
	return nil
}

func serverPort(cfg *ServerConfig) int {
	_, portStr, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return 443
	}
	p, _ := strconv.Atoi(portStr)
	if p == 0 {
		return 443
	}
	return p
}

func publicHost() string {
	// Best-effort: first non-private IPv4 of the host.
	ifaces, err := net.Interfaces()
	if err != nil {
		return "YOUR_SERVER_IP"
	}
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP.To4()
			if ip != nil && !ip.IsPrivate() && !ip.IsLoopback() {
				return ip.String()
			}
		}
	}
	return "YOUR_SERVER_IP"
}

func printLink(cfg *ServerConfig, users *usersFile, name, host string) error {
	u := users.byName(name)
	if u == nil {
		return fmt.Errorf("user %q not found", name)
	}
	if u.PrivateKey == "" {
		return fmt.Errorf("user %q has no stored private key; recreate the user to get a link", name)
	}
	serverPriv, err := parsePriv(cfg.PrivateKey)
	if err != nil {
		return err
	}
	if host == "" {
		host = cfg.PublicHost
	}
	if host == "" {
		host = publicHost()
	}
	link := &ClientLink{
		V: 1, Name: name, Server: host, Port: serverPort(cfg),
		ServerKey: pubB64(serverPriv.PublicKey()), PrivateKey: u.PrivateKey,
		IP: u.IP, DNS: "1.1.1.1", MTU: cfg.MTU, Pad: cfg.PadProfile,
	}
	fmt.Printf("\nKaman link for %s (keep it secret, it contains the private key):\n%s\n\n", name, link.encode())
	printQR(link.encode())
	fmt.Printf("Linux test client:\n  sudo kaman client --link '%s' --full-tunnel\n", link.encode())
	return nil
}

func ctlUser(args []string) error {
	fs := flag.NewFlagSet("user", flag.ContinueOnError)
	dir := fs.String("dir", defaultConfigDir, "config directory")
	host := fs.String("host", "", "public host/IP for client links")
	// Allow flags after the subcommand name by parsing twice.
	rest := args
	var positional []string
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		rest = fs.Args()
		if len(rest) > 0 {
			positional = append(positional, rest[0])
			rest = rest[1:]
		}
	}
	if len(positional) == 0 {
		return fmt.Errorf("usage: kamanctl user add|list|remove|link [name]")
	}
	serverPath, usersPath := configPaths(*dir)
	cfg, err := loadServerConfig(serverPath)
	if err != nil {
		return fmt.Errorf("load config (run install first): %w", err)
	}
	users, err := loadUsers(usersPath)
	if err != nil {
		return err
	}
	switch positional[0] {
	case "add":
		if len(positional) < 2 {
			return fmt.Errorf("usage: kamanctl user add <name>")
		}
		if err := addUser(cfg, users, usersPath, positional[1]); err != nil {
			return err
		}
		return printLink(cfg, users, positional[1], *host)
	case "list":
		if len(users.Users) == 0 {
			fmt.Println("no users")
			return nil
		}
		for _, u := range users.Users {
			state := "enabled"
			if !u.Enabled {
				state = "disabled"
			}
			fmt.Printf("%-20s %-12s %-9s %s\n", u.Name, u.IP, state, u.CreatedAt.Format("2006-01-02"))
		}
		return nil
	case "remove":
		if len(positional) < 2 {
			return fmt.Errorf("usage: kamanctl user remove <name>")
		}
		var kept []*User
		found := false
		for _, u := range users.Users {
			if u.Name == positional[1] {
				found = true
				continue
			}
			kept = append(kept, u)
		}
		if !found {
			return fmt.Errorf("user %q not found", positional[1])
		}
		users.Users = kept
		if err := saveJSON(usersPath, users, 0o600); err != nil {
			return err
		}
		fmt.Println("user removed (active session is dropped on next reload):", positional[1])
		return nil
	case "link":
		if len(positional) < 2 {
			return fmt.Errorf("usage: kamanctl user link <name> [--host IP]")
		}
		return printLink(cfg, users, positional[1], *host)
	default:
		return fmt.Errorf("unknown user command %q", positional[0])
	}
}

func ctlStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dir := fs.String("dir", defaultConfigDir, "config directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	serverPath, usersPath := configPaths(*dir)
	cfg, err := loadServerConfig(serverPath)
	if err != nil {
		return fmt.Errorf("not installed (%s missing)", serverPath)
	}
	users, _ := loadUsers(usersPath)
	priv, _ := parsePriv(cfg.PrivateKey)
	fmt.Printf("kaman %s\n", version)
	fmt.Printf("listen:      %s/udp\n", cfg.Listen)
	fmt.Printf("tunnel:      %s mtu %d pad %s\n", cfg.TunnelCIDR, cfg.MTU, cfg.PadProfile)
	if priv != nil {
		fmt.Printf("server key:  %s\n", pubB64(priv.PublicKey()))
	}
	fmt.Printf("users:       %d\n", len(users.Users))
	fmt.Println("service:     systemctl status kaman")
	fmt.Println("logs:        journalctl -u kaman -f")
	if strings.TrimSpace(os.Getenv("KAMANCTL")) != "" {
		// wrapper adds live systemctl state
	}
	return nil
}
