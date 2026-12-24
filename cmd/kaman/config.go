package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const version = "0.2.0"

type ServerConfig struct {
	Listen     string `json:"listen"`      // e.g. ":443"
	PrivateKey string `json:"private_key"` // base64 X25519
	TunnelCIDR string `json:"tunnel_cidr"` // e.g. "10.77.0.1/24"
	MTU        int    `json:"mtu"`
	PadProfile string `json:"pad_profile"` // off | light | full
	UsersFile  string `json:"users_file"`
	PublicHost string `json:"public_host,omitempty"` // remembered for client links
}

type User struct {
	Name      string    `json:"name"`
	PublicKey string    `json:"public_key"`
	PrivateKey string   `json:"private_key,omitempty"` // kept for link re-issue on test setups
	IP        string    `json:"ip"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

type usersFile struct {
	Users []*User `json:"users"`
}

func loadServerConfig(path string) (*ServerConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg ServerConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.Listen == "" {
		cfg.Listen = ":443"
	}
	if cfg.TunnelCIDR == "" {
		cfg.TunnelCIDR = "10.77.0.1/24"
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	if cfg.PadProfile == "" {
		cfg.PadProfile = "light"
	}
	if cfg.UsersFile == "" {
		cfg.UsersFile = filepath.Join(filepath.Dir(path), "users.json")
	}
	return &cfg, nil
}

func saveJSON(path string, v any, perm os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadUsers(path string) (*usersFile, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return &usersFile{}, nil
	}
	if err != nil {
		return nil, err
	}
	var uf usersFile
	if err := json.Unmarshal(raw, &uf); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &uf, nil
}

func (uf *usersFile) byPub(pub string) *User {
	for _, u := range uf.Users {
		if u.Enabled && u.PublicKey == pub {
			return u
		}
	}
	return nil
}

func (uf *usersFile) byName(name string) *User {
	for _, u := range uf.Users {
		if u.Name == name {
			return u
		}
	}
	return nil
}

// nextIP allocates the next free host address inside the tunnel /24.
func (uf *usersFile) nextIP(cidr string) (string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", err
	}
	base := ip.Mask(ipnet.Mask).To4()
	if base == nil {
		return "", fmt.Errorf("only IPv4 tunnel networks are supported in v%s", version)
	}
	used := map[string]bool{ip.String(): true}
	for _, u := range uf.Users {
		used[u.IP] = true
	}
	for host := 2; host < 255; host++ {
		candidate := net.IPv4(base[0], base[1], base[2], byte(host)).String()
		if !used[candidate] {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("tunnel network %s is full", cidr)
}

// ClientLink is the payload of a kaman:// link.
type ClientLink struct {
	V         int    `json:"v"`
	Name      string `json:"name"`
	Server    string `json:"server"` // host or IP
	Port      int    `json:"port"`
	ServerKey string `json:"server_key"`
	PrivateKey string `json:"private_key"`
	IP        string `json:"ip"`
	DNS       string `json:"dns,omitempty"`
	MTU       int    `json:"mtu,omitempty"`
	Pad       string `json:"pad,omitempty"`
}

func (l *ClientLink) encode() string {
	raw, _ := json.Marshal(l)
	return "kaman://" + base64.RawURLEncoding.EncodeToString(raw)
}

func decodeLink(s string) (*ClientLink, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "kaman://") {
		return nil, fmt.Errorf("link must start with kaman://")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "kaman://"))
	if err != nil {
		return nil, fmt.Errorf("bad link encoding: %w", err)
	}
	var l ClientLink
	if err := json.Unmarshal(raw, &l); err != nil {
		return nil, fmt.Errorf("bad link payload: %w", err)
	}
	if l.V != 1 || l.Server == "" || l.Port == 0 || l.ServerKey == "" || l.PrivateKey == "" || l.IP == "" {
		return nil, fmt.Errorf("link is missing required fields")
	}
	if l.MTU == 0 {
		l.MTU = 1280
	}
	if l.Pad == "" {
		l.Pad = "light"
	}
	if l.DNS == "" {
		l.DNS = "1.1.1.1"
	}
	return &l, nil
}
