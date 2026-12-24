package main

// Interactive server panel menu, x-ui style: type `kaman` on the server.
// English on purpose: Persian RTL renders badly in most SSH terminals.

import (
	"bufio"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
)

type menuCtx struct {
	dir        string
	serverPath string
	usersPath  string
	in         *bufio.Reader
}

func runMenu(args []string) error {
	fs := flag.NewFlagSet("menu", flag.ContinueOnError)
	dir := fs.String("dir", defaultConfigDir, "config directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	serverPath, usersPath := configPaths(*dir)
	if _, err := os.Stat(serverPath); err != nil {
		fmt.Println("Kaman is not installed yet (no", serverPath+")")
		fmt.Println("Install it first:  sudo ./install.sh")
		return nil
	}
	m := &menuCtx{dir: *dir, serverPath: serverPath, usersPath: usersPath, in: bufio.NewReader(os.Stdin)}
	for {
		cfg, err := loadServerConfig(serverPath)
		if err != nil {
			return err
		}
		users, _ := loadUsers(usersPath)
		m.header(cfg, users)
		choice := m.prompt("Select an option [0-11]: ")
		fmt.Println()
		switch strings.TrimSpace(choice) {
		case "1":
			_ = ctlStatus([]string{"--dir", *dir})
			fmt.Println("service state:", serviceState())
			runPassthrough("ss", "-lunp")
		case "2":
			name := strings.TrimSpace(m.prompt("New user name: "))
			if name != "" {
				if err := addUser(cfg, users, usersPath, name); err != nil {
					fmt.Println("error:", err)
				} else {
					_ = printLink(cfg, users, name, "")
				}
			}
		case "3":
			_ = ctlUser([]string{"list", "--dir", *dir})
		case "4":
			_ = ctlUser([]string{"list", "--dir", *dir})
			name := strings.TrimSpace(m.prompt("User name for link: "))
			if name != "" {
				host := strings.TrimSpace(m.prompt("Public host/IP [Enter = auto]: "))
				if err := printLink(cfg, users, name, host); err != nil {
					fmt.Println("error:", err)
				}
			}
		case "5":
			_ = ctlUser([]string{"list", "--dir", *dir})
			name := strings.TrimSpace(m.prompt("User name to remove: "))
			if name != "" && m.confirm("Remove user "+name+"?") {
				if err := ctlUser([]string{"remove", name, "--dir", *dir}); err != nil {
					fmt.Println("error:", err)
				}
			}
		case "6":
			fmt.Println("Live logs (Ctrl+C to return to menu)...")
			runPassthrough("journalctl", "-u", "kaman", "-f", "-n", "50")
		case "7":
			runPassthrough("systemctl", "restart", "kaman")
			fmt.Println("service state:", serviceState())
		case "8":
			m.changePort(cfg)
		case "9":
			m.backup()
		case "10":
			path := strings.TrimSpace(m.prompt("Path to new release tarball or directory: "))
			if path != "" {
				runPassthrough("/usr/local/bin/kamanctl", "update", path)
			}
		case "11":
			if m.confirm("Uninstall Kaman from this server?") {
				purge := m.confirm("Also delete config, keys and users (--purge)?")
				args := []string{}
				if purge {
					args = append(args, "--purge")
				}
				args = append(args, "--yes")
				runPassthrough("/usr/local/lib/kaman/uninstall.sh", args...)
				return nil
			}
		case "0", "q", "exit":
			fmt.Println("Bye.")
			return nil
		default:
			fmt.Println("Unknown option.")
		}
		m.prompt("\nPress Enter to return to menu...")
	}
}

func (m *menuCtx) header(cfg *ServerConfig, users *usersFile) {
	fmt.Print("\033[H\033[2J") // clear screen
	state := serviceState()
	dot := "●"
	fmt.Println("╔══════════════════════════════════════════════╗")
	fmt.Printf("║  KAMAN %-8s  stealth tunnel protocol    ║\n", "v"+version)
	fmt.Println("╠══════════════════════════════════════════════╣")
	fmt.Printf("║  %s Service : %-31s ║\n", dot, state)
	fmt.Printf("║    Listen  : %-31s ║\n", fmt.Sprintf("UDP %d", serverPort(cfg)))
	fmt.Printf("║    Tunnel  : %-31s ║\n", cfg.TunnelCIDR)
	fmt.Printf("║    Users   : %-31d ║\n", len(users.Users))
	fmt.Printf("║    Padding : %-31s ║\n", cfg.PadProfile)
	fmt.Println("╚══════════════════════════════════════════════╝")
	fmt.Println()
	fmt.Println("  1. Status details")
	fmt.Println("  2. Add user")
	fmt.Println("  3. List users")
	fmt.Println("  4. Show user link + QR")
	fmt.Println("  5. Remove user")
	fmt.Println("  6. Live logs")
	fmt.Println("  7. Restart service")
	fmt.Println("  8. Change port (with suggestions)")
	fmt.Println("  9. Backup config")
	fmt.Println(" 10. Update from release tarball")
	fmt.Println(" 11. Uninstall")
	fmt.Println("  0. Exit")
	fmt.Println()
}

func (m *menuCtx) prompt(label string) string {
	fmt.Print(label)
	line, err := m.in.ReadString('\n')
	if err != nil && line == "" {
		return "0"
	}
	return strings.TrimRight(line, "\r\n")
}

func (m *menuCtx) confirm(label string) bool {
	ans := strings.ToLower(strings.TrimSpace(m.prompt(label + " [y/N]: ")))
	return ans == "y" || ans == "yes"
}

func serviceState() string {
	out, err := exec.Command("systemctl", "is-active", "kaman").Output()
	state := strings.TrimSpace(string(out))
	if err != nil || state == "" {
		return "not running"
	}
	return state
}

func runPassthrough(name string, args ...string) {
	cmd := exec.Command(name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	_ = cmd.Run()
}

// udpPortFree reports whether a UDP port can be bound right now.
func udpPortFree(port int) bool {
	conn, err := net.ListenPacket("udp", ":"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

type portSuggestion struct {
	port   int
	reason string
}

// suggestPorts returns candidate ports in preference order with reasons.
func suggestPorts(current int) []portSuggestion {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	return []portSuggestion{
		{443, "best stealth, same port as HTTPS/QUIC"},
		{8443, "HTTPS-alternate, usually open"},
		{2053, "Cloudflare-friendly alternate"},
		{2083, "Cloudflare-friendly alternate"},
		{51820, "WireGuard-style high port"},
		{20000 + rng.Intn(40000), "random high port, hardest to guess"},
	}
}

func (m *menuCtx) changePort(cfg *ServerConfig) {
	current := serverPort(cfg)
	fmt.Printf("Current port: %d/udp\n\nSuggested ports:\n", current)
	suggestions := suggestPorts(current)
	for i, s := range suggestions {
		state := "free"
		if s.port == current {
			state = "current"
		} else if !udpPortFree(s.port) {
			state = "IN USE"
		}
		fmt.Printf("  %d. %-6d %-8s %s\n", i+1, s.port, state, s.reason)
	}
	fmt.Println()
	choice := strings.TrimSpace(m.prompt("Pick a suggestion number, or type any port [Enter = keep current]: "))
	if choice == "" {
		fmt.Println("Port unchanged.")
		return
	}
	n, err := strconv.Atoi(choice)
	if err != nil {
		fmt.Println("Not a number.")
		return
	}
	newPort := n
	if n >= 1 && n <= len(suggestions) {
		newPort = suggestions[n-1].port
	}
	if newPort < 1 || newPort > 65535 {
		fmt.Println("Port out of range.")
		return
	}
	if newPort == current {
		fmt.Println("Already on that port.")
		return
	}
	if !udpPortFree(newPort) && !m.confirm(fmt.Sprintf("Port %d/udp looks in use. Use it anyway?", newPort)) {
		return
	}
	oldListen := cfg.Listen
	cfg.Listen = ":" + strconv.Itoa(newPort)
	if err := saveJSON(m.serverPath, cfg, 0o600); err != nil {
		fmt.Println("error saving config:", err)
		return
	}
	// Open firewall if ufw is active.
	if out, _ := exec.Command("ufw", "status").Output(); strings.Contains(string(out), "Status: active") {
		_ = exec.Command("ufw", "allow", strconv.Itoa(newPort)+"/udp", "comment", "kaman").Run()
	}
	runPassthrough("systemctl", "restart", "kaman")
	time.Sleep(time.Second)
	if serviceState() != "active" {
		fmt.Println("Service did not come up on the new port, rolling back...")
		cfg.Listen = oldListen
		_ = saveJSON(m.serverPath, cfg, 0o600)
		runPassthrough("systemctl", "restart", "kaman")
		fmt.Println("Rolled back to port", current)
		return
	}
	fmt.Printf("Port changed: %d -> %d/udp. Old client links stop working;\n", current, newPort)
	fmt.Println("re-issue links from menu option 4.")
}

func (m *menuCtx) backup() {
	stamp := time.Now().Format("20060102-150405")
	dest := filepath.Join("/root", "kaman-backup-"+stamp+".tar.gz")
	parent := filepath.Dir(m.dir)
	base := filepath.Base(m.dir)
	cmd := exec.Command("tar", "-czf", dest, "-C", parent, base)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		// Fallback for non-root / odd dirs: backup next to config.
		dest = filepath.Join(parent, "kaman-backup-"+stamp+".tar.gz")
		cmd = exec.Command("tar", "-czf", dest, "-C", parent, base)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Println("backup failed:", err)
			return
		}
	}
	fmt.Println("Backup saved:", dest)
	fmt.Println("It contains server keys and users — keep it private.")
}

// printQR renders a terminal QR code for a client link.
func printQR(content string) {
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return
	}
	fmt.Println(qr.ToSmallString(false))
}
