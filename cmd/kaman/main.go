package main

import (
	"flag"
	"fmt"
	"log"
	"os"
)

func usage() {
	fmt.Fprintf(os.Stderr, `Kaman %s — open-source stealth tunnel protocol (experimental)

Usage:
  kaman                     open the server panel menu
  kaman server --config /etc/kaman/server.json
  kaman client --link 'kaman://...' [--full-tunnel]
  kaman keygen
  kaman ctl init [--port 443] [--host IP] [--user amir]
  kaman ctl user add|list|remove|link [name] [--host IP]
  kaman ctl status
  kaman version

On the server, use kamanctl (installed wrapper):
  kamanctl status | logs | restart | update | uninstall
  kamanctl user add <name> | list | remove <name> | link <name>
`, version)
}

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) < 2 {
		// `kaman` with no arguments opens the server panel menu.
		if err := runMenu(nil); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	var err error
	switch os.Args[1] {
	case "menu":
		err = runMenu(os.Args[2:])
	case "server":
		fs := flag.NewFlagSet("server", flag.ContinueOnError)
		config := fs.String("config", "/etc/kaman/server.json", "server config path")
		if err = fs.Parse(os.Args[2:]); err == nil {
			err = runServer(*config)
		}
	case "client":
		fs := flag.NewFlagSet("client", flag.ContinueOnError)
		link := fs.String("link", "", "kaman:// link")
		full := fs.Bool("full-tunnel", false, "route all traffic through the tunnel")
		if err = fs.Parse(os.Args[2:]); err == nil {
			if *link == "" {
				err = fmt.Errorf("--link is required")
			} else {
				err = runClient(*link, *full)
			}
		}
	case "keygen":
		var priv interface{ Bytes() []byte }
		k, kerr := genKey()
		if kerr != nil {
			err = kerr
			break
		}
		priv = k
		fmt.Println("private:", privB64(k))
		fmt.Println("public: ", pubB64(k.PublicKey()))
		_ = priv
	case "ctl":
		if len(os.Args) < 3 {
			usage()
			os.Exit(2)
		}
		switch os.Args[2] {
		case "init":
			err = ctlInit(os.Args[3:])
		case "user":
			err = ctlUser(os.Args[3:])
		case "status":
			err = ctlStatus(os.Args[3:])
		default:
			usage()
			os.Exit(2)
		}
	case "version", "--version", "-v":
		fmt.Println("kaman", version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
