// Live2Motion Desktop Receiver saves files sent by the Live2Motion app over
// the local network into a folder on this computer.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const (
	version     = "0.1.0"
	defaultPort = 8787
)

type config struct {
	Dir          string  `json:"dir"`
	Port         int     `json:"port"`
	Name         string  `json:"name"`
	Token        string  `json:"token"`
	AuthDisabled bool    `json:"auth_disabled"`
	MinFreeGB    float64 `json:"min_free_gb"`
	HostID       string  `json:"host_id"`
}

func configPath() string {
	base, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(base, "Live2MotionReceiver", "config.json")
}

func loadConfig() config {
	var c config
	if p := configPath(); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			_ = json.Unmarshal(data, &c)
		}
	}
	return c
}

func saveConfig(c config) {
	p := configPath()
	if p == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	if data, err := json.MarshalIndent(c, "", "  "); err == nil {
		_ = os.WriteFile(p, data, 0o600)
	}
}

func newAccessCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		fatal("Could not generate an access code: %v", err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

func newHostID() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		fatal("Could not generate a host name: %v", err)
	}
	return hex.EncodeToString(b)
}

func defaultName() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "Computer"
	}
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	return h
}

func defaultDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "Live2Motion"
	}
	return filepath.Join(home, "Pictures", "Live2Motion")
}

func logf(format string, args ...any) {
	fmt.Printf(time.Now().Format("15:04:05")+"  "+format+"\n", args...)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "\nError: "+format+"\n", args...)
	if runtime.GOOS == "windows" {
		// Keep the window open when the program was started by double-clicking.
		fmt.Fprint(os.Stderr, "\nPress Enter to close.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	}
	os.Exit(1)
}

func main() {
	cfg := loadConfig()

	dir := flag.String("dir", "", "folder to save received files in (default: Pictures/Live2Motion)")
	port := flag.Int("port", 0, fmt.Sprintf("TCP port to listen on (default: %d)", defaultPort))
	name := flag.String("name", "", "name shown in the app (default: this computer's name)")
	token := flag.String("token", "", "use this access code instead of the generated one")
	newToken := flag.Bool("new-token", false, "generate a new access code")
	noToken := flag.Bool("no-token", false, "do not require an access code")
	minFree := flag.Float64("min-free-gb", 0, "refuse uploads that would leave less free space than this (default: 2)")
	noDiscovery := flag.Bool("no-discovery", false, "do not advertise this receiver on the network")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Live2Motion Desktop Receiver %s\n\nOptions (all are remembered for the next start):\n", version)
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "dir":
			cfg.Dir = *dir
		case "port":
			cfg.Port = *port
		case "name":
			cfg.Name = *name
		case "token":
			cfg.Token, cfg.AuthDisabled = *token, *token == ""
		case "new-token":
			if *newToken {
				cfg.Token, cfg.AuthDisabled = "", false
			}
		case "no-token":
			cfg.AuthDisabled = *noToken
		case "min-free-gb":
			cfg.MinFreeGB = *minFree
		}
	})

	if cfg.Dir == "" {
		cfg.Dir = defaultDir()
	}
	if abs, err := filepath.Abs(cfg.Dir); err == nil {
		cfg.Dir = abs
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = defaultPort
	}
	if cfg.Name == "" {
		cfg.Name = defaultName()
	}
	if cfg.MinFreeGB <= 0 {
		cfg.MinFreeGB = 2
	}
	if cfg.HostID == "" {
		cfg.HostID = newHostID()
	}
	if cfg.AuthDisabled {
		cfg.Token = ""
	} else if cfg.Token == "" {
		cfg.Token = newAccessCode()
	}

	if err := os.MkdirAll(cfg.Dir, 0o755); err != nil {
		fatal("Could not create the folder %s: %v", cfg.Dir, err)
	}
	if _, err := freeBytes(cfg.Dir); err != nil {
		fatal("Could not read the free space of %s: %v", cfg.Dir, err)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.Port))
	portNote := ""
	if err != nil {
		wanted := cfg.Port
		ln, err = net.Listen("tcp", ":0")
		if err != nil {
			fatal("Could not open a network port: %v", err)
		}
		portNote = fmt.Sprintf("  (port %d is in use by another program)", wanted)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	saveConfig(cfg)

	srv := newServer(cfg.Dir, cfg.Name, cfg.Token, cfg.MinFreeGB, logf)
	srv.port = actualPort
	httpServer := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	var responder *mdnsResponder
	if !*noDiscovery {
		responder = newMDNSResponder(cfg.Name, "live2motion-"+cfg.HostID, actualPort, logf)
		responder.Start()
	}

	printBanner(cfg, actualPort, portNote, responder != nil)

	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.Serve(ln) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sig:
	case err := <-serveErr:
		if !errors.Is(err, http.ErrServerClosed) {
			if responder != nil {
				responder.Close()
			}
			fatal("The receiver stopped: %v", err)
		}
	}

	fmt.Println("\nStopping.")
	if responder != nil {
		responder.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
}

func printBanner(cfg config, port int, portNote string, discovery bool) {
	var addrs []string
	for _, a := range lanAddrs() {
		addrs = append(addrs, a.ip.String())
	}
	addr := strings.Join(addrs, ", ")
	if addr == "" {
		addr = "no network connection found"
	}
	code := cfg.Token
	if code == "" {
		code = "off (any device on this network can send files)"
	}

	fmt.Printf("Live2Motion Desktop Receiver %s\n\n", version)
	fmt.Printf("  Name          %s\n", cfg.Name)
	fmt.Printf("  Address       %s\n", addr)
	fmt.Printf("  Port          %d%s\n", port, portNote)
	fmt.Printf("  Access code   %s\n", code)
	fmt.Printf("  Saving to     %s\n\n", cfg.Dir)
	if discovery {
		fmt.Println("In the Live2Motion app, choose this computer from the list of receivers,")
		fmt.Println("or type in the address and port above. Then enter the access code.")
	} else {
		fmt.Println("In the Live2Motion app, type in the address, port and access code above.")
	}
	fmt.Printf("Status page on this computer: http://127.0.0.1:%d/\n", port)
	fmt.Println("Files are sent over your local network without encryption. Use a network you trust.")
	fmt.Println("Leave this window open while sending. Press Ctrl+C to stop.")
	fmt.Println()
}
