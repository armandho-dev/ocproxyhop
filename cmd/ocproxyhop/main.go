package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"ocproxyhop/internal/config"
	"ocproxyhop/internal/discovery"
	"ocproxyhop/internal/proxy"
	"ocproxyhop/internal/router"
	"ocproxyhop/internal/supervisor"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix("[ocproxyhop] ")

	mode := "supervisor"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	cfg := config.Load()

	switch mode {
	case "supervisor":
		os.Exit(supervisor.Run(context.Background(), cfg))
	case "front":
		upstreams, egressState := proxyPaths(cfg)
		store := proxy.NewStore(upstreams, egressState, proxy.FallbackFromEnv())
		front := proxy.NewFront(proxy.FrontConfig{
			ListenHost:    cfg.FrontHost,
			ListenPort:    cfg.FrontPort,
			AuthUser:      cfg.ProxyUser,
			AuthPass:      cfg.ProxyPass,
			UpstreamsPath: upstreams,
			StatePath:     egressState,
			GraceWindow:   cfg.FrontGrace,
		}, store)
		if err := front.Run(context.Background()); err != nil {
			log.Printf("[front] fatal: %v", err)
			os.Exit(1)
		}
	case "autosetup":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		code, st := router.RunAutosetup(ctx, cfg)
		// stdout may end up in `docker logs` or CI output; keep the
		// generated proxy password out of it.
		st.ProxyURL = router.RedactURL(st.ProxyURL)
		for i := range st.ProxyCandidates {
			st.ProxyCandidates[i] = router.RedactURL(st.ProxyCandidates[i])
		}
		data, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(data))
		os.Exit(code)
	case "discover":
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		info := discovery.Discover(ctx, cfg)
		data, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(data))
	case "healthcheck":
		os.Exit(healthcheck(cfg))
	case "version":
		fmt.Println("ocproxyhop-go 1")
	default:
		fmt.Fprintf(os.Stderr, "usage: %s [supervisor|front|autosetup|discover|healthcheck|version]\n", os.Args[0])
		os.Exit(2)
	}
}

func proxyPaths(cfg config.Config) (string, string) {
	dir := os.Getenv("WARP_STATE_DIR")
	if dir == "" {
		dir = filepath.Join(cfg.StateDir, "warp")
	}
	upstreams := os.Getenv("UPSTREAMS_FILE")
	if upstreams == "" {
		upstreams = filepath.Join(dir, "upstreams.json")
	}
	egressState := os.Getenv("EGRESS_STATE_FILE")
	if egressState == "" {
		egressState = filepath.Join(dir, "egress-state.json")
	}
	return upstreams, egressState
}

func healthcheck(cfg config.Config) int {
	var hb struct {
		TS int64 `json:"ts"`
	}
	if err := readJSON(cfg.HeartbeatFile, &hb); err != nil {
		fmt.Printf("heartbeat unavailable: %v\n", err)
		return 1
	}
	age := time.Since(time.Unix(hb.TS, 0))
	if age > 30*time.Second {
		fmt.Printf("heartbeat stale (%.0fs)\n", age.Seconds())
		return 1
	}
	url := "http://" + cfg.ControlDialHost() + ":" + strconv.Itoa(cfg.ControlPort) + "/healthz"
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Printf("control healthz: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Printf("control healthz http=%d\n", resp.StatusCode)
		return 1
	}
	fmt.Println("ok")
	return 0
}

func readJSON(path string, value any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}
