package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const defaultMCPProbeTimeout = 4 * time.Second

type agyMCPConfig struct {
	MCPServers map[string]agyMCPServer `json:"mcpServers"`
}

type agyMCPServer struct {
	Command  string            `json:"command"`
	Args     []string          `json:"args"`
	Env      map[string]string `json:"env"`
	Disabled bool              `json:"disabled"`
}

// DiagnoseHangingMCP performs a read-only initialize + tools/list probe against each enabled
// stdio MCP server in ~/.gemini/config/mcp_config.json and returns the sorted names of any
// servers that hang past perServerTimeout. It never modifies any config file.
func DiagnoseHangingMCP(ctx context.Context, homeDir string, perServerTimeout time.Duration) []string {
	if homeDir == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return nil
		}
	}
	cfgPath := filepath.Join(homeDir, ".gemini", "config", "mcp_config.json")
	return diagnoseMCPConfigFile(ctx, cfgPath, perServerTimeout)
}

func diagnoseMCPConfigFile(ctx context.Context, configPath string, perServerTimeout time.Duration) []string {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil
	}
	var cfg agyMCPConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil
	}
	if perServerTimeout <= 0 {
		perServerTimeout = defaultMCPProbeTimeout
	}

	var mu sync.Mutex
	var hanging []string
	var wg sync.WaitGroup

	for name, srv := range cfg.MCPServers {
		if srv.Disabled || srv.Command == "" {
			continue
		}
		wg.Add(1)
		go func(n string, s agyMCPServer) {
			defer wg.Done()
			if probeMCPServerHangs(ctx, s, perServerTimeout) {
				mu.Lock()
				hanging = append(hanging, n)
				mu.Unlock()
			}
		}(name, srv)
	}
	wg.Wait()
	sort.Strings(hanging)
	return hanging
}

func probeMCPServerHangs(parentCtx context.Context, srv agyMCPServer, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, srv.Command, srv.Args...)
	if len(srv.Env) > 0 {
		env := os.Environ()
		for k, v := range srv.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return false
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return false
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return false
	}
	defer func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	lineCh := make(chan bool, 2)
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for sc.Scan() {
			select {
			case lineCh <- true:
			case <-ctx.Done():
				return
			}
		}
		select {
		case lineCh <- false:
		case <-ctx.Done():
		}
	}()

	initReq := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"shed-probe\",\"version\":\"1.0\"}}}\n"
	if _, err := stdin.Write([]byte(initReq)); err != nil {
		return false
	}
	select {
	case ok := <-lineCh:
		if !ok {
			// Process exited early — not hanging.
			return false
		}
	case <-ctx.Done():
		return parentCtx.Err() == nil
	}

	listReq := "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{}}\n"
	if _, err := stdin.Write([]byte(listReq)); err != nil {
		return false
	}
	select {
	case <-lineCh:
		// Either responded or exited cleanly — not hanging.
		return false
	case <-ctx.Done():
		return parentCtx.Err() == nil
	}
}
