package main

import (
	"encoding/base64"
	"io"
	"os/exec"
	"runtime"
	"sync"
	"time"
)

type ptyProc struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	mu    sync.Mutex
	dead  bool
}

type ptyManager struct {
	mu    sync.Mutex
	procs map[string]*ptyProc
}

func newPtyManager() *ptyManager { return &ptyManager{procs: map[string]*ptyProc{}} }

func (pm *ptyManager) attach(c *client, sid string, cols, rows int) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if _, ok := pm.procs[sid]; ok {
		return
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd.exe")
	} else {
		cmd = exec.Command("/bin/sh")
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return
	}
	p := &ptyProc{cmd: cmd, stdin: stdin}
	pm.procs[sid] = p
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				out := map[string]any{"pty_sid": sid, "output": string(buf[:n])}
				c.sendOutput(out)
			}
			if err != nil {
				break
			}
		}
		p.mu.Lock()
		p.dead = true
		p.mu.Unlock()
		_ = cmd.Wait()
	}()
}

func (pm *ptyManager) input(sid, b64 string) {
	pm.mu.Lock()
	p := pm.procs[sid]
	pm.mu.Unlock()
	if p == nil {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.dead {
		_, _ = p.stdin.Write(raw)
	}
}

func (pm *ptyManager) resize(sid string, cols, rows int) {}

func (pm *ptyManager) close(sid string) {
	pm.mu.Lock()
	p := pm.procs[sid]
	delete(pm.procs, sid)
	pm.mu.Unlock()
	if p != nil {
		p.mu.Lock()
		p.dead = true
		_ = p.stdin.Close()
		p.mu.Unlock()
		_ = p.cmd.Process.Kill()
	}
	time.Sleep(10 * time.Millisecond)
}
