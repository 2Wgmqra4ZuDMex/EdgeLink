//go:build linux

package ops

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"

	"github.com/creack/pty"
)

type linuxPTYFactory struct{}

func defaultPTYFactory() PTYFactory {
	return linuxPTYFactory{}
}

func resolveShell(configured string) string {
	if s := strings.TrimSpace(configured); s != "" {
		return s
	}
	if info, err := os.Stat("/bin/bash"); err == nil && !info.IsDir() {
		return "/bin/bash"
	}
	if p, err := exec.LookPath("bash"); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	return "/bin/sh"
}

func (linuxPTYFactory) Start(ctx context.Context, shell string, cols, rows uint16) (PTYSession, error) {
	if cols == 0 {
		cols = defaultPTYCols
	}
	if rows == 0 {
		rows = defaultPTYRows
	}
	resolved := resolveShell(shell)
	cmd := exec.CommandContext(ctx, resolved)

	env := os.Environ()
	hasTerm := false
	for _, entry := range env {
		if strings.HasPrefix(entry, "TERM=") {
			hasTerm = true
			break
		}
	}
	if !hasTerm {
		env = append(env, "TERM=xterm-256color")
	}
	cmd.Env = env

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Cols: cols,
		Rows: rows,
	})
	if err != nil {
		return nil, err
	}
	return &linuxPTYSession{
		cmd:  cmd,
		ptmx: ptmx,
	}, nil
}

type linuxPTYSession struct {
	cmd  *exec.Cmd
	ptmx *os.File

	closeOnce sync.Once
	closeErr  error

	waitOnce sync.Once
	waitErr  error
}

func (s *linuxPTYSession) Read(p []byte) (int, error) {
	return s.ptmx.Read(p)
}

func (s *linuxPTYSession) Write(p []byte) (int, error) {
	return s.ptmx.Write(p)
}

func (s *linuxPTYSession) Resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		return nil
	}
	return pty.Setsize(s.ptmx, &pty.Winsize{
		Cols: cols,
		Rows: rows,
	})
}

func (s *linuxPTYSession) Close() error {
	s.closeOnce.Do(func() {
		s.closeErr = s.ptmx.Close()
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
	})
	return s.closeErr
}

func (s *linuxPTYSession) Wait() error {
	s.waitOnce.Do(func() {
		if s.cmd != nil {
			s.waitErr = s.cmd.Wait()
		}
	})
	return s.waitErr
}
