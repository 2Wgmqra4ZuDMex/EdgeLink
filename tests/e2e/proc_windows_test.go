//go:build e2e && windows

package e2e

import (
	"os"
	"os/exec"
	"syscall"
	"unsafe"
)

func prepareCmdProcessGroup(cmd *exec.Cmd) {}

func collectProcessTree(rootPID uint32) []int {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return []int{int(rootPID)}
	}
	defer syscall.CloseHandle(snap)

	children := map[uint32][]uint32{}
	var pe syscall.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := syscall.Process32First(snap, &pe); err == nil {
		for {
			children[pe.ParentProcessID] = append(children[pe.ParentProcessID], pe.ProcessID)
			if err := syscall.Process32Next(snap, &pe); err != nil {
				break
			}
		}
	}

	var order []int
	seen := map[uint32]bool{rootPID: true}
	queue := []uint32{rootPID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		order = append(order, int(cur))
		for _, ch := range children[cur] {
			if !seen[ch] {
				seen[ch] = true
				queue = append(queue, ch)
			}
		}
	}
	return order
}

func terminateProcessTree(pid int) {
	if pid <= 0 {
		return
	}
	pids := collectProcessTree(uint32(pid))
	for i := len(pids) - 1; i >= 0; i-- {
		if p, err := os.FindProcess(pids[i]); err == nil {
			_ = p.Kill()
		}
	}
}
