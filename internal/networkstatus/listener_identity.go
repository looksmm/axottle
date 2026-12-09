package networkstatus

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Bind the lifetime of the process to the exact descriptor reported by ss.
// Never read the command line: services may receive credentials as arguments.
func (o *listenerOwner) readIdentity(proc, fd string) {
	if fd == "" || o.SocketInode == "" {
		return
	}
	dir := filepath.Join(proc, strconv.Itoa(o.PID))
	desc := filepath.Join(dir, "fd", fd)
	want := "socket:[" + o.SocketInode + "]"
	first, err := os.Readlink(desc)
	if err != nil || first != want {
		return
	}
	stat := func() uint64 {
		raw, e := os.ReadFile(filepath.Join(dir, "stat"))
		if e != nil {
			return 0
		}
		end := strings.LastIndexByte(string(raw), ')')
		if end < 0 {
			return 0
		}
		fields := strings.Fields(string(raw[end+1:]))
		if len(fields) < 20 {
			return 0
		}
		ticks, _ := strconv.ParseUint(fields[19], 10, 64)
		return ticks
	}
	ticks := stat()
	exe, e := os.Readlink(filepath.Join(dir, "exe"))
	if e != nil || ticks == 0 || !filepath.IsAbs(exe) {
		return
	}
	boot, e := os.ReadFile(filepath.Join(proc, "sys/kernel/random/boot_id"))
	if e != nil {
		return
	}
	bootID := strings.TrimSpace(string(boot))
	if len(bootID) != 36 {
		return
	}
	cgroup, _ := os.ReadFile(filepath.Join(dir, "cgroup"))
	last, e := os.Readlink(desc)
	if e != nil || last != want || stat() != ticks {
		return
	}
	o.StartTicks = ticks
	o.Executable = exe
	if len(cgroup) <= 4096 {
		o.Cgroup = strings.TrimSpace(string(cgroup))
	}
	o.Fingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("axottle.listener.v1\x00%s\x00%d\x00%d\x00%s\x00%s", bootID, o.PID, ticks, o.SocketInode, exe))))
}
