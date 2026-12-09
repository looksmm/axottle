package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func countUDPTargets(in io.Reader) (map[string]any, error) {
	lim := &io.LimitedReader{R: in, N: 32 << 20}
	sc := bufio.NewScanner(lim)
	seen := map[netip.AddrPort]bool{}
	for sc.Scan() {
		words := strings.Fields(sc.Text())
		udp := false
		var port uint64
		var ip netip.Addr
		for _, w := range words {
			if w == "udp" {
				udp = true
			}
			if !udp {
				continue
			}
			if s, ok := strings.CutPrefix(w, "dst="); ok && !ip.IsValid() {
				ip, _ = netip.ParseAddr(s)
			}
			if s, ok := strings.CutPrefix(w, "dport="); ok {
				port, _ = strconv.ParseUint(s, 10, 16)
				break
			}
		}
		if udp && ip.IsValid() && port > 0 {
			seen[netip.AddrPortFrom(ip.Unmap(), uint16(port))] = true
		}
	}
	if e := sc.Err(); e != nil {
		return nil, e
	}
	r := map[string]any{"udp_dest_fanout": len(seen)}
	if lim.N == 0 {
		r["partial"] = true
	}
	return r, nil
}
func hasConntrack() bool {
	for _, path := range []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		if f, e := os.Open(path); e == nil {
			f.Close()
			return true
		}
	}
	_, e := exec.LookPath("conntrack")
	return e == nil
}
func nativeConntrack(ctx context.Context, raw json.RawMessage) (any, error) {
	var q struct {
		Reason string
		Limit  int
	}
	if e := strictTask(raw, &q); e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	for _, p := range []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		f, e := os.Open(p)
		if e == nil {
			defer f.Close()
			return countUDPTargets(f)
		}
		if !errors.Is(e, os.ErrNotExist) && !errors.Is(e, os.ErrPermission) {
			return nil, e
		}
	}
	c := exec.CommandContext(ctx, "conntrack", "-L")
	c.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
	c.WaitDelay = time.Second
	pipe, e := c.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = c.Start(); e != nil {
		return nil, errors.New("установите conntrack или включите таблицу nf_conntrack")
	}
	r, e := countUDPTargets(pipe)
	pipe.Close()
	wait := c.Wait()
	if e != nil {
		return nil, e
	}
	if wait != nil && r["partial"] != true {
		return nil, errors.New("получить таблицу conntrack не удалось")
	}
	return r, nil
}
