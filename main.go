package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	listenAddr      = "127.0.0.1:8445"
	healthAddr      = "127.0.0.1:8446"
	bypassMark      = 0x59
	soOriginalDst   = 80 // Linux SO_ORIGINAL_DST
	dialBudget      = 4200 * time.Millisecond
	attemptTimeout  = 1400 * time.Millisecond
	staggerInterval = 65 * time.Millisecond
	maxAttempts     = 40
)

var uniproxyPool = []string{
	"213.180.193.76:443",
	"213.180.204.80:443",
}

type metrics struct {
	accepted     atomic.Uint64
	succeeded    atomic.Uint64
	failed       atomic.Uint64
	active       atomic.Int64
	totalDialMs  atomic.Uint64
	totalWinSlot atomic.Uint64
}

var stats metrics

func getOriginalDst(tc *net.TCPConn) (string, error) {
	rc, err := tc.SyscallConn()
	if err != nil {
		return "", err
	}
	var raw [16]byte
	addrLen := uint32(len(raw))
	var sockErr syscall.Errno
	err = rc.Control(func(fd uintptr) {
		_, _, sockErr = syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&raw[0])),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
	})
	if err != nil {
		return "", err
	}
	if sockErr != 0 {
		return "", sockErr
	}
	family := binary.LittleEndian.Uint16(raw[0:2])
	if family != syscall.AF_INET {
		return "", fmt.Errorf("unexpected family %d", family)
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	ip := net.IPv4(raw[4], raw[5], raw[6], raw[7])
	if ip.IsLoopback() || ip.IsUnspecified() || port == 8445 || port == 8446 || port == 8443 || port == 8444 {
		return "", fmt.Errorf("refusing local target %s:%d", ip.String(), port)
	}
	return fmt.Sprintf("%s:%d", ip.String(), port), nil
}

func candidateTargets(origDst string) []string {
	for i, u := range uniproxyPool {
		if origDst == u {
			out := make([]string, 0, len(uniproxyPool))
			out = append(out, u)
			for j, other := range uniproxyPool {
				if j != i {
					out = append(out, other)
				}
			}
			return out
		}
	}
	return []string{origDst}
}

func markedDialer() net.Dialer {
	return net.Dialer{
		Timeout:   attemptTimeout,
		KeepAlive: 20 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			err := c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, bypassMark)
			})
			if err != nil {
				return err
			}
			return serr
		},
	}
}

func raceDial(parent context.Context, targets []string) (*net.TCPConn, string, int, error) {
	type win struct {
		conn *net.TCPConn
		addr string
		slot int
	}
	ctx, cancel := context.WithTimeout(parent, dialBudget)
	defer cancel()

	ch := make(chan win, 1)
	var wg sync.WaitGroup

	launch := func(idx int) {
		target := targets[idx%len(targets)]
		slot := idx + 1
		wg.Add(1)
		go func() {
			defer wg.Done()
			actx, acancel := context.WithTimeout(ctx, attemptTimeout)
			defer acancel()
			d := markedDialer()
			c, err := d.DialContext(actx, "tcp4", target)
			if err != nil {
				return
			}
			tc, ok := c.(*net.TCPConn)
			if !ok {
				c.Close()
				return
			}
			select {
			case ch <- win{conn: tc, addr: target, slot: slot}:
			default:
				tc.Close()
			}
		}()
	}

	launch(0)
	launched := 1
	ticker := time.NewTicker(staggerInterval)
	defer ticker.Stop()

	for {
		select {
		case w := <-ch:
			cancel()
			return w.conn, w.addr, w.slot, nil
		case <-ticker.C:
			if launched < maxAttempts {
				launch(launched)
				launched++
			}
		case <-ctx.Done():
			return nil, "", launched, errors.New("dial budget exhausted")
		}
	}
}

func tuneTCP(tc *net.TCPConn) {
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(20 * time.Second)
}

func handleConn(baseCtx context.Context, c net.Conn) {
	stats.accepted.Add(1)
	stats.active.Add(1)
	defer func() {
		stats.active.Add(-1)
		c.Close()
	}()

	down, ok := c.(*net.TCPConn)
	if !ok {
		stats.failed.Add(1)
		return
	}
	tuneTCP(down)

	origDst, err := getOriginalDst(down)
	if err != nil {
		stats.failed.Add(1)
		log.Printf("WARN getOriginalDst failed from %s: %v", down.RemoteAddr(), err)
		return
	}

	t0 := time.Now()
	targets := candidateTargets(origDst)
	up, winner, slot, err := raceDial(baseCtx, targets)
	elapsedMs := uint64(time.Since(t0).Milliseconds())
	if err != nil {
		stats.failed.Add(1)
		log.Printf("ERR dial orig=%s tries=%d elapsed=%dms: %v", origDst, slot, elapsedMs, err)
		return
	}
	defer up.Close()
	tuneTCP(up)

	stats.succeeded.Add(1)
	stats.totalDialMs.Add(elapsedMs)
	stats.totalWinSlot.Add(uint64(slot))
	if slot > 1 || elapsedMs > 300 {
		log.Printf("OK orig=%s winner=%s slot=#%d elapsed=%dms", origDst, winner, slot, elapsedMs)
	}

	var pwg sync.WaitGroup
	pwg.Add(2)
	go func() {
		defer pwg.Done()
		_, _ = io.Copy(up, down)
		_ = up.CloseWrite()
	}()
	go func() {
		defer pwg.Done()
		_, _ = io.Copy(down, up)
		_ = down.CloseWrite()
	}()
	pwg.Wait()
}

func detachNatRule() {
	_ = exec.Command("/usr/sbin/iptables", "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "--dport", "443", "-j", "YANDEX_FASTDIAL").Run()
}

func main() {
	if logPath := os.Getenv("YANDEX_ACCEL_LOG"); logPath != "" {
		if info, err := os.Stat(logPath); err == nil && info.Size() > 262144 {
			_ = os.Rename(logPath, logPath+".1")
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err == nil {
			log.SetOutput(f)
		}
	}

	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		log.Fatalf("listen %s failed: %v", listenAddr, err)
	}
	defer ln.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		succ := stats.succeeded.Load()
		var avgMs, avgSlot float64
		if succ > 0 {
			avgMs = float64(stats.totalDialMs.Load()) / float64(succ)
			avgSlot = float64(stats.totalWinSlot.Load()) / float64(succ)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":           true,
			"accepted":     stats.accepted.Load(),
			"succeeded":    succ,
			"failed":       stats.failed.Load(),
			"active":       stats.active.Load(),
			"avg_dial_ms":  avgMs,
			"avg_win_slot": avgSlot,
		})
	})
	hSrv := &http.Server{Addr: healthAddr, Handler: mux}
	go func() {
		if err := hSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("health server exited: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		detachNatRule()
		_ = hSrv.Close()
		_ = ln.Close()
	}()

	log.Printf("[yandex-net-accel] listening on %s (health http://%s/healthz, mark=0x%x)", listenAddr, healthAddr, bypassMark)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
			continue
		}
		go handleConn(ctx, c)
	}
}
