package encrypted

import (
	"crypto/ed25519"
	"net"
	"testing"
	"time"

	"github.com/Arceliar/ironwood/network"
	"github.com/Arceliar/ironwood/types"
)

// GetPeers and GetSessions may be called while the peers and sessions they
// report on are busy: the latency and the byte counters are read in the
// actors that write them. Run with -race.
func TestDebugWhileBusy(t *testing.T) {
	refresh := network.WithRouterRefresh(10 * time.Millisecond) // frequent sigReq/sigRes
	pubA, privA, _ := ed25519.GenerateKey(nil)
	pubB, privB, _ := ed25519.GenerateKey(nil)
	a, _ := NewPacketConn(privA, refresh)
	b, _ := NewPacketConn(privB, refresh)
	defer a.Close()
	defer b.Close()
	cA, cB := net.Pipe()
	go a.HandleConn(pubB, cA, 0)
	go b.HandleConn(pubA, cB, 0)

	stop := make(chan struct{})
	defer close(stop)
	for _, pc := range []*PacketConn{a, b} {
		go func() { // reading also handles the handshake
			buf := make([]byte, 2048)
			for {
				if _, _, err := pc.ReadFrom(buf); err != nil {
					return
				}
			}
		}()
	}
	for _, w := range []struct {
		pc *PacketConn
		to ed25519.PublicKey
	}{{a, pubB}, {b, pubA}} {
		go func() { // traffic both ways: both sessions count
			msg := make([]byte, 512)
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, _ = w.pc.WriteTo(msg, types.Addr(w.to))
				time.Sleep(100 * time.Microsecond)
			}
		}()
	}

	sawLatency, sawTraffic := false, false
	end := time.Now().Add(2 * time.Second) // keep asking while busy
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		for _, pc := range []*PacketConn{a, b} {
			for _, p := range pc.PacketConn.Debug.GetPeers() {
				sawLatency = sawLatency || p.Latency > 0
			}
			for _, s := range pc.Debug.GetSessions() {
				sawTraffic = sawTraffic || (s.RX > 0 && s.TX > 0 && s.Uptime > 0)
			}
		}
		if sawLatency && sawTraffic && time.Now().After(end) {
			break
		}
	}
	if !sawLatency {
		t.Error("GetPeers never reported a latency")
	}
	if !sawTraffic {
		t.Error("GetSessions never reported traffic")
	}
}
