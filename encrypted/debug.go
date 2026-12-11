package encrypted

import (
	"crypto/ed25519"
	"time"

	"github.com/Arceliar/phony"
)

type Debug struct {
	pc *PacketConn
}

func (d *Debug) init(pc *PacketConn) {
	d.pc = pc
}

type DebugSessionInfo struct {
	Key    ed25519.PublicKey
	Uptime time.Duration
	RX     uint64
	TX     uint64
}

func (d *Debug) GetSessions() (infos []DebugSessionInfo) {
	var sessions []*sessionInfo
	phony.Block(&d.pc.sessions, func() {
		for key, session := range d.pc.sessions.sessions {
			var info DebugSessionInfo
			info.Key = append(info.Key, key[:]...)
			infos = append(infos, info)
			sessions = append(sessions, session)
		}
	})
	// The counters belong to each session's own actor: read them there.
	for i, session := range sessions {
		phony.Block(session, func() {
			infos[i].Uptime = time.Since(session.since)
			infos[i].RX, infos[i].TX = session.rx, session.tx
		})
	}
	return
}
