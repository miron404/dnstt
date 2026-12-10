package turbotunnel

import "github.com/xtaci/kcp-go/v5"

// ConfigureKCP applies the common client and server settings. The MTU is
// directional and calculated by the caller from the DNS payload capacity.
func ConfigureKCP(conn *kcp.UDPSession, mtu int) bool {
	conn.SetStreamMode(true)
	conn.SetNoDelay(
		0, // default nodelay
		0, // default interval
		0, // default resend
		1, // disable dynamic congestion window
	)
	conn.SetWindowSize(QueueSize/2, QueueSize/2)
	return conn.SetMtu(mtu)
}
