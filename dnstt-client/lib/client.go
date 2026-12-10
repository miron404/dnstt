package dnstt_client

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	pt "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/goptlib"
	"io"
	"io/ioutil"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"www.bamsoftware.com/git/dnstt.git/dns"
	"www.bamsoftware.com/git/dnstt.git/noise"
	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

// smux streams will be closed after this much time without receiving data.
const idleTimeout = 2 * time.Minute

var sigChan = make(chan os.Signal, 1)

// dnsNameCapacity returns the number of bytes remaining for encoded data after
// including domain in a DNS name.
func dnsNameCapacity(domain dns.Name) int {
	// Names must be 255 octets or shorter in total length.
	// https://tools.ietf.org/html/rfc1035#section-2.3.4
	capacity := 255
	// Subtract the length of the null terminator.
	capacity -= 1
	for _, label := range domain {
		// Subtract the length of the label and the length octet.
		capacity -= len(label) + 1
	}
	// Each label may be up to 63 bytes long and requires 64 bytes to
	// encode.
	capacity = capacity * 63 / 64
	// Base32 expands every 5 bytes to 8.
	capacity = capacity * 5 / 8
	return capacity
}

// SampleUTLSDistribution parses a weighted uTLS Client Hello ID distribution
// string of the form "3*Firefox,2*Chrome,1*iOS", matches each label to a
// utls.ClientHelloID from utlsClientHelloIDMap, and randomly samples one
// utls.ClientHelloID from the distribution.
func SampleUTLSDistribution(spec string) (*utls.ClientHelloID, error) {
	weights, labels, err := parseWeightedList(spec)
	if err != nil {
		return nil, err
	}
	ids := make([]*utls.ClientHelloID, 0, len(labels))
	for _, label := range labels {
		var id *utls.ClientHelloID
		if label == "none" {
			id = nil
		} else {
			id = utlsLookup(label)
			if id == nil {
				return nil, fmt.Errorf("unknown TLS fingerprint %q", label)
			}
		}
		ids = append(ids, id)
	}
	return ids[sampleWeighted(weights)], nil
}

func handle(local *net.TCPConn, sess *smux.Session, conv uint32) error {
	stream, err := sess.OpenStream()
	if err != nil {
		return fmt.Errorf("session %08x opening stream: %v", conv, err)
	}
	defer func() {
		log.Printf("end stream %08x:%d", conv, stream.ID())
		_ = stream.Close()
	}()
	log.Printf("begin stream %08x:%d", conv, stream.ID())

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := io.Copy(stream, local)
		if err == io.EOF {
			// smux Stream.Write may return io.EOF.
			err = nil
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d copy stream←local: %v", conv, stream.ID(), err)
		}
		_ = local.CloseRead()
		_ = stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, err := io.Copy(local, stream)
		if err == io.EOF {
			// smux Stream.WriteTo may return io.EOF.
			err = nil
		}
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("stream %08x:%d copy local←stream: %v", conv, stream.ID(), err)
		}
		_ = local.CloseWrite()
	}()
	wg.Wait()

	return err
}

func AcceptLoop(ln *pt.SocksListener, utlsClientHelloID *utls.ClientHelloID, shutdown chan struct{}, wg *sync.WaitGroup) {
	defer func() {
		_ = ln.Close()
	}()

	for {
		local, err := ln.AcceptSocks()
		if err != nil {
			//goland:noinspection GoDeprecation
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Temporary() {
				continue
			}

			log.Printf("SOCKS accept error: %s", err)
			break
		}
		log.Printf("SOCKS accepted: %v", local.Req)

		wg.Add(1)
		go func() {
			defer func() {
				_ = local.Close()
				wg.Done()
			}()

			var pubkey []byte
			var remoteAddr net.Addr
			var pconn net.PacketConn
			var err error
			pollMode := PollLegacy
			udpStats := false
			var statsInterval time.Duration
			kcpSendWindow := turbotunnel.QueueSize / 2
			autoKCPWindow := false
			delayKCPWindow := false
			ackNoDelay := false

			if arg, ok := local.Req.Args.Get("doh"); ok {
				remoteAddr = turbotunnel.DummyAddr{}
				var rt http.RoundTripper
				if utlsClientHelloID == nil {
					transport := http.DefaultTransport.(*http.Transport).Clone()
					// Disable DefaultTransport's default Proxy =
					// ProxyFromEnvironment setting, for conformity
					// with utlsRoundTripper and with DoT mode,
					// which do not take a proxy from the
					// environment.
					transport.Proxy = nil
					rt = transport
				} else {
					rt = NewUTLSRoundTripper(nil, utlsClientHelloID)
				}
				pconn, err = NewHTTPPacketConn(rt, arg, 32)

			} else if arg, ok := local.Req.Args.Get("dot"); ok {
				remoteAddr = turbotunnel.DummyAddr{}
				var dialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)
				if utlsClientHelloID == nil {
					dialTLSContext = (&tls.Dialer{}).DialContext
				} else {
					dialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
						return utlsDialContext(ctx, network, addr, nil, utlsClientHelloID)
					}
				}
				pconn, err = NewTLSPacketConn(arg, dialTLSContext)

			} else if arg, ok := local.Req.Args.Get("udp"); ok {
				if value, present := local.Req.Args.Get("udp-ack-nodelay"); present {
					switch value {
					case "0":
					case "1":
						ackNoDelay = true
					default:
						log.Print("udp-ack-nodelay must be 0 or 1")
						_ = local.Reject()
						return
					}
				}
				if value, ok := local.Req.Args.Get("poll"); ok {
					pollMode, err = ParsePollMode(value)
					if err != nil {
						log.Printf("poll option: %v", err)
						_ = local.Reject()
						return
					}
				}
				if value, ok := local.Req.Args.Get("udp-stats"); ok {
					switch value {
					case "0":
					case "1":
						udpStats = true
					default:
						log.Print("udp-stats must be 0 or 1")
						_ = local.Reject()
						return
					}
				}
				if value, ok := local.Req.Args.Get("udp-stats-interval"); ok {
					statsInterval, err = time.ParseDuration(value)
					if err != nil || statsInterval < time.Second || statsInterval > time.Minute {
						log.Print("udp-stats-interval must be between 1s and 1m")
						_ = local.Reject()
						return
					}
					udpStats = true
				}
				if value, ok := local.Req.Args.Get("udp-kcp-window"); ok {
					if value == "auto" || value == "auto-delay" {
						autoKCPWindow = true
						delayKCPWindow = value == "auto-delay"
						kcpSendWindow = initialAdaptiveWindow
					} else {
						kcpSendWindow, err = parseKCPSendWindow(value)
						if err != nil {
							log.Print(err)
							_ = local.Reject()
							return
						}
					}
				}
				policy, _ := local.Req.Args.Get("udp-policy")
				switch policy {
				case "", "round-robin", "adaptive":
				default:
					log.Printf("unknown udp-policy %q", policy)
					_ = local.Reject()
					return
				}
				if rate, ok := local.Req.Args.Get("udp-qps"); ok {
					if policy != "adaptive" {
						log.Print("udp-qps requires udp-policy=adaptive")
						_ = local.Reject()
						return
					}
					remoteAddr = turbotunnel.DummyAddr{}
					pconn, err = newPacedUDPConn(arg, rate)
				} else if policy == "adaptive" {
					remoteAddr = turbotunnel.DummyAddr{}
					pconn, err = newAdaptiveUDPConn(arg)
				} else if strings.Contains(arg, ",") {
					remoteAddr = turbotunnel.DummyAddr{}
					pconn, err = newMultiUDPConn(arg)
				} else {
					remoteAddr, err = net.ResolveUDPAddr("udp", arg)
					if err == nil {
						pconn, err = net.ListenUDP("udp", nil)
					}
				}
			}

			if err != nil {
				log.Printf("DNS server error: %v\n", err)
				_ = local.Reject()
				return
			}
			// Release the transport on all early returns (including invalid
			// bridge arguments). Once wrapped, DNSPacketConn owns it.
			if pconn != nil {
				defer func() { _ = pconn.Close() }()
			}

			if remoteAddr == nil || pconn == nil {
				log.Printf("Missing DNS server. Use 'doh', 'dot' or 'udp' argument to provide one!")
				_ = local.Reject()
				return
			}

			if value, present := local.Req.Args.Get("udp-dns-window"); present {
				multi, ok := pconn.(*multiUDPConn)
				if !ok || !multi.isPaced() {
					log.Print("udp-dns-window requires paced UDP")
					_ = local.Reject()
					return
				}
				if err := multi.adaptive.configureDNSWindow(value); err != nil {
					log.Print(err)
					_ = local.Reject()
					return
				}
			}
			if autoKCPWindow {
				multi, ok := pconn.(*multiUDPConn)
				if !ok || !multi.isPaced() || len(multi.resolvers) != 1 {
					log.Print("udp-kcp-window=auto requires a single paced UDP resolver")
					_ = local.Reject()
					return
				}
			}

			if arg, ok := local.Req.Args.Get("pubkey"); ok {
				pubkey, err = noise.DecodeKey(arg)
				if err != nil {
					log.Printf("pubkey format error: %v", err)
					_ = local.Reject()
					return
				}
			} else {
				log.Print("Missing pubkey")
				_ = local.Reject()
				return
			}

			var domain dns.Name

			if arg, ok := local.Req.Args.Get("domain"); ok {
				domain, err = dns.ParseName(arg)
				if err != nil {
					log.Printf("invalid domain %+q: %v\n", arg, err)
					_ = local.Reject()
					return
				}
			} else {
				log.Print("Missing domain")
				_ = local.Reject()
				return
			}

			mtu := dnsNameCapacity(domain) - 8 - 1 - numPadding - 1 // clientid + padding length prefix + padding + data length prefix
			if mtu < 80 {
				log.Printf("domain %s leaves only %d bytes for payload", domain, mtu)

				_ = local.Reject()

				return
			}
			log.Printf("effective MTU %d", mtu)

			dnsConn := newDNSPacketConnWithQueueAge(pconn, remoteAddr, domain, pollMode, udpStats, delayKCPWindow)
			pconn = dnsConn
			if udpStats {
				defer dnsConn.logUDPStats()
			}

			// Capture immutable connections. Stop the watcher when this
			// SOCKS handler exits, rather than leaking it until PT shutdown.
			handlerDone := make(chan struct{})
			defer close(handlerDone)
			go func() {
				select {
				case <-shutdown:
					_ = local.Close()
					_ = dnsConn.Close()
				case <-handlerDone:
				}
			}()

			// Open a KCP conn on the PacketConn.
			conn, err := kcp.NewConn2(remoteAddr, nil, 0, 0, pconn)
			if err != nil {
				log.Printf("opening KCP conn: %v", err)

				_ = local.Reject()

				return
			}
			log.Printf("begin session %08x", conn.GetConv())

			defer func() {
				log.Printf("end session %08x", conn.GetConv())
				_ = conn.Close()
			}()

			if rc := turbotunnel.ConfigureKCP(conn, mtu); !rc {
				log.Printf("Could not set MTU %d: %v", mtu, rc)

				_ = local.Reject()

				return
			}

			if ackNoDelay {
				conn.SetACKNoDelay(true)
			}
			if kcpSendWindow != turbotunnel.QueueSize/2 {
				conn.SetWindowSize(kcpSendWindow, turbotunnel.QueueSize/2)
			}
			if dnsConn.stats != nil {
				dnsConn.stats.kcpWindow.Store(int32(kcpSendWindow))
			}
			if autoKCPWindow {
				stopWindow := dnsConn.startAdaptiveKCPWindow(conn)
				defer stopWindow()
			}
			if statsInterval > 0 {
				stopStats := dnsConn.startUDPSampling(conn, statsInterval)
				defer stopStats()
			}

			// Put a Noise channel on top of the KCP conn.
			rw, err := noise.NewClient(conn, pubkey)
			if err != nil {
				log.Printf("Opening noise channel: %v", err)

				_ = local.Reject()

				return
			}

			// Start a smux session on the Noise channel.
			smuxConfig := smux.DefaultConfig()
			smuxConfig.Version = 2
			smuxConfig.KeepAliveTimeout = idleTimeout
			smuxConfig.MaxStreamBuffer = 1 * 1024 * 1024 // default is 65536
			sess, err := smux.Client(rw, smuxConfig)
			if err != nil {
				log.Printf("opening smux session: %v", err)

				_ = local.Reject()

				return
			}

			defer func() {
				_ = sess.Close()
			}()

			err = local.Grant(&net.TCPAddr{IP: net.IPv4zero, Port: 0})
			if err != nil {
				log.Printf("conn.Grant error: %s", err)

				return
			}

			handler := make(chan struct{})
			go func() {
				defer close(handler)

				err := handle(local.Conn.(*net.TCPConn), sess, conn.GetConv())
				if err != nil {
					log.Printf("handle: %v", err)
				}
			}()

			select {
			case <-shutdown:
				log.Println("Received shutdown signal")
			case <-handler:
				log.Println("Handler ended")
			}

			return
		}()
	}
}

func Start(listenAddr string, utlsClientHelloID *utls.ClientHelloID) {

	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}

	log.SetFlags(log.LstdFlags | log.LUTC)

	if flag.NArg() != 0 {
		flag.Usage()
		return
	}

	if utlsClientHelloID != nil {
		log.Printf("uTLS fingerprint %s %s", utlsClientHelloID.Client, utlsClientHelloID.Version)
	}

	// Begin goptlib client process.
	ptInfo, err := pt.ClientSetup(nil)
	if err != nil {
		log.Fatal(err)
	}

	if ptInfo.ProxyURL != nil {
		_ = pt.ProxyError("proxy is not supported")
		return
	}

	listeners := make([]net.Listener, 0)
	shutdown := make(chan struct{})
	var wg sync.WaitGroup

	for _, methodName := range ptInfo.MethodNames {
		switch methodName {
		case "dnstt":

			ln, err := pt.ListenSocks("tcp", listenAddr)

			if err != nil {
				_ = pt.CmethodError(methodName, err.Error())
				break
			}

			wg.Add(1)
			go func() {
				defer wg.Done()
				AcceptLoop(ln, utlsClientHelloID, shutdown, &wg)
			}()

			pt.Cmethod(methodName, ln.Version(), ln.Addr())
			listeners = append(listeners, ln)

		default:
			_ = pt.CmethodError(methodName, "no such method")
		}
	}

	pt.CmethodsDone()

	signal.Notify(sigChan, syscall.SIGTERM)

	if os.Getenv("TOR_PT_EXIT_ON_STDIN_CLOSE") == "1" {
		// This environment variable means we should treat EOF on stdin
		// just like SIGTERM: https://bugs.torproject.org/15435.
		go func() {
			if _, err := io.Copy(ioutil.Discard, os.Stdin); err != nil {
				log.Printf("calling io.Copy(ioutil.Discard, os.Stdin) returned error: %v", err)
			}
			log.Printf("synthesizing SIGTERM because of stdin close")
			sigChan <- syscall.SIGTERM
		}()
	}

	// Wait for a signal.
	<-sigChan
	log.Println("stopping dnstt")

	// Signal received, shut down.
	for _, ln := range listeners {
		_ = ln.Close()
	}
	close(shutdown)
	wg.Wait()
	log.Println("dnstt is done.")
}

//goland:noinspection GoUnusedExportedFunction
func Stop() {
	log.Println("synthesizing SIGTERM because of explicit Stop call")
	sigChan <- syscall.SIGTERM
}

func parseKCPSendWindow(value string) (int, error) {
	window, err := strconv.Atoi(value)
	if err != nil || window < 8 || window > turbotunnel.QueueSize/2 {
		return 0, fmt.Errorf("udp-kcp-window must be an integer between 8 and %d", turbotunnel.QueueSize/2)
	}
	return window, nil
}
