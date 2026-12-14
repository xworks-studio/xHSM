//go:build windows

package main

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"log"
	"net"
	"os"
	"time"
)

var (
	discReqMagic  = [4]byte{'S', 'C', 'D', '?'}
	discRespMagic = [4]byte{'S', 'C', 'D', '!'}
)

const discVersion uint8 = 1

func tokenHash64(token string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(token))
	return h.Sum64()
}

func startDiscoveryResponder(udpPort int, tcpPort uint16, token string, verbose bool) (*net.UDPConn, error) {
	addr := &net.UDPAddr{IP: net.IPv4zero, Port: udpPort}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, err
	}

	wantHash := tokenHash64(token)
	hostName, _ := os.Hostname()
	if len(hostName) > 128 {
		hostName = hostName[:128]
	}

	resp := make([]byte, 10+len(hostName))
	copy(resp[0:4], discRespMagic[:])
	resp[4] = discVersion
	resp[5] = 0
	binary.LittleEndian.PutUint16(resp[6:8], tcpPort)
	binary.LittleEndian.PutUint16(resp[8:10], uint16(len(hostName)))
	copy(resp[10:], hostName)

	go func() {
		buf := make([]byte, 256)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 14 {
				continue
			}
			if buf[0] != discReqMagic[0] || buf[1] != discReqMagic[1] ||
				buf[2] != discReqMagic[2] || buf[3] != discReqMagic[3] || buf[4] != discVersion {
				continue
			}
			gotHash := binary.LittleEndian.Uint64(buf[6:14])
			if gotHash != wantHash {
				if verbose {
					log.Printf("[discovery] ignored probe from %s (token mismatch)", remote)
				}
				continue
			}
			if _, err := conn.WriteToUDP(resp, remote); err != nil {
				if verbose {
					log.Printf("[discovery] reply error to %s: %v", remote, err)
				}
				continue
			}
			if verbose {
				log.Printf("[discovery] replied to %s -> tcp_port=%d host=%q", remote, tcpPort, hostName)
			}
		}
	}()

	log.Printf("UDP auto-discovery listening on 0.0.0.0:%d (advertising tcp_port=%d)", udpPort, tcpPort)
	return conn, nil
}

type DiscoveredHost struct {
	IP       string
	TCPPort  uint16
	HostName string
	RTT      time.Duration
}

// discoverSubnetHosts probes all active IPv4 subnet broadcasts + 255.255.255.255 + 127.0.0.1.
func discoverSubnetHosts(udpPort int, token string, timeout time.Duration) ([]DiscoveredHost, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	targets := make([]net.IP, 0, 8)
	seenTarget := map[string]bool{}
	addTarget := func(ip net.IP) {
		ip4 := ip.To4()
		if ip4 == nil {
			return
		}
		k := ip4.String()
		if !seenTarget[k] {
			seenTarget[k] = true
			targets = append(targets, ip4)
		}
	}

	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok {
					continue
				}
				ip4 := ipNet.IP.To4()
				if ip4 == nil || len(ipNet.Mask) != 4 {
					continue
				}
				bcast := make(net.IP, 4)
				for i := 0; i < 4; i++ {
					bcast[i] = ip4[i] | ^ipNet.Mask[i]
				}
				addTarget(bcast)
			}
		}
	}
	addTarget(net.IPv4bcast)
	addTarget(net.IPv4(127, 0, 0, 1))

	req := make([]byte, 14)
	copy(req[0:4], discReqMagic[:])
	req[4] = discVersion
	req[5] = 0
	binary.LittleEndian.PutUint64(req[6:14], tokenHash64(token))

	start := time.Now()
	for _, ip := range targets {
		_, _ = conn.WriteToUDP(req, &net.UDPAddr{IP: ip, Port: udpPort})
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	var results []DiscoveredHost
	seenResp := map[string]bool{}
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if n < 10 || buf[0] != discRespMagic[0] || buf[1] != discRespMagic[1] ||
			buf[2] != discRespMagic[2] || buf[3] != discRespMagic[3] || buf[4] != discVersion {
			continue
		}
		tcpPort := binary.LittleEndian.Uint16(buf[6:8])
		nameLen := binary.LittleEndian.Uint16(buf[8:10])
		hostName := ""
		if int(10+nameLen) <= n {
			hostName = string(buf[10 : 10+nameLen])
		}
		key := fmt.Sprintf("%s:%d", remote.IP.String(), tcpPort)
		if seenResp[key] {
			continue
		}
		seenResp[key] = true
		results = append(results, DiscoveredHost{
			IP:       remote.IP.String(),
			TCPPort:  tcpPort,
			HostName: hostName,
			RTT:      time.Since(start),
		})
	}
	return results, nil
}
