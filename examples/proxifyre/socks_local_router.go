//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	A "github.com/wiresock/ndisapi-go/v2"
	D "github.com/wiresock/ndisapi-go/v2/driver"
	N "github.com/wiresock/ndisapi-go/v2/netlib"

	"github.com/wzshiming/socks5"

	"golang.org/x/sys/windows"
)

// TCPPortMapping stores the destination ip/port and transparent proxy port.
type TCPPortMapping struct {
	DstIP     net.IP
	DstPort   layers.TCPPort
	ProxyPort uint16
}
type UDPPortMapping struct {
	DstIP     net.IP
	DstPort   layers.UDPPort
	ProxyPort uint16
}

// SocksLocalRouter handles the routing of SOCKS traffic locally.
type SocksLocalRouter struct {
	sync.Mutex // Serializes starting, stopping, network changes and the use of staticFilter. The packet callback must not take it, because Stop waits for the callback.
	*A.NdisApi // API instance for interacting with the NDIS API.

	tcpConnections map[string]TCPPortMapping // Map to store TCP port mappings.
	udpEndpoints   map[string]UDPPortMapping // Map to store UDP port mappings.

	tcpMutex sync.RWMutex // Mutex for TCP map
	udpMutex sync.RWMutex // Mutex for UDP map

	ctx    context.Context // Context and cancel function for managing the router's lifecycle.
	cancel context.CancelFunc
	wg     sync.WaitGroup // WaitGroup to manage goroutines.

	proxyMutex   sync.RWMutex        // Mutex for the proxy servers and their names. Never held while waiting for the filter.
	proxyServers []*TransparentProxy // List of proxy servers managed by this router.
	nameToProxy  map[string]int      // Map to associate process names with proxy indices.

	ifNotifyHandle windows.Handle
	ifIndex        int // Index of the network interface used.
	adapters       *A.TcpAdapterList
	defaultAdapter *N.NetworkAdapterInfo

	processLookup *N.ProcessLookup // Process lookup instance.

	filter       *D.QueuedPacketFilter // Packet filter instance.
	staticFilter *D.StaticFilters      // Static filter instance.

	isActive bool // Boolean to track the active status of the router.
}

// NewSocksLocalRouter creates a new instance of SocksLocalRouter.
func NewSocksLocalRouter(api *A.NdisApi, debug bool) (*SocksLocalRouter, error) {
	// Get adapter information
	adapters, err := api.GetTcpipBoundAdaptersInfo()
	if err != nil {
		return nil, err
	}

	// Create context with cancel function
	ctx, cancel := context.WithCancel(context.Background())

	// Initialize SocksLocalRouter
	socksLocalRouter := &SocksLocalRouter{
		NdisApi: api,

		ctx:    ctx,
		cancel: cancel,

		nameToProxy: make(map[string]int),

		tcpConnections: make(map[string]TCPPortMapping),
		udpEndpoints:   make(map[string]UDPPortMapping),

		processLookup: N.NewProcessLookup(),

		adapters: adapters,

		isActive: false,
	}

	// Create packet filter
	filter, err := D.NewQueuedPacketFilter(ctx, api, socksLocalRouter.adapters, nil, func(handle A.Handle, b *A.IntermediateBuffer) A.FilterAction {
		packet := gopacket.NewPacket(b.Buffer[:], layers.LayerTypeEthernet, gopacket.Default)

		ethernetLayer := packet.Layer(layers.LayerTypeEthernet)
		if ethernetLayer == nil {
			return A.FilterActionPass
		}
		ethernet := ethernetLayer.(*layers.Ethernet)
		if ethernet.EthernetType != layers.EthernetTypeIPv4 && ethernet.EthernetType != layers.EthernetTypeIPv6 {
			return A.FilterActionPass
		}

		ipv4Layer := packet.Layer(layers.LayerTypeIPv4)

		if ipv4Layer != nil {
			ip, _ := ipv4Layer.(*layers.IPv4)

			switch ip.Protocol {
			case layers.IPProtocolTCP:
				tcp := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)

				src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.SrcIP)), uint16(tcp.SrcPort))
				dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.DstIP)), uint16(tcp.DstPort))

				var proxyPort uint16
				var redirected bool = false
				if tcp.SYN && !tcp.ACK {
					processInfo, err := socksLocalRouter.processLookup.FindProcessInfo(ctx, false, src, dst, false)
					if err == nil {
						proxyPort = socksLocalRouter.GetProxyPortTCP(processInfo)
						if proxyPort != 0 {
							log.Printf("[TCP] %s - %s -> %s (Redirected)", filepath.Base(processInfo.PathName), src.String(), dst.String())

							connName := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.DstIP)), uint16(tcp.SrcPort)).String()

							socksLocalRouter.tcpMutex.Lock()
							if _, loaded := socksLocalRouter.tcpConnections[connName]; loaded {
								redirected = true
							} else {
								socksLocalRouter.tcpConnections[connName] = TCPPortMapping{
									DstIP:     ip.DstIP,
									DstPort:   tcp.DstPort,
									ProxyPort: proxyPort,
								}
								redirected = true
							}
							socksLocalRouter.tcpMutex.Unlock()
						}
					}
				} else {
					connName := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.DstIP)), uint16(tcp.SrcPort)).String()

					socksLocalRouter.tcpMutex.RLock()
					it, exists := socksLocalRouter.tcpConnections[connName]
					socksLocalRouter.tcpMutex.RUnlock()
					if exists {
						if tcp.RST || tcp.FIN {
							socksLocalRouter.tcpMutex.Lock()
							delete(socksLocalRouter.tcpConnections, connName)
							socksLocalRouter.tcpMutex.Unlock()

							log.Printf("[TCP] %s - %s (Closed)", src.String(), dst.String())
						}

						redirected = true
						proxyPort = it.ProxyPort
					}
				}

				if redirected {
					// Swap Ethernet addresses
					ethernet.SrcMAC, ethernet.DstMAC = ethernet.DstMAC, ethernet.SrcMAC
					// Swap IP addresses
					ip.DstIP, ip.SrcIP = ip.SrcIP, ip.DstIP
					// Change destination port to the transparent proxy
					tcp.DstPort = layers.TCPPort(proxyPort)
					// Compute checksums & serialize the packet
					tcp.SetNetworkLayerForChecksum(ip)
					serializePacket(b, packet)

					return A.FilterActionRedirect
				} else if socksLocalRouter.IsTCPProxyPort(tcp.SrcPort) {
					connName := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.DstIP)), uint16(tcp.DstPort)).String()

					socksLocalRouter.tcpMutex.Lock()
					it, exists := socksLocalRouter.tcpConnections[connName]
					if !exists {
						socksLocalRouter.tcpMutex.Unlock()
						return A.FilterActionPass
					}

					if tcp.RST || tcp.FIN {
						delete(socksLocalRouter.tcpConnections, connName)
						log.Printf("[TCP] %s - %s (Closed)", src.String(), dst.String())
					}
					socksLocalRouter.tcpMutex.Unlock()

					// Redirect the packet back to the original destination
					tcp.SrcPort = layers.TCPPort(it.DstPort)
					// Swap Ethernet addresses
					ethernet.SrcMAC, ethernet.DstMAC = ethernet.DstMAC, ethernet.SrcMAC
					// Swap IP addresses
					ip.DstIP, ip.SrcIP = ip.SrcIP, ip.DstIP
					// Compute checksums & serialize the packet
					tcp.SetNetworkLayerForChecksum(ip)
					serializePacket(b, packet)

					return A.FilterActionRedirect
				}
				break
			case layers.IPProtocolUDP:
				udp := packet.Layer(layers.LayerTypeUDP).(*layers.UDP)

				src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.SrcIP)), uint16(udp.SrcPort))
				dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.DstIP)), uint16(udp.DstPort))

				// Skip broadcast and multicast UDP packets
				if ip.DstIP.IsMulticast() || ip.DstIP.Equal(net.IPv4bcast) {
					return A.FilterActionPass
				}

				var proxyPort uint16
				var redirected bool = false

				endpoint := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.DstIP)), uint16(udp.SrcPort)).String()
				socksLocalRouter.udpMutex.RLock()
				it, exists := socksLocalRouter.udpEndpoints[endpoint]
				socksLocalRouter.udpMutex.RUnlock()

				// Check if this is a new endpoint
				if !exists {
					processInfo, err := socksLocalRouter.processLookup.FindProcessInfo(ctx, true, src, dst, false)
					if err != nil {
						return A.FilterActionPass
					}

					proxyPort = socksLocalRouter.GetProxyPortUDP(processInfo)
					if proxyPort != 0 {
						log.Printf("[UDP] %s - %s -> %s", filepath.Base(processInfo.PathName), src.String(), dst.String())

						socksLocalRouter.udpMutex.Lock()
						if _, loaded := socksLocalRouter.udpEndpoints[endpoint]; !loaded {
							socksLocalRouter.udpEndpoints[endpoint] = UDPPortMapping{
								DstIP:     ip.DstIP,
								DstPort:   udp.DstPort,
								ProxyPort: proxyPort,
							}
						}
						socksLocalRouter.udpMutex.Unlock()

						redirected = true
					}
				} else {
					redirected = true
					proxyPort = it.ProxyPort
				}

				if redirected {
					// Swap Ethernet addresses
					ethernet.SrcMAC, ethernet.DstMAC = ethernet.DstMAC, ethernet.SrcMAC
					// Swap IP addresses
					ip.DstIP, ip.SrcIP = ip.SrcIP, ip.DstIP
					// Change destination port to the transparent proxy
					udp.DstPort = layers.UDPPort(proxyPort)
					// Compute checksums & serialize the packet
					udp.SetNetworkLayerForChecksum(ip)
					serializePacket(b, packet)

					return A.FilterActionRedirect
				} else if socksLocalRouter.IsUDPProxyPort(udp.SrcPort) {
					dstEndpoint := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.DstIP)), uint16(udp.DstPort)).String()

					socksLocalRouter.udpMutex.Lock()
					it, exists := socksLocalRouter.udpEndpoints[dstEndpoint]
					if !exists {
						socksLocalRouter.udpMutex.Unlock()
						return A.FilterActionPass
					}
					socksLocalRouter.udpMutex.Unlock()

					// Redirect the packet back to the original destination
					udp.SrcPort = layers.UDPPort(it.DstPort)
					// Swap Ethernet addresses
					ethernet.SrcMAC, ethernet.DstMAC = ethernet.DstMAC, ethernet.SrcMAC
					// Swap IP addresses
					ip.DstIP, ip.SrcIP = ip.SrcIP, ip.DstIP
					// Compute checksums & serialize the packet
					udp.SetNetworkLayerForChecksum(ip)
					serializePacket(b, packet)

					return A.FilterActionRedirect
				}
			}
		}

		return A.FilterActionPass
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create the packet filter: %v", err)
	}

	socksLocalRouter.filter = filter

	// Get static filter and add ICMP filter
	staticFilter, err := D.NewStaticFilters(api, true, true)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to get static filter: %v", err)
	}

	// Add the ICMP filter to the static filters list and apply all filters
	err = staticFilter.AddFilterBack(&D.Filter{
		Action:             A.FilterActionPass,
		Direction:          D.PacketDirectionBoth,
		SourceAddress:      net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		DestinationAddress: net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		Protocol:           1, // ICMP protocol
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to add the ICMP filter: %v", err)
	}

	socksLocalRouter.staticFilter = staticFilter

	return socksLocalRouter, nil
}

// Close stops the router and resets the static filter. If the router cannot be stopped, it stays active, and the
// static filter is not reset, because the proxies still need it. Close can be called again to retry.
func (s *SocksLocalRouter) Close() error {
	s.Lock()
	defer s.Unlock()

	if s.isActive {
		if err := s.stop(); err != nil {
			return err
		}
	}
	if s.staticFilter != nil {
		return s.staticFilter.Close()
	}
	return nil
}

// Start activates the router and its proxy servers.
func (s *SocksLocalRouter) Start() error {
	s.Lock()
	defer s.Unlock()

	if s.isActive {
		return fmt.Errorf("SocksLocalRouter is already active")
	}

	for _, server := range s.servers() {
		s.wg.Add(1)
		go func(server *TransparentProxy) {
			defer s.wg.Done()
			if err := server.Start(s.ctx); err != nil {
				log.Printf("failed to start proxy server: %v", err)
			}
		}(server)
	}

	err := s.updateNetworkConfiguration()
	if err == nil {
		err = s.filter.StartFilter(int(s.ifIndex))
	}
	if err != nil {
		// Stop the proxy servers again.
		s.cancel()
		s.wg.Wait()
		for _, server := range s.servers() {
			server.Stop() // closes a listener that is left if the other one could not be opened
		}
		return fmt.Errorf("Failed to start filter: %v", err)
	}
	log.Println("Filter engine has been started using adapter: ", s.defaultAdapter.Name)

	// Register for network interface change notifications
	handle, err := N.NotifyIpInterfaceChange(s.ipInterfaceChangedCallback, 0, true)
	if err != nil {
		log.Println(fmt.Errorf("NotifyIpInterfaceChange failed: %v", err))
	} else {
		s.ifNotifyHandle = handle
	}

	s.isActive = true
	return nil
}

// Stop deactivates the router and its proxy servers. If the packet filter cannot restore the adapter, the router
// stays active, because the filter still redirects connections to the proxy servers. Stop can be called again then.
func (s *SocksLocalRouter) Stop() error {
	s.Lock()
	defer s.Unlock()

	if !s.isActive {
		return fmt.Errorf("SocksLocalRouter is already stopped")
	}
	return s.stop()
}

// stop requires the lock to be held and the router to be active.
func (s *SocksLocalRouter) stop() error {
	if err := s.closeFilter(); err != nil {
		return fmt.Errorf("Failed to close filter: %w", err)
	}

	// Cancel network interface change notifications.
	if s.ifNotifyHandle != 0 {
		if err := N.CancelMibChangeNotify2(s.ifNotifyHandle); err != nil {
			log.Println(fmt.Errorf("CancelMibChangeNotify2 failed: %v", err))
		}
		s.ifNotifyHandle = 0
	}

	for _, server := range s.servers() {
		server.Stop()
	}

	s.cancel()
	s.wg.Wait()

	s.isActive = false
	return nil
}

// closeFilter closes the packet filter. It only returns an error if the filter is still running afterwards, and not
// if it was not running at all, for example because it could not be restarted after a network change.
func (s *SocksLocalRouter) closeFilter() error {
	if err := s.filter.Close(); err != nil && s.filter.GetFilterState() == D.FilterStateRunning {
		return err
	}
	return nil
}

// servers returns a snapshot of the proxy servers.
func (s *SocksLocalRouter) servers() []*TransparentProxy {
	s.proxyMutex.RLock()
	defer s.proxyMutex.RUnlock()
	return append([]*TransparentProxy(nil), s.proxyServers...)
}

// IsDriverLoaded checks if the NDIS driver is loaded.
func (s *SocksLocalRouter) IsDriverLoaded() bool {
	return s.NdisApi.IsDriverLoaded()
}

// AddSocks5Proxy adds a new SOCKS5 proxy to the router. If it fails, it removes the static filters that it has added.
func (s *SocksLocalRouter) AddSocks5Proxy(endpoint *string) (int, error) {
	dialer, err := socks5.NewDialer(*endpoint)
	if err != nil {
		return -1, fmt.Errorf("failed to parse endpoint: %v", err)
	}

	endpointIP, endpointPort, err := parseEndpoint(dialer.ProxyAddress)
	if err != nil {
		return -1, fmt.Errorf("failed to parse endpoint: %v", err)
	}

	// Construct filter objects for the TCP and UDP traffic to and from the proxy server
	// These filters are used to decide which packets to pass or drop
	// They are configured to match packets based on their source/destination IP and port numbers
	// and their protocol (TCP or UDP)
	if err := s.addStaticFilters([]*D.Filter{
		{
			Action:             A.FilterActionPass,
			Direction:          D.PacketDirectionOut,
			SourceAddress:      net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			DestinationAddress: net.IPNet{IP: endpointIP.IP, Mask: net.CIDRMask(32, 32)},
			Protocol:           syscall.IPPROTO_TCP,
			DestinationPort:    [2]uint16{uint16(endpointPort), uint16(endpointPort)},
		},
		{
			Action:             A.FilterActionPass,
			Direction:          D.PacketDirectionIn,
			SourceAddress:      net.IPNet{IP: endpointIP.IP, Mask: net.CIDRMask(32, 32)},
			DestinationAddress: net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			Protocol:           syscall.IPPROTO_TCP,
			SourcePort:         [2]uint16{uint16(endpointPort), uint16(endpointPort)},
		},
		{
			Action:             A.FilterActionPass,
			Direction:          D.PacketDirectionOut,
			SourceAddress:      net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			DestinationAddress: net.IPNet{IP: endpointIP.IP, Mask: net.CIDRMask(32, 32)},
			Protocol:           syscall.IPPROTO_UDP,
			DestinationPort:    [2]uint16{uint16(endpointPort), uint16(endpointPort)},
		},
		{
			Action:             A.FilterActionPass,
			Direction:          D.PacketDirectionIn,
			SourceAddress:      net.IPNet{IP: endpointIP.IP, Mask: net.CIDRMask(32, 32)},
			DestinationAddress: net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			Protocol:           syscall.IPPROTO_UDP,
			SourcePort:         [2]uint16{uint16(endpointPort), uint16(endpointPort)},
		},
	}); err != nil {
		return -1, fmt.Errorf("failed to add the static filters for %s: %w", dialer.ProxyAddress, err)
	}

	// Create and add new transparent proxy
	transparentProxy := NewTransparentProxy(0, dialer,
		func(conn net.Conn) (net.IP, layers.TCPPort, error) { // tcp
			s.tcpMutex.RLock()
			value, ok := s.tcpConnections[conn.RemoteAddr().String()]
			s.tcpMutex.RUnlock()

			if !ok {
				return net.IPv4zero, 0, fmt.Errorf("could not find original destination")
			}

			return value.DstIP, value.DstPort, nil
		},
		func(addr net.Addr) (net.IP, layers.UDPPort, error) { // udp
			s.udpMutex.RLock()
			value, ok := s.udpEndpoints[addr.String()]
			s.udpMutex.RUnlock()

			if !ok {
				return net.IPv4zero, 0, fmt.Errorf("could not find original destination")
			}

			return value.DstIP, value.DstPort, nil
		})

	s.proxyMutex.Lock()
	defer s.proxyMutex.Unlock()
	s.proxyServers = append(s.proxyServers, transparentProxy)

	return len(s.proxyServers) - 1, nil
}

// addStaticFilters adds either all of the filters or none of them. A filter that cannot be removed again is part of
// the returned error. It stays in the list and in the driver until the router is closed.
func (s *SocksLocalRouter) addStaticFilters(filters []*D.Filter) error {
	s.Lock()
	defer s.Unlock()

	before := len(s.staticFilter.Filters)
	for _, filter := range filters {
		err := s.staticFilter.AddFilterBack(filter)
		if err == nil {
			continue
		}
		for i := len(s.staticFilter.Filters) - 1; i >= before; i-- {
			if removeErr := s.staticFilter.RemoveFilter(i); removeErr != nil {
				err = errors.Join(err, fmt.Errorf("failed to remove a filter that was added before: %w", removeErr))
			}
		}
		return err
	}
	return nil
}

// AssociateProcessNameToProxy associates a process name with a proxy ID.
func (s *SocksLocalRouter) AssociateProcessNameToProxy(processName string, proxyID int) error {
	s.proxyMutex.Lock()
	defer s.proxyMutex.Unlock()

	if proxyID >= len(s.proxyServers) {
		return fmt.Errorf("AssociateProcessNameToProxy: proxy index is out of range")
	}
	s.nameToProxy[processName] = proxyID

	return nil
}

// GetProxyPortTCP retrieves the TCP proxy port for a given process.
func (s *SocksLocalRouter) GetProxyPortTCP(process *N.ProcessInfo) uint16 {
	s.proxyMutex.RLock()
	defer s.proxyMutex.RUnlock()

	for name, proxyID := range s.nameToProxy {
		if strings.Contains(process.PathName, name) {
			if proxyID < len(s.proxyServers) && s.proxyServers[proxyID] != nil {
				return s.proxyServers[proxyID].GetLocalTcpProxyPort()
			}
		}
	}

	return 0
}

// GetProxyPortUDP retrieves the UDP proxy port for a given process.
func (s *SocksLocalRouter) GetProxyPortUDP(process *N.ProcessInfo) uint16 {
	s.proxyMutex.RLock()
	defer s.proxyMutex.RUnlock()

	for name, proxyID := range s.nameToProxy {
		if strings.Contains(process.PathName, name) {
			if proxyID < len(s.proxyServers) && s.proxyServers[proxyID] != nil {
				return s.proxyServers[proxyID].GetLocalUdpProxyPort()
			}
		}
	}

	return 0
}

// IsTCPProxyPort checks if a given port is used by any TCP proxy.
func (s *SocksLocalRouter) IsTCPProxyPort(port layers.TCPPort) bool {
	s.proxyMutex.RLock()
	defer s.proxyMutex.RUnlock()

	for _, server := range s.proxyServers {
		if server.GetLocalTcpProxyPort() == uint16(port) {
			return true
		}
	}
	return false
}

// IsUDPProxyPort checks if a given port is used by any UDP proxy.
func (s *SocksLocalRouter) IsUDPProxyPort(port layers.UDPPort) bool {
	s.proxyMutex.RLock()
	defer s.proxyMutex.RUnlock()

	for _, server := range s.proxyServers {
		if server.GetLocalUdpProxyPort() == uint16(port) {
			return true
		}
	}
	return false
}

// updateNetworkConfiguration updates the network configuration based on the current state of the IP interfaces.
func (s *SocksLocalRouter) updateNetworkConfiguration() error {
	// Attempts to reconfigure the filter. If it fails, logs an error.
	if err := s.filter.Reconfigure(); err != nil {
		log.Println("Failed to update WinpkFilter network interfaces:", err)
	}

	adapterInfo, adapters, err := N.GetNetworkAdapterInfo(s.NdisApi)
	if err != nil {
		return fmt.Errorf("failed to get network adapter info: %v", err)
	}
	if len(adapterInfo) == 0 {
		return errors.New("no network adapters found")
	}
	s.adapters = adapters
	selectedAdapter := adapterInfo[0]

	defaultAdapter, err := N.GetBestInterface(adapterInfo, "8.8.8.8")
	if err != nil {
		log.Println(fmt.Printf("Failed to find best network adapter: %v\n Using very first adapter: %s", err, selectedAdapter.Name))
	} else {
		selectedAdapter = defaultAdapter

		log.Println("Detected default interface: ", defaultAdapter.Name)
	}

	s.ifIndex = selectedAdapter.AdapterIndex
	s.defaultAdapter = selectedAdapter

	return nil
}

// This is a callback function to handle changes in the IP interface, typically invoked when there are network changes.
// Stop waits for it while holding the lock, so the work is done in the background.
func (s *SocksLocalRouter) ipInterfaceChangedCallback(callerContext uintptr, row *windows.MibIpInterfaceRow, notificationType N.MibNotificationType) uintptr {
	go s.followDefaultAdapter()
	return 0
}

// followDefaultAdapter restarts the filter if the default network adapter has changed.
func (s *SocksLocalRouter) followDefaultAdapter() {
	s.Lock()
	defer s.Unlock()

	if !s.isActive {
		return
	}

	adapterInfo, _, err := N.GetNetworkAdapterInfo(s.NdisApi)
	if err != nil {
		log.Println(fmt.Errorf("Failed to get network adapter info: %v", err))
		return
	}

	defaultAdapter, err := N.GetBestInterface(adapterInfo, "8.8.8.8")
	if err != nil {
		log.Println(fmt.Errorf("IP Interface changed: no internet available: %v", err))
		return
	}

	if defaultAdapter.AdapterIndex == s.ifIndex {
		// nothing has changed
		return
	}

	if err := s.closeFilter(); err != nil {
		// The previous adapter is still filtered. It is tried again on the next change.
		log.Println(fmt.Errorf("Failed to close filter: %v", err))
		return
	}
	err = s.updateNetworkConfiguration()
	if err == nil {
		err = s.filter.StartFilter(int(s.ifIndex))
	}
	if err != nil {
		log.Println(fmt.Errorf("Failed to restart filter: %v", err))
		s.ifIndex = -1 // try again on the next change
	}
}

func serializePacket(b *A.IntermediateBuffer, packet gopacket.Packet) {
	opts := gopacket.SerializeOptions{
		FixLengths:       false,
		ComputeChecksums: true,
	}
	buffer := gopacket.NewSerializeBuffer()
	err := gopacket.SerializePacket(buffer, opts, packet)
	if err != nil {
		fmt.Println(fmt.Errorf("Could not serialize modified packet: %s", err))
		return
	}

	serializedBytes := buffer.Bytes()
	copySize := len(serializedBytes)
	copy(b.Buffer[:copySize], serializedBytes[:copySize])
}

// parseEndpoint parses an endpoint string into an IP address and port.
func parseEndpoint(endpoint string) (*net.IPAddr, uint16, error) {
	pos := strings.LastIndex(endpoint, ":")
	if pos == -1 {
		return nil, 0, fmt.Errorf("invalid endpoint format")
	}

	// Extract and validate the IP address.
	ipStr := endpoint[:pos]
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return nil, 0, fmt.Errorf("invalid IP address")
	}

	// Extract and validate the port number.
	portStr := endpoint[pos+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, 0, fmt.Errorf("invalid port number")
	}

	return &net.IPAddr{IP: ip}, uint16(port), nil
}
