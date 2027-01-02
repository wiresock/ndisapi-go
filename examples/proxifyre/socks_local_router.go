//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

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

	proxyMutex   sync.RWMutex        // Mutex for the proxy servers and their names. Never held while waiting for the filter.
	proxyServers []*TransparentProxy // List of proxy servers managed by this router.
	nameToProxy  map[string]int      // Map to associate process names with proxy indices.

	ifNotifyHandle windows.Handle
	ifIndex        int // Index of the default adapter in the list of the filter.
	adapters       *A.TcpAdapterList
	defaultAdapter *N.NetworkAdapterInfo
	filtered       *N.NetworkAdapter // The adapter of the running filter, or nil. See isFiltering.
	retry          *time.Timer       // Follows the default adapter again after a failure.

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

	socksLocalRouter.staticFilter = staticFilter

	// Add the ICMP filter to the static filters list and apply all filters
	err = socksLocalRouter.addStaticFilters([]*D.Filter{{
		Action:             A.FilterActionPass,
		Direction:          D.PacketDirectionBoth,
		SourceAddress:      net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		DestinationAddress: net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		Protocol:           1, // ICMP protocol
	}})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to add the ICMP filter: %v", err)
	}

	return socksLocalRouter, nil
}

// Close stops the router and removes its static filters. If the router cannot be stopped, it stays active, and the
// static filters are not removed, because the proxies still need them. Close can be called again to retry.
func (s *SocksLocalRouter) Close() error {
	s.Lock()
	defer s.Unlock()

	if s.isActive {
		if err := s.stop(); err != nil {
			return err
		}
	}
	if s.staticFilter != nil {
		// The list only has the filters of this router. StaticFilters.Close would also remove those of others.
		if err := s.staticFilter.RemoveFiltersIf(func(*D.Filter) bool { return true }); err != nil {
			return fmt.Errorf("failed to remove the static filters: %w", err)
		}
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

	if err := s.ctx.Err(); err != nil {
		return fmt.Errorf("SocksLocalRouter was stopped before: %v", err)
	}

	// The proxy servers have to be ready before connections are redirected to them.
	for i, server := range s.servers() {
		if err := server.Start(s.ctx); err != nil {
			s.stopServers()
			return fmt.Errorf("failed to start proxy server %d: %v", i, err)
		}
	}

	if err := s.startFilter(); err != nil {
		s.stopServers()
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

	if s.retry != nil {
		s.retry.Stop()
	}

	s.stopServers()
	s.cancel()

	s.isActive = false
	return nil
}

// stopServers stops all proxy servers, including those that were not started.
func (s *SocksLocalRouter) stopServers() {
	for _, server := range s.servers() {
		server.Stop()
	}
}

// startFilter starts the packet filter on the default adapter.
func (s *SocksLocalRouter) startFilter() error {
	if err := s.updateNetworkConfiguration(); err != nil {
		return err
	}
	if err := s.filter.StartFilter(s.ifIndex); err != nil {
		return err
	}
	s.filtered = s.filter.GetInterfaceList()[s.ifIndex]
	return nil
}

// closeFilter closes the packet filter. It only returns an error if the filter is still running afterwards, and not
// if it was not running at all, for example because it could not be restarted after a network change.
func (s *SocksLocalRouter) closeFilter() error {
	if err := s.filter.Close(); err != nil && s.filter.GetFilterState() == D.FilterStateRunning {
		return err
	}
	s.filtered = nil
	return nil
}

// isFiltering asks the driver whether the outgoing packets of the adapter still go through the filter. Other modes do not
// redirect any connections. If the mode is not known, it returns false, so that the filter is restarted.
func (s *SocksLocalRouter) isFiltering() bool {
	if s.filtered == nil {
		return false
	}
	mode := A.AdapterMode{AdapterHandle: s.filtered.GetAdapter()}
	return s.NdisApi.GetAdapterMode(&mode) == nil && mode.Flags&A.MSTCP_FLAG_SENT_TUNNEL != 0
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
	dialer, endpointIP, endpointPort, err := parseProxy(*endpoint)
	if err != nil {
		return -1, err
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
// the returned error. It stays in the list and in the driver until the router is closed. The driver also removes the
// filters when the process exits, so nothing is left if it is killed.
func (s *SocksLocalRouter) addStaticFilters(filters []*D.Filter) error {
	s.Lock()
	defer s.Unlock()

	before := len(s.staticFilter.Filters)
	for _, filter := range filters {
		filter.ProcessID = uint64(os.Getpid())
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

// updateNetworkConfiguration updates the adapters of the filter and selects the default one. The filter must not be
// running.
func (s *SocksLocalRouter) updateNetworkConfiguration() error {
	for attempt := 0; attempt < 3; attempt++ {
		// Without this, the filter would go on with outdated adapters.
		if err := s.filter.Reconfigure(); err != nil {
			return fmt.Errorf("failed to update the adapters of the filter: %v", err)
		}

		adapterInfo, adapters, err := N.GetNetworkAdapterInfo(s.NdisApi)
		if err != nil {
			return fmt.Errorf("failed to get network adapter info: %v", err)
		}
		if len(adapterInfo) == 0 {
			return errors.New("no network adapters found")
		}
		selectedAdapter := adapterInfo[0]

		defaultAdapter, err := N.GetBestInterface(adapterInfo, "8.8.8.8")
		if err != nil {
			log.Printf("Failed to find best network adapter: %v\n Using very first adapter: %s", err, selectedAdapter.Name)
		} else {
			selectedAdapter = defaultAdapter

			log.Println("Detected default interface: ", defaultAdapter.Name)
		}

		// The adapters may have changed between the two queries, so an index of the second list may belong to another
		// adapter in the one of the filter.
		for i, adapter := range s.filter.GetInterfaceList() {
			if isSameAdapter(adapter, selectedAdapter, adapters) {
				s.adapters = adapters
				s.ifIndex = i
				s.defaultAdapter = selectedAdapter
				return nil
			}
		}
	}
	return errors.New("the network adapters keep changing")
}

// isSameAdapter reports whether an adapter of the filter is the given one from another list. The driver may use a
// handle again for another adapter, so the name has to match as well.
func isSameAdapter(adapter *N.NetworkAdapter, info *N.NetworkAdapterInfo, adapters *A.TcpAdapterList) bool {
	return adapter.GetAdapter() == info.AdapterHandle &&
		adapter.InternalName == strings.TrimRight(string(adapters.AdapterNameList[info.AdapterIndex][:]), "\x00")
}

// This is a callback function to handle changes in the IP interface, typically invoked when there are network changes.
// Stop waits for it while holding the lock, so the work is done in the background.
func (s *SocksLocalRouter) ipInterfaceChangedCallback(callerContext uintptr, row *windows.MibIpInterfaceRow, notificationType N.MibNotificationType) uintptr {
	go s.followDefaultAdapter()
	return 0
}

// followDefaultAdapter restarts the filter if the default network adapter has changed. If this fails, it is tried
// again after 5 seconds, and then less and less often, because the traffic may not be filtered until then.
func (s *SocksLocalRouter) followDefaultAdapter() {
	s.tryDefaultAdapter(5 * time.Second)
}

// tryDefaultAdapter tries to follow the default adapter now, and again after the given delay if this fails.
func (s *SocksLocalRouter) tryDefaultAdapter(delay time.Duration) {
	s.Lock()
	defer s.Unlock()

	if !s.isActive {
		return
	}
	if s.retry != nil {
		s.retry.Stop()
	}
	if err := s.switchToDefaultAdapter(); err != nil {
		log.Println(fmt.Errorf("Failed to follow the default network adapter: %v", err))
		next := 2 * delay
		if next > time.Minute {
			next = time.Minute
		}
		s.retry = time.AfterFunc(delay, func() { s.tryDefaultAdapter(next) })
	}
}

// switchToDefaultAdapter requires the lock to be held and the router to be active. It only returns nil if the
// default adapter is filtered, or if there is none at the moment and another one is still filtered.
func (s *SocksLocalRouter) switchToDefaultAdapter() error {
	adapterInfo, adapters, err := N.GetNetworkAdapterInfo(s.NdisApi)
	if err != nil {
		return fmt.Errorf("failed to get network adapter info: %v", err)
	}

	defaultAdapter, err := N.GetBestInterface(adapterInfo, "8.8.8.8")
	if err != nil {
		if !s.isFiltering() || errors.Is(err, N.ErrAdapterNotListed) {
			// The driver may list the adapter without another change of the IP interface.
			return fmt.Errorf("failed to find the default adapter: %w", err)
		}
		// There will be another change when it is back.
		log.Println(fmt.Errorf("IP Interface changed: no internet available: %v", err))
		return nil
	}

	// A filter that could not be closed completely is still there, but its adapter may not be filtered any more.
	if s.isFiltering() && isSameAdapter(s.filtered, defaultAdapter, adapters) {
		// nothing has changed
		return nil
	}

	// If this fails, the filter is still running, and the proxies are still needed.
	if err := s.closeFilter(); err != nil {
		return fmt.Errorf("failed to close filter: %v", err)
	}
	if err := s.startFilter(); err != nil {
		return err
	}
	if !isSameAdapter(s.filtered, defaultAdapter, adapters) {
		// It was not available any more, or has changed again.
		return fmt.Errorf("the filter has been started on %s instead of %s", s.defaultAdapter.Name, defaultAdapter.Name)
	}
	return nil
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

// parseProxy parses the URL of a SOCKS5 proxy.
func parseProxy(endpoint string) (*socks5.Dialer, *net.IPAddr, uint16, error) {
	dialer, err := socks5.NewDialer(endpoint)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to parse endpoint: %v", err)
	}
	ip, port, err := parseEndpoint(dialer.ProxyAddress)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("failed to parse endpoint: %v", err)
	}
	return dialer, ip, port, nil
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
