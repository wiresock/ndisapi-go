//go:build windows

package ndisapi

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const RAS_LINK_BUFFER_LENGTH = 2048

// RASLinkInfo represents information for RAS links
type RASLinkInfo struct {
	// Zero indicates no change from the speed returned when the protocol called NdisRequest with OID_GEN_LINK_SPEED.
	LinkSpeed uint32 // Link speed in units of 100 bps

	// Specifies the maximum number of bytes per packet that the protocol can send over the network.
	// Zero indicates no change from the value returned when the protocol called NdisRequest with OID_GEN_MAXIMUM_TOTAL_SIZE.
	MaximumTotalSize uint32 // Maximum number of bytes per packet

	// Represents the address of the remote node on the link in Ethernet-style format. NDISWAN supplies this value.
	RemoteAddress [ETHER_ADDR_LENGTH]byte // Remote node address in Ethernet format

	// Represents the protocol-determined context for indications on this link in Ethernet-style format.
	LocalAddress [ETHER_ADDR_LENGTH]byte // Local node address in Ethernet format

	ProtocolBufferLength uint32 // Number of bytes in protocol buffer
	// Containing protocol-specific information supplied by a higher-level component that makes connections through NDISWAN
	// to the appropriate protocol(s). Maximum observed size is 600 bytes on Windows Vista, 1200 on Windows 10
	ProtocolBuffer [RAS_LINK_BUFFER_LENGTH]byte // protocol-specific information
}

const RAS_LINKS_MAX = 256

// RASLinks holds a collection of RAS link info
type RASLinks struct {
	NumberOfLinks uint32
	RASLinks      [RAS_LINKS_MAX]RASLinkInfo
}

// Static packet filter definitions

const (
	ETH_802_3_SRC_ADDRESS  = 0x00000001
	ETH_802_3_DEST_ADDRESS = 0x00000002
	ETH_802_3_PROTOCOL     = 0x00000004
)

// Eth8023Filter represents Ethernet 802.3 filter type
type Eth8023Filter struct {
	ValidFields        uint32
	SourceAddress      [ETHER_ADDR_LENGTH]byte
	DestinationAddress [ETHER_ADDR_LENGTH]byte
	Protocol           uint16
	Padding            uint16
}

const (
	IP_SUBNET_V4_TYPE = 0x00000001
	IP_RANGE_V4_TYPE  = 0x00000002
)

type IPv4Subnet struct {
	IP     uint32
	IPMask uint32
}

type IPv4Range struct {
	StartIP uint32
	EndIP   uint32
}

type IPv4Address struct {
	AddressType uint32
	union       [unsafe.Sizeof(IPv4Range{})]byte // To ensure the struct is packed exactly like the C++ union
}

func (a *IPv4Address) SetSubnet(subnet IPv4Subnet) {
	a.AddressType = IP_SUBNET_V4_TYPE
	copy(a.union[:], (*[unsafe.Sizeof(subnet)]byte)(unsafe.Pointer(&subnet))[:])
}

func (a *IPv4Address) SetRange(rng IPv4Range) {
	a.AddressType = IP_RANGE_V4_TYPE
	copy(a.union[:], (*[unsafe.Sizeof(rng)]byte)(unsafe.Pointer(&rng))[:])
}

func (a *IPv4Address) GetSubnet() *IPv4Subnet {
	if a.AddressType != IP_SUBNET_V4_TYPE {
		return nil
	}
	return (*IPv4Subnet)(unsafe.Pointer(&a.union[0]))
}

func (a *IPv4Address) GetRange() *IPv4Range {
	if a.AddressType != IP_RANGE_V4_TYPE {
		return nil
	}
	return (*IPv4Range)(unsafe.Pointer(&a.union[0]))
}

// IPv4AddressFromIP converts an IPv4 net.IPNet to an IPv4Address. An empty mask matches the single host.
// It returns nil if the address or the mask is not a valid IPv4 one.
func IPv4AddressFromIP(ipNet net.IPNet) *IPv4Address {
	if ipNet.IP == nil {
		return nil
	}

	ipv4 := ipNet.IP.To4()
	if ipv4 == nil {
		return nil
	}

	// Masks may be missing (a single host), IPv4, or an IPv4 mask in its 16-byte form.
	mask := ipNet.Mask
	switch len(mask) {
	case 0:
		mask = net.CIDRMask(32, 32)
	case net.IPv4len:
	case net.IPv6len:
		mask = mask[12:]
	default:
		return nil
	}
	ipMask := binary.LittleEndian.Uint32(mask)

	subnet := IPv4Subnet{
		IP:     binary.LittleEndian.Uint32(ipv4),
		IPMask: ipMask,
	}

	addr := &IPv4Address{}
	addr.SetSubnet(subnet)
	return addr
}

func IPv4AddressToIPNet(addr *IPv4Address) net.IPNet {
	switch addr.AddressType {
	case IP_SUBNET_V4_TYPE:
		subnet := addr.GetSubnet()
		if subnet == nil {
			return net.IPNet{}
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, subnet.IP)
		mask := make(net.IPMask, 4)
		binary.LittleEndian.PutUint32(mask, subnet.IPMask)
		return net.IPNet{IP: ip, Mask: mask}
	case IP_RANGE_V4_TYPE:
		rng := addr.GetRange()
		if rng == nil {
			return net.IPNet{}
		}
		ip := make(net.IP, 4)
		binary.LittleEndian.PutUint32(ip, rng.StartIP)
		mask := net.CIDRMask(32, 32) // Assuming a full mask for the range
		return net.IPNet{IP: ip, Mask: mask}
	default:
		return net.IPNet{}
	}
}

const (
	IP_V4_FILTER_SRC_ADDRESS  = 0x00000001
	IP_V4_FILTER_DEST_ADDRESS = 0x00000002
	IP_V4_FILTER_PROTOCOL     = 0x00000004
)

// IPv4Filter represents an IPv4 filter type
type IPv4Filter struct {
	ValidFields        uint32
	SourceAddress      IPv4Address
	DestinationAddress IPv4Address
	Protocol           uint8
	Padding            [3]uint8
}

const (
	IP_SUBNET_V6_TYPE = 0x00000001
	IP_RANGE_V6_TYPE  = 0x00000002
)

// IPv6AddressType represents the type of IPv6 address (subnet or range)
type IPv6AddressType uint32

const (
	IPv6AddressTypeSubnet IPv6AddressType = IP_SUBNET_V6_TYPE
	IPv6AddressTypeRange  IPv6AddressType = IP_RANGE_V6_TYPE
)

// IPv6Address is an interface for IPv6 address types
type IPv6Address struct {
	AddressType uint32
	union       [unsafe.Sizeof(IPv6Range{})]byte // To ensure the struct is packed exactly like the C++ union
}

func (a *IPv6Address) SetSubnet(subnet IPv6Subnet) {
	a.AddressType = IP_SUBNET_V6_TYPE
	copy(a.union[:], (*[unsafe.Sizeof(subnet)]byte)(unsafe.Pointer(&subnet))[:])
}

func (a *IPv6Address) SetRange(rng IPv6Range) {
	a.AddressType = IP_RANGE_V6_TYPE
	copy(a.union[:], (*[unsafe.Sizeof(rng)]byte)(unsafe.Pointer(&rng))[:])
}

func (a *IPv6Address) GetSubnet() *IPv6Subnet {
	if a.AddressType != IP_SUBNET_V6_TYPE {
		return nil
	}
	return (*IPv6Subnet)(unsafe.Pointer(&a.union[0]))
}

func (a *IPv6Address) GetRange() *IPv6Range {
	if a.AddressType != IP_RANGE_V6_TYPE {
		return nil
	}
	return (*IPv6Range)(unsafe.Pointer(&a.union[0]))
}

type IPv6 = [16]byte

// IPv6Subnet represents an IPv6 address with subnet mask
type IPv6Subnet struct {
	IP     IPv6
	IPMask IPv6
}

// GetType returns the type of IPv6 address (subnet)
func (s IPv6Subnet) GetType() IPv6AddressType {
	return IPv6AddressTypeSubnet
}

// IPv6Range represents an IP range in IPv6
type IPv6Range struct {
	StartIP IPv6
	EndIP   IPv6
}

// GetType returns the type of IPv6 address (range)
func (r IPv6Range) GetType() IPv6AddressType {
	return IPv6AddressTypeRange
}

// IPv6SubnetOrRange represents an IPv6 address which can be either a subnet or a range
type IPv6SubnetOrRange struct {
	AddressType IPv6AddressType
	Address     net.IP // To ensure the struct is packed exactly like the C++ union
}

// SetSubnet sets the IPv6SubnetOrRange to a subnet
func (a *IPv6SubnetOrRange) SetSubnet(subnet IPv6Subnet) {
	a.AddressType = IPv6AddressTypeSubnet
	copy(a.Address[:], (*[unsafe.Sizeof(subnet)]byte)(unsafe.Pointer(&subnet))[:])
}

// SetRange sets the IPv6SubnetOrRange to a range
func (a *IPv6SubnetOrRange) SetRange(rng IPv4Range) {
	a.AddressType = IPv6AddressTypeRange
	copy(a.Address[:], (*[unsafe.Sizeof(rng)]byte)(unsafe.Pointer(&rng))[:])
}

// IPv6AddressFromIP converts an IPv6 net.IPNet to an IPv6Address. An empty mask matches the single host.
// It returns nil if the address or the mask is not a valid IPv6 one.
func IPv6AddressFromIP(ipNet net.IPNet) *IPv6Address {
	if ipNet.IP == nil {
		return nil
	}

	ipv6 := ipNet.IP.To16()
	if ipv6 == nil {
		return nil
	}

	ipMask := ipNet.Mask
	switch len(ipMask) {
	case 0:
		ipMask = net.CIDRMask(128, 128)
	case net.IPv6len:
	default:
		return nil
	}

	subnet := IPv6Subnet{
		IP:     [16]byte{},
		IPMask: [16]byte{},
	}
	copy(subnet.IP[:], ipv6)
	copy(subnet.IPMask[:], ipMask)

	addr := &IPv6Address{}
	addr.SetSubnet(subnet)
	return addr
}

// IPv6AddressToIP converts an IPv6Address to a net.IP.
func IPv6AddressToIPNet(addr *IPv6Address) net.IPNet {
	switch addr.AddressType {
	case IP_SUBNET_V6_TYPE:
		subnet := addr.GetSubnet()
		if subnet == nil {
			return net.IPNet{}
		}
		ip := make(net.IP, 16)
		copy(ip, subnet.IP[:])
		mask := make(net.IPMask, 16)
		copy(mask, subnet.IPMask[:])
		return net.IPNet{IP: ip, Mask: mask}
	case IP_RANGE_V6_TYPE:
		rng := addr.GetRange()
		if rng == nil {
			return net.IPNet{}
		}
		ip := make(net.IP, 16)
		copy(ip, rng.StartIP[:])
		mask := net.CIDRMask(128, 128) // Assuming a full mask for the range
		return net.IPNet{IP: ip, Mask: mask}
	default:
		return net.IPNet{}
	}
}

const (
	IP_V6_FILTER_SRC_ADDRESS  = 0x00000001
	IP_V6_FILTER_DEST_ADDRESS = 0x00000002
	IP_V6_FILTER_PROTOCOL     = 0x00000004
)

// IPv6Filter represents an IPv6 filter type
type IPv6Filter struct {
	ValidFields        uint32
	SourceAddress      IPv6Address
	DestinationAddress IPv6Address
	Protocol           uint8
	Padding            [3]uint8
}

// PortRange represents a range of ports
type PortRange struct {
	StartRange uint16
	EndRange   uint16
}

const (
	TCPUDP_SRC_PORT  = 0x00000001
	TCPUDP_DEST_PORT = 0x00000002
	TCPUDP_TCP_FLAGS = 0x00000004
)

// TCPUDPFilter represents TCP and UDP filter criteria
type TCPUDPFilter struct {
	ValidFields     uint32
	SourcePort      PortRange
	DestinationPort PortRange
	TCPFlags        uint8
	Padding         [3]uint8
}

// ByteRange represents a range of bytes
type ByteRange struct {
	StartRange uint8
	EndRange   uint8
}

const (
	ICMP_TYPE = 0x00000001
	ICMP_CODE = 0x00000002
)

// ICMPFilter represents an ICMP filter criteria
type ICMPFilter struct {
	ValidFields uint32
	TypeRange   ByteRange
	CodeRange   ByteRange
}

// LayerFilter represents the type of IPv6 address (subnet or range)
type LayerFilter uint32

const (
	LayerFilterDataLink LayerFilter = iota
	LayerFilterNetwork
	LayerFilterTransport
)

const ETH_802_3 = 0x00000001

// DataLinkLayerFilter represents data link layer filter level
type DataLinkLayerFilter struct {
	Selector      uint32
	Eth8023Filter Eth8023Filter
}

const (
	IPV4 = 0x00000001
	IPV6 = 0x00000002
)

// NetworkLayerFilter represents network layer filter level
type NetworkLayerFilter struct {
	Selector uint32
	union    [unsafe.Sizeof(IPv6Filter{})]byte // To ensure the struct is packed exactly like the C++ union
}

// SetIPv4 sets the NetworkLayerFilter to an IPv4 filter
func (n *NetworkLayerFilter) SetIPv4(filter IPv4Filter) {
	n.Selector = IPV4
	copy(n.union[:], (*[unsafe.Sizeof(filter)]byte)(unsafe.Pointer(&filter))[:])
}

// SetIPv6 sets the NetworkLayerFilter to an IPv6 filter
func (n *NetworkLayerFilter) SetIPv6(filter IPv6Filter) {
	n.Selector = IPV6
	copy(n.union[:], (*[unsafe.Sizeof(filter)]byte)(unsafe.Pointer(&filter))[:])
}

// GetIPv4 gets the IPv4 filter from the NetworkLayerFilter
func (n *NetworkLayerFilter) GetIPv4() *IPv4Filter {
	if n.Selector != IPV4 {
		return nil
	}
	return (*IPv4Filter)(unsafe.Pointer(&n.union[0]))
}

// GetIPv6 gets the IPv6 filter from the NetworkLayerFilter
func (n *NetworkLayerFilter) GetIPv6() *IPv6Filter {
	if n.Selector != IPV6 {
		return nil
	}
	return (*IPv6Filter)(unsafe.Pointer(&n.union[0]))
}

const (
	TCPUDP = 0x00000001
	ICMP   = 0x00000002
)

// TransportLayerFilter represents transport layer filter level
type TransportLayerFilter struct {
	Selector uint32
	union    [unsafe.Sizeof(TCPUDPFilter{})]byte // To ensure the struct is packed exactly like the C++ union
}

// SetTCPUDP sets the TransportLayerFilter to a TCP/UDP filter
func (t *TransportLayerFilter) SetTCPUDP(filter TCPUDPFilter) {
	t.Selector = TCPUDP
	copy(t.union[:], (*[unsafe.Sizeof(filter)]byte)(unsafe.Pointer(&filter))[:])
}

// SetICMP sets the TransportLayerFilter to an ICMP filter
func (t *TransportLayerFilter) SetICMP(filter ICMPFilter) {
	t.Selector = ICMP
	copy(t.union[:], (*[unsafe.Sizeof(filter)]byte)(unsafe.Pointer(&filter))[:])
}

// GetTCPUDP gets the TCP/UDP filter from the TransportLayerFilter
func (t *TransportLayerFilter) GetTCPUDP() *TCPUDPFilter {
	if t.Selector != TCPUDP {
		return nil
	}
	return (*TCPUDPFilter)(unsafe.Pointer(&t.union[0]))
}

// GetICMP gets the ICMP filter from the TransportLayerFilter
func (t *TransportLayerFilter) GetICMP() *ICMPFilter {
	if t.Selector != ICMP {
		return nil
	}
	return (*ICMPFilter)(unsafe.Pointer(&t.union[0]))
}

const (
	FILTER_PACKET_PASS     = 0x00000001 // Pass packet if it matches the filter
	FILTER_PACKET_DROP     = 0x00000002 // Drop packet if it matches the filter
	FILTER_PACKET_REDIRECT = 0x00000003 // Redirect packet to WinpkFilter client application
	FILTER_PACKET_PASS_RDR = 0x00000004 // Pass the original packet and deliver a copy for observation in any adapter mode; the copy must not be reinjected
	FILTER_PACKET_DROP_RDR = 0x00000005 // Drop the original packet and deliver a copy for observation in any adapter mode; the copy must not be reinjected

	DATA_LINK_LAYER_VALID = 0x00000001 // Match packet against data link layer filter
	NETWORK_LAYER_VALID   = 0x00000002 // Match packet against network layer filter
	TRANSPORT_LAYER_VALID = 0x00000004 // Match packet against transport layer filter
	PROCESS_ID_VALID      = 0x00000008 // StaticFilter.ProcessID is valid
	FILTER_ID_VALID       = 0x00000010 // StaticFilter.UniqueFilterID is valid

	// STATIC_FILTER_ADAPTER_UNMAPPED is a reserved StaticFilter.Adapter value. The native SDK returns
	// it to 32-bit processes for adapters it cannot map, and no filter may be set with it.
	STATIC_FILTER_ADAPTER_UNMAPPED = 0xFFFFFFFF
)

// StaticFilter defines a static filter entry. Its size has changed in version 3.7.1 of the driver, so static
// filters do not work with older drivers.
type StaticFilter struct {
	Adapter        Handle
	DirectionFlags uint32
	FilterAction   uint32
	ValidFields    uint32

	LastReset  uint32
	PacketsIn  uint64
	BytesIn    uint64
	PacketsOut uint64
	BytesOut   uint64

	DataLinkFilter  DataLinkLayerFilter
	NetworkFilter   NetworkLayerFilter
	TransportFilter TransportLayerFilter

	// ProcessID is the process the filter belongs to if PROCESS_ID_VALID is set in ValidFields. The
	// driver removes the filter when the process exits.
	ProcessID uint64
	// UniqueFilterID identifies the filter for DeleteStaticFilterById if FILTER_ID_VALID is set in ValidFields.
	UniqueFilterID uint64
	Reserved       [4]uint64
}

// validateStaticFilter rejects filters that must not be sent to the driver, as the native SDK does.
func validateStaticFilter(filter *StaticFilter) error {
	if filter == nil {
		return windows.ERROR_INVALID_PARAMETER
	}
	if binary.LittleEndian.Uint64(filter.Adapter[:]) == STATIC_FILTER_ADAPTER_UNMAPPED {
		return windows.ERROR_INVALID_HANDLE
	}
	return nil
}

// StaticFilterTable represents a table of static filters
type InitialStaticFilterTable struct {
	TableSize     uint32
	Padding       uint32
	StaticFilters [AnySize]StaticFilter
}

// staticFilterTableHeaderSize is the byte offset at which the contiguous STATIC_FILTER array
// begins (past TableSize + Padding). Both the read path (GetPacketFilterTable) and the write
// path (marshalStaticFilterTable) key off this so the layout cannot drift if the header changes.
const staticFilterTableHeaderSize = unsafe.Offsetof(InitialStaticFilterTable{}.StaticFilters)

// StaticFilterTable represents a table of static filters
type StaticFilterTable struct {
	TableSize     uint32
	Padding       uint32
	StaticFilters []StaticFilter
}

// StaticFilterWithPosition represents a static filter with a specific insertion position.
//
// The native structure is packed: the filter immediately follows the position. On 64-bit targets Go
// aligns the filter to 8 bytes instead, so this type must not be sent to the driver as is.
type StaticFilterWithPosition struct {
	Position      uint32
	StaticFilters StaticFilter
}

// SetPacketFilterTable sets the static packet filter table for the Windows Packet Filter driver.
//
// StaticFilterTable.StaticFilters is a Go slice, so its in-memory layout is a 24-byte
// slice header (ptr/len/cap), not the contiguous STATIC_FILTER array the driver expects.
// Passing unsafe.Pointer(packet) directly makes the driver read that slice header as the
// first STATIC_FILTER (garbage). We therefore marshal the table into a contiguous buffer
// laid out as [TableSize][Padding][filter0][filter1]... with the filters starting at
// offset 8 - mirroring exactly how GetPacketFilterTable reads it back.
//
// The number of filters sent is taken from len(packet.StaticFilters); packet.TableSize is
// ignored on send, so the header count and the filter data can never disagree. The driver refuses
// an empty table; use ResetPacketFilterTable to remove all filters.
func (a *NdisApi) SetPacketFilterTable(packet *StaticFilterTable) error {
	if packet == nil {
		return a.DeviceIoControl(
			IOCTL_NDISRD_SET_PACKET_FILTERS,
			nil,
			0,
			nil,
			0,
			nil,
			nil,
		)
	}

	for i := range packet.StaticFilters {
		if err := validateStaticFilter(&packet.StaticFilters[i]); err != nil {
			return err
		}
	}

	tableBuffer := marshalStaticFilterTable(packet)

	return a.DeviceIoControl(
		IOCTL_NDISRD_SET_PACKET_FILTERS,
		unsafe.Pointer(&tableBuffer[0]),
		uint32(len(tableBuffer)),
		nil,
		0,
		nil,
		nil,
	)
}

// marshalStaticFilterTable serializes a StaticFilterTable into the contiguous byte layout
// expected by the driver: [TableSize uint32][Padding uint32][filter0][filter1]... with the
// STATIC_FILTER array starting at offset 8. This is the exact inverse of the read path in
// GetPacketFilterTable and is kept as a standalone function so it can be unit-tested without
// a live driver.
func marshalStaticFilterTable(packet *StaticFilterTable) []byte {
	// The slice length is the single source of truth for the number of filters, so the count
	// written into the header can never disagree with the filter data that follows it.
	// packet.TableSize is intentionally ignored to rule out that silent mismatch.
	tableSize := uint32(len(packet.StaticFilters))
	bufferSize := int(staticFilterTableHeaderSize) + int(tableSize)*int(unsafe.Sizeof(StaticFilter{}))
	tableBuffer := make([]byte, bufferSize)

	// Header: TableSize at offset 0, Padding at offset 4 (left zero).
	*(*uint32)(unsafe.Pointer(&tableBuffer[0])) = tableSize

	// Filters laid out contiguously starting right after the header.
	for i := 0; i < int(tableSize); i++ {
		offset := int(staticFilterTableHeaderSize) + i*int(unsafe.Sizeof(StaticFilter{}))
		*(*StaticFilter)(unsafe.Pointer(&tableBuffer[offset])) = packet.StaticFilters[i]
	}

	return tableBuffer
}

// AddStaticFilterFront adds a static filter to the front of the filter list in the Windows Packet Filter driver.
func (a *NdisApi) AddStaticFilterFront(filter *StaticFilter) error {
	if err := validateStaticFilter(filter); err != nil {
		return err
	}

	return a.DeviceIoControl(
		IOCTL_NDISRD_ADD_PACKET_FILTER_FRONT,
		unsafe.Pointer(filter),
		uint32(unsafe.Sizeof(StaticFilter{})),
		nil,
		0,
		nil,
		nil,
	)
}

// AddStaticFilterBack adds a static filter to the end of the filter chain.
func (a *NdisApi) AddStaticFilterBack(filter *StaticFilter) error {
	if err := validateStaticFilter(filter); err != nil {
		return err
	}

	return a.DeviceIoControl(
		IOCTL_NDISRD_ADD_PACKET_FILTER_BACK,
		unsafe.Pointer(filter),
		uint32(unsafe.Sizeof(StaticFilter{})),
		nil,
		0,
		nil,
		nil,
	)
}

// InsertStaticFilter inserts a static filter at a specified position in the filter chain.
func (a *NdisApi) InsertStaticFilter(filter *StaticFilter, position uint32) error {
	if err := validateStaticFilter(filter); err != nil {
		return err
	}

	request := marshalStaticFilterWithPosition(filter, position)

	return a.DeviceIoControl(
		IOCTL_NDISRD_INSERT_FILTER_BY_INDEX,
		unsafe.Pointer(&request[0]),
		uint32(len(request)),
		nil,
		0,
		nil,
		nil,
	)
}

// marshalStaticFilterWithPosition serializes the packed STATIC_FILTER_WITH_POSITION structure.
func marshalStaticFilterWithPosition(filter *StaticFilter, position uint32) []byte {
	const positionSize = 4
	const filterSize = int(unsafe.Sizeof(StaticFilter{}))

	request := make([]byte, positionSize+filterSize)
	binary.LittleEndian.PutUint32(request, position)
	copy(request[positionSize:], (*[filterSize]byte)(unsafe.Pointer(filter))[:])

	return request
}

// RemoveStaticFilter removes a static filter by its zero-based index in the filter table.
func (a *NdisApi) RemoveStaticFilter(index uint32) error {
	return a.DeviceIoControl(
		IOCTL_NDISRD_REMOVE_FILTER_BY_INDEX,
		unsafe.Pointer(&index),
		uint32(unsafe.Sizeof(index)),
		nil,
		0,
		nil,
		nil,
	)
}

// DeleteStaticFilterById removes the static filter with the given UniqueFilterID. It requires version
// 3.7.1 or later of the driver. The driver accepts several filters with the same ID, and this removes all of
// them. It fails with ERROR_GEN_FAILURE if there is none (both as seen with driver 3.8.4).
func (a *NdisApi) DeleteStaticFilterById(uniqueFilterID uint64) error {
	return a.DeviceIoControl(
		IOCTL_NDISRD_DELETE_FILTER_BY_ID,
		unsafe.Pointer(&uniqueFilterID),
		uint32(unsafe.Sizeof(uniqueFilterID)),
		nil,
		0,
		nil,
		nil,
	)
}

// ResetPacketFilterTable resets the static packet filter table for the Windows Packet Filter driver.
func (a *NdisApi) ResetPacketFilterTable() error {
	return a.DeviceIoControl(
		IOCTL_NDISRD_RESET_PACKET_FILTERS,
		nil,
		0,
		nil,
		0,
		nil,
		nil,
	)
}

// GetPacketFilterTableSize retrieves the size of the static packet filter table from the Windows Packet Filter driver.
func (a *NdisApi) GetPacketFilterTableSize() (uint32, error) {
	var tableSize, bytesReturned uint32

	err := a.DeviceIoControl(
		IOCTL_NDISRD_GET_PACKET_FILTERS_TABLESIZE,
		nil,
		0,
		unsafe.Pointer(&tableSize),
		uint32(unsafe.Sizeof(tableSize)),
		&bytesReturned,
		nil,
	)

	if err != nil {
		return 0, err
	}
	if bytesReturned != uint32(unsafe.Sizeof(tableSize)) {
		return 0, fmt.Errorf("invalid static filter table size byte count: %d", bytesReturned)
	}

	return tableSize, nil
}

// GetPacketFilterTable retrieves the static packet filter table from the Windows Packet Filter driver.
func (a *NdisApi) GetPacketFilterTable(tableSize uint32) (*StaticFilterTable, error) {
	return a.getPacketFilterTable(tableSize, IOCTL_NDISRD_GET_PACKET_FILTERS)
}

// getPacketFilterTable keeps the native inline array separate from the Go slice
// header, and validates the returned table before reading any filter entries.
func (a *NdisApi) getPacketFilterTable(capacity, controlCode uint32) (*StaticFilterTable, error) {
	headerSize := uint64(staticFilterTableHeaderSize)
	filterSize := uint64(unsafe.Sizeof(StaticFilter{}))
	bufferSize := headerSize + uint64(capacity)*filterSize
	if bufferSize > uint64(^uint32(0)) || bufferSize > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("static filter table capacity %d exceeds buffer size limits", capacity)
	}
	tableBuffer := make([]byte, int(bufferSize))
	binary.LittleEndian.PutUint32(tableBuffer, capacity)

	var bytesReturned uint32
	err := a.DeviceIoControl(
		controlCode,
		nil,
		0,
		unsafe.Pointer(&tableBuffer[0]),
		uint32(bufferSize),
		&bytesReturned,
		nil,
	)
	if err != nil {
		return nil, err
	}
	if uint64(bytesReturned) < headerSize || uint64(bytesReturned) > bufferSize {
		return nil, fmt.Errorf("invalid static filter table byte count: %d", bytesReturned)
	}
	tableSize := binary.LittleEndian.Uint32(tableBuffer)
	if tableSize > capacity || headerSize+uint64(tableSize)*filterSize > uint64(bytesReturned) {
		return nil, fmt.Errorf("static filter table count %d exceeds returned buffer", tableSize)
	}

	filterList := &StaticFilterTable{
		TableSize:     tableSize,
		Padding:       binary.LittleEndian.Uint32(tableBuffer[4:]),
		StaticFilters: make([]StaticFilter, tableSize),
	}

	for i := 0; i < int(tableSize); i++ {
		offset := int(staticFilterTableHeaderSize) + i*int(unsafe.Sizeof(StaticFilter{}))
		filterList.StaticFilters[i] = *(*StaticFilter)(unsafe.Pointer(&tableBuffer[offset]))
	}

	return filterList, nil
}

// GetPacketFilterTableResetStats retrieves the static packet filter table and resets statistics for the Windows Packet Filter driver.
func (a *NdisApi) GetPacketFilterTableResetStats() (*StaticFilterTable, error) {
	tableSize, err := a.GetPacketFilterTableSize()
	if err != nil {
		return nil, err
	}
	return a.getPacketFilterTable(tableSize, IOCTL_NDISRD_GET_PACKET_FILTERS_RESET_STATS)
}

// SetPacketFilterCacheState sets the state of the packet filter cache.
func (a *NdisApi) SetPacketFilterCacheState(state bool) error {
	var cacheState uint32
	if state {
		cacheState = 1
	} else {
		cacheState = 0
	}
	return a.DeviceIoControl(
		IOCTL_NDISRD_SET_FILTER_CACHE_STATE,
		unsafe.Pointer(&cacheState),
		uint32(unsafe.Sizeof(cacheState)),
		nil,
		0,
		nil,
		nil,
	)
}

// SetPacketFragmentCacheState sets the state of the packet fragment cache.
func (a *NdisApi) SetPacketFragmentCacheState(state bool) error {
	var cacheState uint32
	if state {
		cacheState = 1
	} else {
		cacheState = 0
	}
	return a.DeviceIoControl(
		IOCTL_NDISRD_SET_FRAGMENT_CACHE_STATE,
		unsafe.Pointer(&cacheState),
		uint32(unsafe.Sizeof(cacheState)),
		nil,
		0,
		nil,
		nil,
	)
}

// EnablePacketFilterCache enables the packet filter cache.
func (a *NdisApi) EnablePacketFilterCache() error {
	return a.SetPacketFilterCacheState(true)
}

// DisablePacketFilterCache disables the packet filter cache.
func (a *NdisApi) DisablePacketFilterCache() error {
	return a.SetPacketFilterCacheState(false)
}

// EnablePacketFragmentCache enables the packet fragment cache.
func (a *NdisApi) EnablePacketFragmentCache() error {
	return a.SetPacketFragmentCacheState(true)
}

// DisablePacketFragmentCache disables the packet fragment cache.
func (a *NdisApi) DisablePacketFragmentCache() error {
	return a.SetPacketFragmentCacheState(false)
}

// IsNdiswanIP checks if the given adapter is an NDISWANIP interface.
func (a *NdisApi) IsNdiswanIP(adapterName string) bool {
	if strings.EqualFold(trimAdapterName(adapterName), DEVICE_NDISWANIP) {
		return true
	}

	return a.IsNdiswanInterfaces(adapterName, REGSTR_COMPONENTID_NDISWANIP)
}

// IsNdiswanIPv6 checks if the given adapter is an NDISWANIPV6 interface.
func (a *NdisApi) IsNdiswanIPv6(adapterName string) bool {
	if strings.EqualFold(trimAdapterName(adapterName), DEVICE_NDISWANIPV6) {
		return true
	}

	return a.IsNdiswanInterfaces(adapterName, REGSTR_COMPONENTID_NDISWANIPV6)
}

// IsNdiswanBh checks if the given adapter is an NDISWANBH interface.
func (a *NdisApi) IsNdiswanBh(adapterName string) bool {
	if strings.EqualFold(trimAdapterName(adapterName), DEVICE_NDISWANBH) {
		return true
	}

	return a.IsNdiswanInterfaces(adapterName, REGSTR_COMPONENTID_NDISWANBH)
}

var mod = syscall.NewLazyDLL("kernel32.dll")
var proc = mod.NewProc("GetVersion")

// IsWindows10OrGreater checks if the operating system is Windows 10 or greater.
func (a *NdisApi) IsWindows10OrGreater() bool {
	version, _, _ := proc.Call()
	major := byte(version)
	minor := byte(version >> 8)

	return major > 6 || (major == 6 && minor >= 2)
}
