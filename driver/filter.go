//go:build windows

package driver

import (
	"bytes"
	"net"

	A "github.com/wiresock/ndisapi-go/v2"
)

// Filter describes a static filter. Zero-valued conditions match any packet, so a filter that only sets the
// protocol applies to both IPv4 and IPv6. To select a single IP version, set an address such as 0.0.0.0/0 or
// ::/0, or the EthernetType.
type Filter struct {
	// StaticFilter is set by StaticFilters.LoadTable to what the driver returned. It keeps the conditions
	// that the fields below cannot express. Leave it nil in new filters.
	*A.StaticFilter
	AdapterHandle         A.Handle
	SourceMacAddress      net.HardwareAddr
	DestinationMacAddress net.HardwareAddr
	EthernetType          uint16
	SourceAddress         net.IPNet
	DestinationAddress    net.IPNet
	SourcePort            [2]uint16
	DestinationPort       [2]uint16
	Protocol              uint8
	Direction             PacketDirection
	Action                A.FilterAction

	// ProcessID makes the driver remove the filter when the given process exits, unless it is zero.
	// StaticFilters.Filters is not updated in this case until StaticFilters.Sync is called.
	ProcessID uint64
	// UniqueFilterID identifies the filter for StaticFilters.RemoveFilterById, unless it is zero. It must be
	// unique among all filters in the driver, including those of other applications, because the driver
	// removes filters by this ID. A filter with an ID that is in use is refused. The highest bit must not be
	// set, as it marks the IPv6 entry of a filter that applies to both IP versions. Values with 0x4E444753 in
	// the upper half are reserved for filters without such an ID.
	UniqueFilterID uint64

	// entries are the driver entries of this filter as they were added or loaded, without statistics. They tell
	// the filter apart from one of another application that uses the same ID. They must not be modified, as
	// copies of the filter share them.
	entries []A.StaticFilter
}

// sameNetwork reports whether two addresses match the same packets. A missing mask stands for a single host.
func sameNetwork(a, b net.IPNet) bool {
	if a.IP == nil || b.IP == nil {
		return a.IP == nil && b.IP == nil
	}
	return a.IP.Equal(b.IP) && bytes.Equal(fullMask(a), fullMask(b))
}

func fullMask(network net.IPNet) net.IPMask {
	if network.IP.To4() == nil {
		if len(network.Mask) == 0 {
			return net.CIDRMask(128, 128)
		}
		return network.Mask
	}
	switch len(network.Mask) {
	case 0:
		return net.CIDRMask(32, 32)
	case net.IPv6len:
		return network.Mask[12:]
	}
	return network.Mask
}

// hasHiddenConditions reports whether the driver entry has conditions that the other fields cannot express.
func (f *Filter) hasHiddenConditions() bool {
	if f.StaticFilter == nil {
		return false
	}
	if f.ValidFields&A.NETWORK_LAYER_VALID != 0 {
		if ipv4 := f.NetworkFilter.GetIPv4(); ipv4 != nil {
			if ipv4.ValidFields&A.IP_V4_FILTER_SRC_ADDRESS != 0 && ipv4.SourceAddress.AddressType != A.IP_SUBNET_V4_TYPE ||
				ipv4.ValidFields&A.IP_V4_FILTER_DEST_ADDRESS != 0 && ipv4.DestinationAddress.AddressType != A.IP_SUBNET_V4_TYPE {
				return true
			}
		} else if ipv6 := f.NetworkFilter.GetIPv6(); ipv6 != nil {
			if ipv6.ValidFields&A.IP_V6_FILTER_SRC_ADDRESS != 0 && ipv6.SourceAddress.AddressType != A.IP_SUBNET_V6_TYPE ||
				ipv6.ValidFields&A.IP_V6_FILTER_DEST_ADDRESS != 0 && ipv6.DestinationAddress.AddressType != A.IP_SUBNET_V6_TYPE {
				return true
			}
		} else {
			return true
		}
	}
	if f.ValidFields&A.TRANSPORT_LAYER_VALID != 0 {
		ports := f.TransportFilter.GetTCPUDP()
		return ports == nil || ports.ValidFields&A.TCPUDP_TCP_FLAGS != 0
	}
	return false
}

// Equal checks if two filters are equal
func (f *Filter) Equal(other *Filter) bool {
	if f == other {
		return true
	}
	if other == nil {
		return false
	}
	if (f.hasHiddenConditions() || other.hasHiddenConditions()) &&
		(f.StaticFilter == nil || other.StaticFilter == nil ||
			f.NetworkFilter != other.NetworkFilter || f.TransportFilter != other.TransportFilter) {
		return false
	}
	return f.AdapterHandle == other.AdapterHandle &&
		bytes.Equal(f.SourceMacAddress, other.SourceMacAddress) &&
		bytes.Equal(f.DestinationMacAddress, other.DestinationMacAddress) &&
		f.EthernetType == other.EthernetType &&
		sameNetwork(f.SourceAddress, other.SourceAddress) &&
		sameNetwork(f.DestinationAddress, other.DestinationAddress) &&
		f.SourcePort == other.SourcePort &&
		f.DestinationPort == other.DestinationPort &&
		f.Protocol == other.Protocol &&
		f.Direction == other.Direction &&
		f.Action == other.Action &&
		f.ProcessID == other.ProcessID &&
		f.UniqueFilterID == other.UniqueFilterID
}
