//go:build windows

package driver

import (
	"bytes"
	"net"

	A "github.com/wiresock/ndisapi-go"
)

// Filter describes a static filter. Zero-valued conditions match any packet.
type Filter struct {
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
	// StaticFilters.Filters is not updated in this case.
	ProcessID uint64
	// UniqueFilterID identifies the filter for StaticFilters.RemoveFilterById, unless it is zero.
	UniqueFilterID uint64
}

// Equal checks if two filters are equal
func (f *Filter) Equal(other *Filter) bool {
	if f == other {
		return true
	}
	if other == nil {
		return false
	}
	return f.AdapterHandle == other.AdapterHandle &&
		bytes.Equal(f.SourceMacAddress, other.SourceMacAddress) &&
		bytes.Equal(f.DestinationMacAddress, other.DestinationMacAddress) &&
		f.EthernetType == other.EthernetType &&
		f.SourceAddress.String() == other.SourceAddress.String() &&
		f.DestinationAddress.String() == other.DestinationAddress.String() &&
		f.SourcePort == other.SourcePort &&
		f.DestinationPort == other.DestinationPort &&
		f.Protocol == other.Protocol &&
		f.Direction == other.Direction &&
		f.Action == other.Action &&
		f.ProcessID == other.ProcessID &&
		f.UniqueFilterID == other.UniqueFilterID
}
