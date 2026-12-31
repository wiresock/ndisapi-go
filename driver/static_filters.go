//go:build windows

package driver

import (
	"errors"
	"fmt"
	"net"

	A "github.com/wiresock/ndisapi-go"
)

type StaticFilters struct {
	*A.NdisApi
	Filters []Filter
}

// NewStaticFilters constructs a StaticFilters.
func NewStaticFilters(api *A.NdisApi, filterCache, fragmentCache bool) (*StaticFilters, error) {
	if !api.IsDriverLoaded() {
		return nil, fmt.Errorf("windows packet filter driver is not available")
	}

	staticFilter := &StaticFilters{
		NdisApi: api,
		Filters: []Filter{},
	}

	err := api.SetPacketFilterCacheState(filterCache)
	if err != nil {
		return nil, fmt.Errorf("failed to set packet filter cache state: %v", err)
	}

	err = api.SetPacketFragmentCacheState(fragmentCache)
	if err != nil {
		return nil, fmt.Errorf("failed to set packet fragment cache state: %v", err)
	}

	return staticFilter, nil
}

// Close removes all filters from the driver.
func (f *StaticFilters) Close() {
	if err := f.ResetPacketFilterTable(); err == nil {
		f.Filters = []Filter{}
	}
}

// AddFilterFront adds a filter to the front of the filter list.
func (f *StaticFilters) AddFilterFront(filter *Filter) bool {
	staticFilter, err := toStaticFilter(filter)
	if err != nil {
		return false
	}
	if err := f.NdisApi.AddStaticFilterFront(staticFilter); err == nil {
		f.Filters = append([]Filter{*filter}, f.Filters...)
		return true
	}
	return false
}

// AddFilterBack adds a filter to the back of the filter list.
func (f *StaticFilters) AddFilterBack(filter *Filter) bool {
	staticFilter, err := toStaticFilter(filter)
	if err != nil {
		return false
	}
	if err := f.NdisApi.AddStaticFilterBack(staticFilter); err == nil {
		f.Filters = append(f.Filters, *filter)
		return true
	}
	return false
}

// InsertFilter inserts a filter at the specified position in the filter list.
func (f *StaticFilters) InsertFilter(filter *Filter, position int) bool {
	if position < 0 || position > len(f.Filters) {
		return false
	}

	staticFilter, err := toStaticFilter(filter)
	if err != nil {
		return false
	}
	if err := f.NdisApi.InsertStaticFilter(staticFilter, uint32(position)); err == nil {
		f.Filters = append(f.Filters[:position], append([]Filter{*filter}, f.Filters[position:]...)...)
		return true
	}
	return false
}

// RemoveFilter removes a filter at the specified position in the filter list.
func (f *StaticFilters) RemoveFilter(position int) bool {
	if position < 0 || position >= len(f.Filters) {
		return false
	}

	if err := f.NdisApi.RemoveStaticFilter(uint32(position)); err == nil {
		f.Filters = append(f.Filters[:position], f.Filters[position+1:]...)
		return true
	}
	return false
}

// RemoveFilterById removes the filter with the given UniqueFilterID.
func (f *StaticFilters) RemoveFilterById(uniqueFilterID uint64) bool {
	if uniqueFilterID == 0 {
		return false
	}
	if err := f.NdisApi.DeleteStaticFilterById(uniqueFilterID); err != nil {
		return false
	}

	for i := range f.Filters {
		if f.Filters[i].UniqueFilterID == uniqueFilterID {
			f.Filters = append(f.Filters[:i], f.Filters[i+1:]...)
			break
		}
	}
	return true
}

// RemoveFiltersIf removes filters from the list based on a predicate.
func (f *StaticFilters) RemoveFiltersIf(predicate func(*Filter) bool) {
	for i := 0; i < len(f.Filters); {
		// RemoveFilter shifts the following filters, so the index only advances if nothing was removed.
		if !predicate(&f.Filters[i]) || !f.RemoveFilter(i) {
			i++
		}
	}
}

// Contains checks if a filter is present in the list.
func (f *StaticFilters) Contains(filter *Filter) bool {
	for _, existingFilter := range f.Filters {
		if existingFilter.Equal(filter) {
			return true
		}
	}
	return false
}

// StoreTable stores the current filter table to the driver.
//
// The table is built with a properly allocated StaticFilters slice and handed to
// SetPacketFilterTable, which marshals it into the contiguous layout the driver expects.
// (The previous implementation overlaid *StaticFilterTable on a zeroed []byte and wrote
// through the resulting nil slice header, which panics with index-out-of-range as soon as
// any filter is present.)
func (f *StaticFilters) StoreTable() error {
	// The driver refuses an empty table, it has to be reset instead.
	if len(f.Filters) == 0 {
		if err := f.ResetPacketFilterTable(); err != nil {
			return fmt.Errorf("failed to reset filter table: %v", err)
		}
		return nil
	}

	table := &A.StaticFilterTable{
		TableSize:     uint32(len(f.Filters)),
		StaticFilters: make([]A.StaticFilter, len(f.Filters)),
	}

	for i := range f.Filters {
		staticFilter, err := toStaticFilter(&f.Filters[i])
		if err != nil {
			return fmt.Errorf("invalid filter %d: %v", i, err)
		}
		table.StaticFilters[i] = *staticFilter
	}

	if err := f.SetPacketFilterTable(table); err != nil {
		return fmt.Errorf("failed to store filter table: %v", err)
	}

	return nil
}

// LoadTable loads the filter table from the driver. An empty table is not an error.
func (f *StaticFilters) LoadTable() (*A.StaticFilterTable, error) {
	tableSize, err := f.GetPacketFilterTableSize()
	if err != nil {
		return nil, fmt.Errorf("failed to get packet filter table size: %v", err)
	}
	if tableSize == 0 {
		f.Filters = []Filter{}
		return &A.StaticFilterTable{}, nil
	}

	table, err := f.GetPacketFilterTable(tableSize)
	if err != nil {
		return nil, fmt.Errorf("failed to get the filter table: %v", err)
	}

	// Rebuild the filters list. The table may have shrunk since its size was queried.
	f.Filters = make([]Filter, 0, len(table.StaticFilters))
	for i := range table.StaticFilters {
		staticFilter := table.StaticFilters[i]
		f.Filters = append(f.Filters, *f.fromStaticFilter(&staticFilter))
	}

	return table, nil
}

// networkSelector returns the IP version a filter applies to. A filter without addresses, that is one
// that only matches the protocol, applies to IPv4 unless its EthernetType is that of IPv6.
func networkSelector(filter *Filter) (uint32, error) {
	const etherTypeIPv6 = 0x86DD

	var selector uint32
	for _, address := range []net.IP{filter.SourceAddress.IP, filter.DestinationAddress.IP} {
		if address == nil {
			continue
		}
		version := uint32(A.IPV6)
		if address.To4() != nil {
			version = A.IPV4
		}
		if selector != 0 && selector != version {
			return 0, errors.New("source and destination addresses are of different IP versions")
		}
		selector = version
	}

	if selector == 0 {
		selector = A.IPV4
		if filter.EthernetType == etherTypeIPv6 {
			selector = A.IPV6
		}
	}

	return selector, nil
}

var errInvalidAddress = errors.New("invalid address or mask")

// toIPv4Filter builds the IPv4 part of a static filter.
func toIPv4Filter(filter *Filter) (A.IPv4Filter, error) {
	var ipv4 A.IPv4Filter

	if filter.SourceAddress.IP != nil {
		address := A.IPv4AddressFromIP(filter.SourceAddress)
		if address == nil {
			return ipv4, errInvalidAddress
		}
		ipv4.ValidFields |= A.IP_V4_FILTER_SRC_ADDRESS
		ipv4.SourceAddress = *address
	}

	if filter.DestinationAddress.IP != nil {
		address := A.IPv4AddressFromIP(filter.DestinationAddress)
		if address == nil {
			return ipv4, errInvalidAddress
		}
		ipv4.ValidFields |= A.IP_V4_FILTER_DEST_ADDRESS
		ipv4.DestinationAddress = *address
	}

	if filter.Protocol > 0 {
		ipv4.ValidFields |= A.IP_V4_FILTER_PROTOCOL
		ipv4.Protocol = filter.Protocol
	}

	return ipv4, nil
}

// toIPv6Filter builds the IPv6 part of a static filter.
func toIPv6Filter(filter *Filter) (A.IPv6Filter, error) {
	var ipv6 A.IPv6Filter

	if filter.SourceAddress.IP != nil {
		address := A.IPv6AddressFromIP(filter.SourceAddress)
		if address == nil {
			return ipv6, errInvalidAddress
		}
		ipv6.ValidFields |= A.IP_V6_FILTER_SRC_ADDRESS
		ipv6.SourceAddress = *address
	}

	if filter.DestinationAddress.IP != nil {
		address := A.IPv6AddressFromIP(filter.DestinationAddress)
		if address == nil {
			return ipv6, errInvalidAddress
		}
		ipv6.ValidFields |= A.IP_V6_FILTER_DEST_ADDRESS
		ipv6.DestinationAddress = *address
	}

	if filter.Protocol > 0 {
		ipv6.ValidFields |= A.IP_V6_FILTER_PROTOCOL
		ipv6.Protocol = filter.Protocol
	}

	return ipv6, nil
}

// toStaticFilter converts a Filter instance to a StaticFilterEntry.
func toStaticFilter(filter *Filter) (*A.StaticFilter, error) {
	var staticFilter A.StaticFilter
	staticFilter.Adapter = filter.AdapterHandle

	// Direction
	switch filter.Direction {
	case PacketDirectionIn:
		staticFilter.DirectionFlags = A.PACKET_FLAG_ON_RECEIVE
	case PacketDirectionOut:
		staticFilter.DirectionFlags = A.PACKET_FLAG_ON_SEND
	case PacketDirectionBoth:
		staticFilter.DirectionFlags = A.PACKET_FLAG_ON_SEND | A.PACKET_FLAG_ON_RECEIVE
	}

	// Action
	switch filter.Action {
	case A.FilterActionPass:
		staticFilter.FilterAction = A.FILTER_PACKET_PASS
	case A.FilterActionDrop:
		staticFilter.FilterAction = A.FILTER_PACKET_DROP
	case A.FilterActionRedirect:
		staticFilter.FilterAction = A.FILTER_PACKET_REDIRECT
	case A.FilterActionPassRedirect:
		staticFilter.FilterAction = A.FILTER_PACKET_PASS_RDR
	case A.FilterActionDropRedirect:
		staticFilter.FilterAction = A.FILTER_PACKET_DROP_RDR
	}

	// Data Link Layer
	if filter.SourceMacAddress != nil || filter.DestinationMacAddress != nil || filter.EthernetType > 0 {
		staticFilter.ValidFields |= A.DATA_LINK_LAYER_VALID
		staticFilter.DataLinkFilter.Selector = A.ETH_802_3

		if srcHWAddr := filter.SourceMacAddress; srcHWAddr != nil {
			staticFilter.DataLinkFilter.Eth8023Filter.ValidFields |= A.ETH_802_3_SRC_ADDRESS
			copy(staticFilter.DataLinkFilter.Eth8023Filter.SourceAddress[:], srcHWAddr)
		}

		if destHWAddr := filter.DestinationMacAddress; destHWAddr != nil {
			staticFilter.DataLinkFilter.Eth8023Filter.ValidFields |= A.ETH_802_3_DEST_ADDRESS
			copy(staticFilter.DataLinkFilter.Eth8023Filter.DestinationAddress[:], destHWAddr)
		}

		if ethernetType := filter.EthernetType; ethernetType > 0 {
			staticFilter.DataLinkFilter.Eth8023Filter.ValidFields |= A.ETH_802_3_PROTOCOL
			staticFilter.DataLinkFilter.Eth8023Filter.Protocol = ethernetType
		}
	}

	// Network Layer
	if filter.SourceAddress.IP != nil || filter.DestinationAddress.IP != nil || filter.Protocol > 0 {
		staticFilter.ValidFields |= A.NETWORK_LAYER_VALID

		selector, err := networkSelector(filter)
		if err != nil {
			return nil, err
		}
		if selector == A.IPV4 {
			ipv4, err := toIPv4Filter(filter)
			if err != nil {
				return nil, err
			}
			staticFilter.NetworkFilter.SetIPv4(ipv4)
		} else {
			ipv6, err := toIPv6Filter(filter)
			if err != nil {
				return nil, err
			}
			staticFilter.NetworkFilter.SetIPv6(ipv6)
		}
	}

	// Transport Layer
	if filter.SourcePort != [2]uint16{} || filter.DestinationPort != [2]uint16{} {
		staticFilter.ValidFields |= A.TRANSPORT_LAYER_VALID

		var ports A.TCPUDPFilter
		if filter.SourcePort != [2]uint16{} {
			ports.ValidFields |= A.TCPUDP_SRC_PORT
			ports.SourcePort = A.PortRange{StartRange: filter.SourcePort[0], EndRange: filter.SourcePort[1]}
		}
		if filter.DestinationPort != [2]uint16{} {
			ports.ValidFields |= A.TCPUDP_DEST_PORT
			ports.DestinationPort = A.PortRange{StartRange: filter.DestinationPort[0], EndRange: filter.DestinationPort[1]}
		}
		staticFilter.TransportFilter.SetTCPUDP(ports)
	}

	if filter.ProcessID != 0 {
		staticFilter.ValidFields |= A.PROCESS_ID_VALID
		staticFilter.ProcessID = filter.ProcessID
	}
	if filter.UniqueFilterID != 0 {
		staticFilter.ValidFields |= A.FILTER_ID_VALID
		staticFilter.UniqueFilterID = filter.UniqueFilterID
	}

	return &staticFilter, nil
}

// fromStaticFilter converts a StaticFilterEntry to a Filter instance.
func (f *StaticFilters) fromStaticFilter(staticFilter *A.StaticFilter) *Filter {
	var filter Filter
	filter.AdapterHandle = staticFilter.Adapter

	// Direction
	if staticFilter.DirectionFlags&A.PACKET_FLAG_ON_RECEIVE != 0 {
		if staticFilter.DirectionFlags&A.PACKET_FLAG_ON_SEND != 0 {
			filter.Direction = PacketDirectionBoth
		} else {
			filter.Direction = PacketDirectionIn
		}
	} else if staticFilter.DirectionFlags&A.PACKET_FLAG_ON_SEND != 0 {
		filter.Direction = PacketDirectionOut
	}

	// Action
	switch staticFilter.FilterAction {
	case A.FILTER_PACKET_PASS:
		filter.Action = A.FilterActionPass
	case A.FILTER_PACKET_DROP:
		filter.Action = A.FilterActionDrop
	case A.FILTER_PACKET_REDIRECT:
		filter.Action = A.FilterActionRedirect
	case A.FILTER_PACKET_PASS_RDR:
		filter.Action = A.FilterActionPassRedirect
	case A.FILTER_PACKET_DROP_RDR:
		filter.Action = A.FilterActionDropRedirect
	}

	// Data Link Layer
	if staticFilter.ValidFields&A.DATA_LINK_LAYER_VALID != 0 {
		if staticFilter.DataLinkFilter.Selector == A.ETH_802_3 {
			if staticFilter.DataLinkFilter.Eth8023Filter.ValidFields&A.ETH_802_3_SRC_ADDRESS != 0 {
				filter.SourceMacAddress = staticFilter.DataLinkFilter.Eth8023Filter.SourceAddress[:]
			}
			if staticFilter.DataLinkFilter.Eth8023Filter.ValidFields&A.ETH_802_3_DEST_ADDRESS != 0 {
				filter.DestinationMacAddress = staticFilter.DataLinkFilter.Eth8023Filter.DestinationAddress[:]
			}
			if staticFilter.DataLinkFilter.Eth8023Filter.ValidFields&A.ETH_802_3_PROTOCOL != 0 {
				filter.EthernetType = staticFilter.DataLinkFilter.Eth8023Filter.Protocol
			}
		}
	}

	// Network Layer
	if staticFilter.ValidFields&A.NETWORK_LAYER_VALID != 0 {
		if staticFilter.NetworkFilter.Selector == A.IPV4 {
			if staticFilter.NetworkFilter.GetIPv4().ValidFields&A.IP_V4_FILTER_SRC_ADDRESS != 0 {
				filter.SourceAddress = A.IPv4AddressToIPNet(&staticFilter.NetworkFilter.GetIPv4().SourceAddress)
			}
			if staticFilter.NetworkFilter.GetIPv4().ValidFields&A.IP_V4_FILTER_DEST_ADDRESS != 0 {
				filter.DestinationAddress = A.IPv4AddressToIPNet(&staticFilter.NetworkFilter.GetIPv4().DestinationAddress)
			}
		} else if staticFilter.NetworkFilter.Selector == A.IPV6 {
			if staticFilter.NetworkFilter.GetIPv6().ValidFields&A.IP_V6_FILTER_SRC_ADDRESS != 0 {
				filter.SourceAddress = A.IPv6AddressToIPNet(&staticFilter.NetworkFilter.GetIPv6().SourceAddress)
			}
			if staticFilter.NetworkFilter.GetIPv6().ValidFields&A.IP_V6_FILTER_DEST_ADDRESS != 0 {
				filter.DestinationAddress = A.IPv6AddressToIPNet(&staticFilter.NetworkFilter.GetIPv6().DestinationAddress)
			}
		}
		if staticFilter.NetworkFilter.Selector == A.IPV4 && staticFilter.NetworkFilter.GetIPv4().ValidFields&A.IP_V4_FILTER_PROTOCOL != 0 {
			filter.Protocol = staticFilter.NetworkFilter.GetIPv4().Protocol
		} else if staticFilter.NetworkFilter.Selector == A.IPV6 && staticFilter.NetworkFilter.GetIPv6().ValidFields&A.IP_V6_FILTER_PROTOCOL != 0 {
			filter.Protocol = staticFilter.NetworkFilter.GetIPv6().Protocol
		}
	}

	// Transport Layer
	if staticFilter.ValidFields&A.TRANSPORT_LAYER_VALID != 0 {
		if staticFilter.TransportFilter.Selector == A.TCPUDP {
			if staticFilter.TransportFilter.GetTCPUDP().ValidFields&A.TCPUDP_SRC_PORT != 0 {
				filter.SourcePort = [2]uint16{staticFilter.TransportFilter.GetTCPUDP().SourcePort.StartRange, staticFilter.TransportFilter.GetTCPUDP().SourcePort.EndRange}
			}
			if staticFilter.TransportFilter.GetTCPUDP().ValidFields&A.TCPUDP_DEST_PORT != 0 {
				filter.DestinationPort = [2]uint16{staticFilter.TransportFilter.GetTCPUDP().DestinationPort.StartRange, staticFilter.TransportFilter.GetTCPUDP().DestinationPort.EndRange}
			}
		}
	}

	if staticFilter.ValidFields&A.PROCESS_ID_VALID != 0 {
		filter.ProcessID = staticFilter.ProcessID
	}
	if staticFilter.ValidFields&A.FILTER_ID_VALID != 0 {
		filter.UniqueFilterID = staticFilter.UniqueFilterID
	}

	filter.StaticFilter = staticFilter
	return &filter
}
