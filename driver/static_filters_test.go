//go:build windows

package driver

import (
	"encoding/binary"
	"net"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	A "github.com/wiresock/ndisapi-go"
	"github.com/wiresock/ndisapi-go/internal/winio"
)

func cidr(t *testing.T, s string) net.IPNet {
	t.Helper()
	ip, network, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return net.IPNet{IP: ip, Mask: network.Mask}
}

func TestStaticFilterKeepsAllConditions(t *testing.T) {
	filters := &StaticFilters{}
	for name, filter := range map[string]Filter{
		"ipv4": {
			SourceAddress: cidr(t, "10.0.0.0/8"), DestinationAddress: cidr(t, "192.0.2.7/32"),
			SourcePort: [2]uint16{1024, 65535}, DestinationPort: [2]uint16{443, 443},
			Protocol: 6, Direction: PacketDirectionOut, Action: A.FilterActionDrop,
			SourceMacAddress: net.HardwareAddr{1, 2, 3, 4, 5, 6}, EthernetType: 0x0800,
			ProcessID: 1234, UniqueFilterID: 1 << 40,
		},
		"ipv6": {
			SourceAddress: cidr(t, "2001:db8::/32"), DestinationAddress: cidr(t, "2001:db8::7/128"),
			SourcePort: [2]uint16{53, 53}, DestinationPort: [2]uint16{53, 54},
			Protocol: 17, Direction: PacketDirectionBoth, Action: A.FilterActionPassRedirect,
		},
		"destination_and_protocol": {DestinationAddress: cidr(t, "192.0.2.7/32"), Protocol: 17},
		"protocol_only":            {Protocol: 17},
		"ipv6_protocol_only":       {Protocol: 17, EthernetType: 0x86DD},
	} {
		t.Run(name, func(t *testing.T) {
			static, err := toStaticFilter(&filter)
			if err != nil {
				t.Fatal(err)
			}
			if got := filters.fromStaticFilter(static); !got.Equal(&filter) {
				t.Errorf("round trip changed the filter:\n got %+v\nwant %+v", got, &filter)
			}
			wantSelector := uint32(A.IPV4)
			if name == "ipv6" || name == "ipv6_protocol_only" {
				wantSelector = A.IPV6
			}
			if static.NetworkFilter.Selector != wantSelector {
				t.Errorf("selector = %d, want %d", static.NetworkFilter.Selector, wantSelector)
			}
		})
	}
}

func TestStaticFilterRejectsInvalidAddresses(t *testing.T) {
	for name, filter := range map[string]Filter{
		"mixed_versions": {SourceAddress: cidr(t, "10.0.0.0/8"), DestinationAddress: cidr(t, "2001:db8::/32")},
		"invalid_mask":   {SourceAddress: net.IPNet{IP: net.IPv4(10, 0, 0, 0), Mask: net.IPMask{255}}},
	} {
		if _, err := toStaticFilter(&filter); err == nil {
			t.Errorf("%s: filter was accepted", name)
		}
	}
}

// filterTable emulates the filter table of the driver, keeping only the EtherType of each filter.
type filterTable struct {
	protocols []uint16
	resets    int
	reported  uint32 // overrides the reported table size
}

func (d *filterTable) install(t *testing.T) {
	const size = int(unsafe.Sizeof(A.StaticFilter{}))
	previous := winio.DeviceIoControl
	t.Cleanup(func() { winio.DeviceIoControl = previous })
	protocol := func(in *byte) uint16 {
		return (*A.StaticFilter)(unsafe.Pointer(in)).DataLinkFilter.Eth8023Filter.Protocol
	}
	winio.DeviceIoControl = func(_ windows.Handle, code uint32, in *byte, sizeIn uint32, out *byte, _ uint32, returned *uint32, _ *windows.Overlapped) error {
		switch code {
		case A.IOCTL_NDISRD_ADD_PACKET_FILTER_BACK:
			d.protocols = append(d.protocols, protocol(in))
		case A.IOCTL_NDISRD_REMOVE_FILTER_BY_INDEX:
			i := *(*uint32)(unsafe.Pointer(in))
			d.protocols = append(d.protocols[:i], d.protocols[i+1:]...)
		case A.IOCTL_NDISRD_DELETE_FILTER_BY_ID:
			if *(*uint64)(unsafe.Pointer(in)) != 77 {
				return windows.ERROR_NOT_FOUND
			}
		case A.IOCTL_NDISRD_RESET_PACKET_FILTERS:
			d.protocols = nil
			d.resets++
		case A.IOCTL_NDISRD_SET_PACKET_FILTERS:
			if sizeIn <= 8 {
				return windows.ERROR_INVALID_PARAMETER
			}
		case A.IOCTL_NDISRD_GET_PACKET_FILTERS_TABLESIZE:
			*(*uint32)(unsafe.Pointer(out)) = d.reported
			*returned = 4
		case A.IOCTL_NDISRD_GET_PACKET_FILTERS:
			table := (*[1 << 16]byte)(unsafe.Pointer(out))
			binary.LittleEndian.PutUint32(table[:], uint32(len(d.protocols)))
			for i, p := range d.protocols {
				filter := A.StaticFilter{ValidFields: A.DATA_LINK_LAYER_VALID}
				filter.DataLinkFilter.Selector = A.ETH_802_3
				filter.DataLinkFilter.Eth8023Filter.ValidFields = A.ETH_802_3_PROTOCOL
				filter.DataLinkFilter.Eth8023Filter.Protocol = p
				copy(table[8+i*size:], (*[size]byte)(unsafe.Pointer(&filter))[:])
			}
			*returned = uint32(8 + len(d.protocols)*size)
		}
		return nil
	}
}

func (f *StaticFilters) protocols() (result []uint16) {
	for i := range f.Filters {
		result = append(result, f.Filters[i].EthernetType)
	}
	return result
}

func equalProtocols(a []uint16, b ...uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRemoveFiltersIfKeepsListInSync(t *testing.T) {
	table := &filterTable{}
	table.install(t)
	filters := &StaticFilters{NdisApi: &A.NdisApi{}}
	for i := uint16(1); i <= 6; i++ {
		if !filters.AddFilterBack(&Filter{EthernetType: i}) {
			t.Fatal("filter was not added")
		}
	}
	filters.RemoveFiltersIf(func(f *Filter) bool { return f.EthernetType != 2 && f.EthernetType != 5 })
	if !equalProtocols(filters.protocols(), 2, 5) || !equalProtocols(table.protocols, 2, 5) {
		t.Errorf("filters = %v, driver has %v, want [2 5]", filters.protocols(), table.protocols)
	}
	if filters.RemoveFilter(-1) || filters.RemoveFilter(2) || filters.InsertFilter(&Filter{}, -1) {
		t.Error("invalid position was accepted")
	}
}

func TestRemoveFilterById(t *testing.T) {
	(&filterTable{}).install(t)
	filters := &StaticFilters{NdisApi: &A.NdisApi{}}
	for _, filter := range []Filter{{EthernetType: 1}, {EthernetType: 2, UniqueFilterID: 77}, {EthernetType: 3, UniqueFilterID: 78}} {
		if !filters.AddFilterBack(&filter) {
			t.Fatal("filter was not added")
		}
	}
	if filters.RemoveFilterById(0) || filters.RemoveFilterById(78) {
		t.Error("filter unknown to the driver was removed")
	}
	if !filters.RemoveFilterById(77) || !equalProtocols(filters.protocols(), 1, 3) {
		t.Errorf("filters = %v, want [1 3]", filters.protocols())
	}
}

func TestLoadAndStoreTable(t *testing.T) {
	table := &filterTable{protocols: []uint16{7, 8}, reported: 3} // one filter disappears between the calls
	table.install(t)
	filters := &StaticFilters{NdisApi: &A.NdisApi{}}
	if loaded, err := filters.LoadTable(); err != nil || loaded.TableSize != 2 || !equalProtocols(filters.protocols(), 7, 8) {
		t.Fatalf("filters = %v, err = %v", filters.protocols(), err)
	}
	if err := filters.StoreTable(); err != nil || table.resets != 0 {
		t.Fatalf("resets = %d, err = %v", table.resets, err)
	}

	table.reported = 0
	if _, err := filters.LoadTable(); err != nil || len(filters.Filters) != 0 {
		t.Fatalf("filters = %v, err = %v", filters.protocols(), err)
	}
	if err := filters.StoreTable(); err != nil || table.resets != 1 {
		t.Fatalf("empty table: resets = %d, err = %v", table.resets, err)
	}
}
