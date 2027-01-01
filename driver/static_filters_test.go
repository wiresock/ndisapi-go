//go:build windows

package driver

import (
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	A "github.com/wiresock/ndisapi-go/v2"
	"github.com/wiresock/ndisapi-go/v2/internal/winio"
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
	for name, test := range map[string]struct {
		filter    Filter
		selectors []uint32
	}{
		"ipv4": {Filter{
			SourceAddress: cidr(t, "10.0.0.0/8"), DestinationAddress: cidr(t, "192.0.2.7/32"),
			SourcePort: [2]uint16{1024, 65535}, DestinationPort: [2]uint16{443, 443},
			Protocol: 6, Direction: PacketDirectionOut, Action: A.FilterActionDrop,
			SourceMacAddress: net.HardwareAddr{1, 2, 3, 4, 5, 6}, EthernetType: 0x0800,
			ProcessID: 1234, UniqueFilterID: 1 << 40,
		}, []uint32{A.IPV4}},
		"ipv6": {Filter{
			SourceAddress: cidr(t, "2001:db8::/32"), DestinationAddress: cidr(t, "2001:db8::7/128"),
			SourcePort: [2]uint16{53, 53}, DestinationPort: [2]uint16{53, 54},
			Protocol: 17, Direction: PacketDirectionBoth, Action: A.FilterActionPassRedirect,
		}, []uint32{A.IPV6}},
		"destination_and_protocol": {Filter{DestinationAddress: cidr(t, "192.0.2.7/32"), Protocol: 17}, []uint32{A.IPV4}},
		"any_ipv6":                 {Filter{SourceAddress: cidr(t, "::/0")}, []uint32{A.IPV6}},
		"ipv4_protocol":            {Filter{Protocol: 17, EthernetType: 0x0800}, []uint32{A.IPV4}},
		"ipv6_protocol":            {Filter{Protocol: 17, EthernetType: 0x86DD}, []uint32{A.IPV6}},
		"protocol_only":            {Filter{Protocol: 17, Direction: PacketDirectionBoth}, []uint32{A.IPV4, A.IPV6}},
		"protocol_and_process": {Filter{
			Protocol: 17, DestinationPort: [2]uint16{53, 53}, ProcessID: 1234, UniqueFilterID: 77,
		}, []uint32{A.IPV4, A.IPV6}},
		"no_conditions": {Filter{}, []uint32{0}},
	} {
		t.Run(name, func(t *testing.T) {
			table := &filterTable{}
			filters := table.install(t)
			if filters.AddFilterBack(&test.filter) != nil || len(table.entries) != len(test.selectors) {
				t.Fatalf("driver has %d entries, want %d", len(table.entries), len(test.selectors))
			}
			for i, selector := range test.selectors {
				network := &table.entries[i].NetworkFilter
				if network.Selector != selector {
					t.Errorf("selector %d = %d, want %d", i, network.Selector, selector)
				}
				if test.filter.Protocol != 0 && (selector == A.IPV4 && network.GetIPv4().Protocol != test.filter.Protocol ||
					selector == A.IPV6 && network.GetIPv6().Protocol != test.filter.Protocol) {
					t.Errorf("entry %d does not match the protocol", i)
				}
			}
			before := append([]A.StaticFilter(nil), table.entries...)
			if _, err := filters.LoadTable(); err != nil {
				t.Fatal(err)
			}
			if len(filters.Filters) != 1 || !filters.Contains(&test.filter) {
				t.Errorf("loading changed the filter:\n got %+v\nwant %+v", filters.Filters, &test.filter)
			}
			if err := filters.StoreTable(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(table.entries, before) {
				t.Errorf("storing changed the entries:\n got %+v\nwant %+v", table.entries, before)
			}
			if filters.RemoveFilter(0) != nil || len(table.entries) != 0 {
				t.Errorf("%d entries are left after removing the filter", len(table.entries))
			}
		})
	}
}

func TestStaticFilterRejectsInvalidAddresses(t *testing.T) {
	for name, filter := range map[string]Filter{
		"mixed_versions": {SourceAddress: cidr(t, "10.0.0.0/8"), DestinationAddress: cidr(t, "2001:db8::/32")},
		"invalid_mask":   {SourceAddress: net.IPNet{IP: net.IPv4(10, 0, 0, 0), Mask: net.IPMask{255}}},
	} {
		if _, err := toStaticFilters(&filter); err == nil {
			t.Errorf("%s: filter was accepted", name)
		}
	}
}

// filterTable emulates the filter table of the driver.
type filterTable struct {
	entries  []A.StaticFilter
	resets   int
	version  uint32
	reported uint32 // added to the reported table size
	failCode uint32 // this request fails
	onCall   func(code uint32) error

	failDeleteID    uint64 // the entry with this ID cannot be deleted
	refuseDuplicate bool   // entries with an ID in use are refused, unlike in driver 3.8.4

	// afterRead runs after the table was read, for example to let a process exit at that moment.
	afterRead func()
}

func (d *filterTable) install(t *testing.T) *StaticFilters {
	const size = int(unsafe.Sizeof(A.StaticFilter{}))
	previous := winio.DeviceIoControl
	t.Cleanup(func() { winio.DeviceIoControl = previous })

	insert := func(index int, in unsafe.Pointer) error {
		if index > len(d.entries) {
			return windows.ERROR_INVALID_PARAMETER
		}
		var entry A.StaticFilter
		copy((*[size]byte)(unsafe.Pointer(&entry))[:], (*[size]byte)(in)[:])
		if d.refuseDuplicate && countID(&A.StaticFilterTable{StaticFilters: d.entries}, entry.UniqueFilterID) > 0 {
			return windows.ERROR_ALREADY_EXISTS
		}
		d.entries = append(d.entries[:index:index], append([]A.StaticFilter{entry}, d.entries[index:]...)...)
		return nil
	}
	remove := func(index int) error {
		if index < 0 || index >= len(d.entries) {
			return windows.ERROR_NOT_FOUND
		}
		d.entries = append(d.entries[:index:index], d.entries[index+1:]...)
		return nil
	}

	winio.DeviceIoControl = func(_ windows.Handle, code uint32, in *byte, sizeIn uint32, out *byte, sizeOut uint32, returned *uint32, _ *windows.Overlapped) error {
		if d.failCode != 0 && code == d.failCode {
			return windows.ERROR_GEN_FAILURE
		}
		if d.onCall != nil {
			if err := d.onCall(code); err != nil {
				return err
			}
		}
		switch code {
		case A.IOCTL_NDISRD_GET_VERSION:
			*(*uint32)(unsafe.Pointer(out)) = d.version
		case A.IOCTL_NDISRD_ADD_PACKET_FILTER_FRONT:
			return insert(0, unsafe.Pointer(in))
		case A.IOCTL_NDISRD_ADD_PACKET_FILTER_BACK:
			return insert(len(d.entries), unsafe.Pointer(in))
		case A.IOCTL_NDISRD_INSERT_FILTER_BY_INDEX:
			request := (*[4 + size]byte)(unsafe.Pointer(in))
			return insert(int(binary.LittleEndian.Uint32(request[:])), unsafe.Pointer(&request[4]))
		case A.IOCTL_NDISRD_REMOVE_FILTER_BY_INDEX:
			return remove(int(*(*uint32)(unsafe.Pointer(in))))
		case A.IOCTL_NDISRD_DELETE_FILTER_BY_ID:
			id := *(*uint64)(unsafe.Pointer(in))
			if d.failDeleteID != 0 && id == d.failDeleteID {
				return windows.ERROR_GEN_FAILURE
			}
			// As in driver 3.8.4, this removes every entry with the ID, and fails like this if there is none.
			var left []A.StaticFilter
			for i := range d.entries {
				if d.entries[i].ValidFields&A.FILTER_ID_VALID == 0 || d.entries[i].UniqueFilterID != id {
					left = append(left, d.entries[i])
				}
			}
			if len(left) == len(d.entries) {
				return windows.ERROR_GEN_FAILURE
			}
			d.entries = left
		case A.IOCTL_NDISRD_RESET_PACKET_FILTERS:
			d.entries = nil
			d.resets++
		case A.IOCTL_NDISRD_SET_PACKET_FILTERS:
			if sizeIn <= 8 {
				return windows.ERROR_INVALID_PARAMETER
			}
			d.entries = nil
			for offset := 8; offset < int(sizeIn); offset += size {
				_ = insert(len(d.entries), unsafe.Pointer(&(*[1 << 20]byte)(unsafe.Pointer(in))[offset]))
			}
		case A.IOCTL_NDISRD_GET_PACKET_FILTERS_TABLESIZE:
			*(*uint32)(unsafe.Pointer(out)) = uint32(len(d.entries)) + d.reported
			*returned = 4
		case A.IOCTL_NDISRD_GET_PACKET_FILTERS:
			table := (*[1 << 20]byte)(unsafe.Pointer(out))
			count := (int(sizeOut) - 8) / size
			if count > len(d.entries) {
				count = len(d.entries)
			}
			binary.LittleEndian.PutUint32(table[:], uint32(count))
			for i := 0; i < count; i++ {
				copy(table[8+i*size:], (*[size]byte)(unsafe.Pointer(&d.entries[i]))[:])
			}
			*returned = uint32(8 + count*size)
			if d.afterRead != nil {
				d.afterRead()
			}
		}
		return nil
	}
	return &StaticFilters{NdisApi: &A.NdisApi{}}
}

// exit removes the filters of a process the way the driver does when the process exits.
func (d *filterTable) exit(processID uint64) {
	var entries []A.StaticFilter
	for i := range d.entries {
		if d.entries[i].ProcessID != processID {
			entries = append(entries, d.entries[i])
		}
	}
	d.entries = entries
}

// The tests below tell the filters apart by their source ports.

func numbered(number uint16) Filter {
	return Filter{SourcePort: [2]uint16{number, number}}
}

func (d *filterTable) expect(t *testing.T, want ...uint16) {
	t.Helper()
	var got []uint16
	for i := range d.entries {
		got = append(got, d.entries[i].TransportFilter.GetTCPUDP().SourcePort.StartRange)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("driver has filters %v, want %v", got, want)
	}
}

func (f *StaticFilters) expect(t *testing.T, want ...uint16) {
	t.Helper()
	var got []uint16
	for i := range f.Filters {
		got = append(got, f.Filters[i].SourcePort[0])
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("list has filters %v, want %v", got, want)
	}
}

func addAll(t *testing.T, filters *StaticFilters, all ...Filter) {
	t.Helper()
	for i := range all {
		if filters.AddFilterBack(&all[i]) != nil {
			t.Fatalf("filter %d was not added", i)
		}
	}
}

func TestNewStaticFiltersChecksDriverVersion(t *testing.T) {
	table := &filterTable{}
	table.install(t)
	api := &A.NdisApi{} // pretend that the device was opened
	loaded := reflect.ValueOf(api).Elem().FieldByName("isDriverLoaded")
	*(*bool)(unsafe.Pointer(loaded.UnsafeAddr())) = true
	for version, supported := range map[uint32]bool{
		0x02033000: false, 0x06013000: false, 0x07003000: false, // 3.2.3, 3.6.1 and 3.7.0
		0x07013000: true, 0x08043000: true, 0x00004000: true, // 3.7.1, 3.8.4 and 4.0.0
	} {
		table.version = version
		filters, err := NewStaticFilters(api, true, true)
		if (err == nil) != supported || (filters != nil) != supported {
			t.Errorf("version %#x: err = %v", version, err)
		}
	}
	table.failCode = A.IOCTL_NDISRD_GET_VERSION
	if _, err := NewStaticFilters(api, true, true); err == nil {
		t.Error("unknown version was accepted")
	}
}

func TestRemoveFiltersIfKeepsListInSync(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	addAll(t, filters, numbered(1), numbered(2), numbered(3), numbered(4), numbered(5), numbered(6))
	if err := filters.RemoveFiltersIf(func(f *Filter) bool { return f.SourcePort[0] != 2 && f.SourcePort[0] != 5 }); err != nil {
		t.Error(err)
	}
	filters.expect(t, 2, 5)
	table.expect(t, 2, 5)
	if filters.RemoveFilter(-1) == nil || filters.RemoveFilter(2) == nil || filters.InsertFilter(&Filter{}, -1) == nil || filters.InsertFilter(&Filter{}, 3) == nil {
		t.Error("invalid position was accepted")
	}
}

// The errors tell why the driver or the list has refused a change, and the list is only changed on success.
func TestStaticFilterErrors(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	first, second := numbered(1), numbered(2)
	first.UniqueFilterID, second.UniqueFilterID = 5, 6
	addAll(t, filters, first, second)

	reserved, invalid := numbered(3), numbered(3)
	reserved.UniqueFilterID = companionIDFlag | 7
	invalid.SourceAddress = net.IPNet{IP: net.IP{1, 2}}
	both := Filter{Protocol: 17}
	expect := func(what string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", what, err, want)
		}
		filters.expect(t, 1, 2)
		table.expect(t, 1, 2)
	}
	expect("duplicate ID", filters.AddFilterBack(&first), errDuplicateID)
	expect("reserved ID", filters.AddFilterFront(&reserved), errReservedID)
	expect("invalid address", filters.InsertFilter(&invalid, 1), errInvalidAddress)
	expect("insert position", filters.InsertFilter(&both, 3), errInvalidPosition)
	expect("remove position", filters.RemoveFilter(2), errInvalidPosition)
	expect("zero ID", filters.RemoveFilterById(0), ErrFilterNotFound)
	expect("unknown ID", filters.RemoveFilterById(7), ErrFilterNotFound)

	for code, call := range map[uint32]func() error{
		A.IOCTL_NDISRD_ADD_PACKET_FILTER_FRONT: func() error { return filters.AddFilterFront(&both) },
		A.IOCTL_NDISRD_ADD_PACKET_FILTER_BACK:  func() error { return filters.AddFilterBack(&both) },
		A.IOCTL_NDISRD_INSERT_FILTER_BY_INDEX:  func() error { return filters.InsertFilter(&both, 1) },
		A.IOCTL_NDISRD_DELETE_FILTER_BY_ID:     func() error { return filters.RemoveFilter(0) },
		A.IOCTL_NDISRD_GET_PACKET_FILTERS:      func() error { return filters.RemoveFilterById(5) },
		A.IOCTL_NDISRD_RESET_PACKET_FILTERS:    filters.Close,
	} {
		table.failCode = code
		expect("failed request", call(), windows.ERROR_GEN_FAILURE)
	}

	// The filter that cannot be removed stays in the list, and the others are removed anyway.
	table.failCode, table.failDeleteID = 0, 5
	if err := filters.RemoveFiltersIf(func(*Filter) bool { return true }); !errors.Is(err, windows.ERROR_GEN_FAILURE) {
		t.Errorf("RemoveFiltersIf: err = %v", err)
	}
	filters.expect(t, 1)
	table.expect(t, 1)

	if err := filters.Close(); err != nil || len(filters.Filters) != 0 || len(table.entries) != 0 {
		t.Errorf("Close: err = %v, %d filters and %d entries are left", err, len(filters.Filters), len(table.entries))
	}
}

// An error also tells if the first entry of a filter could not be taken back after the second one was refused.
func TestAddFilterReportsEntryLeftBehind(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	adds := 0
	table.onCall = func(code uint32) error {
		switch code {
		case A.IOCTL_NDISRD_ADD_PACKET_FILTER_BACK:
			if adds++; adds == 2 {
				return windows.ERROR_NOT_ENOUGH_MEMORY
			}
		case A.IOCTL_NDISRD_DELETE_FILTER_BY_ID:
			return windows.ERROR_GEN_FAILURE
		}
		return nil
	}
	err := filters.AddFilterBack(&Filter{Protocol: 17})
	if !errors.Is(err, windows.ERROR_NOT_ENOUGH_MEMORY) || !strings.Contains(err.Error(), "left in the driver") {
		t.Errorf("err = %v", err)
	}
	if len(filters.Filters) != 0 || len(table.entries) != 1 {
		t.Errorf("%d filters and %d entries, want 0 and 1", len(filters.Filters), len(table.entries))
	}
}

func TestFiltersOfExitedProcesses(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	bound := numbered(1)
	bound.ProcessID = 1234
	addAll(t, filters, bound, numbered(2), numbered(3), numbered(4))
	table.exit(1234)

	inserted := numbered(9)
	if filters.InsertFilter(&inserted, 2) != nil || filters.RemoveFilter(1) != nil {
		t.Fatal("filter was not changed")
	}
	filters.expect(t, 1, 9, 3, 4)
	table.expect(t, 9, 3, 4)

	if err := filters.Sync(); err != nil {
		t.Fatal(err)
	}
	filters.expect(t, 9, 3, 4)

	// Removing a filter that is gone must not touch the others, but a failure must be reported.
	table.entries = table.entries[1:]
	if filters.RemoveFilter(0) != nil {
		t.Error("filter that is gone was not removed from the list")
	}
	table.failCode = A.IOCTL_NDISRD_DELETE_FILTER_BY_ID
	if filters.RemoveFilter(0) == nil {
		t.Error("failure was not reported")
	}
	filters.expect(t, 3, 4)
	table.expect(t, 3, 4)
}

func foreignWithID(number uint16, id uint64) A.StaticFilter {
	entry := foreignPorts(number)
	entry.ValidFields |= A.FILTER_ID_VALID
	entry.UniqueFilterID = id
	return entry
}

// The driver removes all entries with an ID at once, including those of other applications.
func TestRemoveFilterWithDuplicateID(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	mine, both := numbered(1), numbered(2)
	mine.UniqueFilterID = 5
	both.Protocol, both.UniqueFilterID = 17, 6
	addAll(t, filters, mine, both)
	table.entries = append(table.entries, foreignWithID(100, 5), foreignWithID(101, 6))
	want := append([]A.StaticFilter(nil), table.entries...)

	restarted := &StaticFilters{NdisApi: filters.NdisApi}
	if filters.RemoveFilter(0) == nil || filters.RemoveFilter(1) == nil || filters.RemoveFilterById(5) == nil || restarted.RemoveFilterById(5) == nil {
		t.Error("filter was removed together with one of another application")
	}
	if !reflect.DeepEqual(table.entries, want) || len(filters.Filters) != 2 {
		t.Error("the filters were changed")
	}

	if _, err := filters.LoadTable(); err != nil {
		t.Fatal(err)
	}
	if err := filters.StoreTable(); err != nil {
		t.Fatal(err)
	}
	if len(table.entries) != len(want) || table.entries[0].UniqueFilterID != 5 {
		t.Error("the first filter with the ID did not keep it")
	}
	if len(filters.Filters) != 4 || filters.RemoveFilterById(6) != nil || filters.RemoveFilter(0) != nil {
		t.Error("filter was not removed after storing the table")
	}
	filters.expect(t, 100, 101)
	table.expect(t, 100, 101)

	// Without loading them from the driver, two filters with the same ID are a mistake of the caller.
	if filters.Filters = []Filter{mine, mine}; filters.StoreTable() == nil {
		t.Error("filters with the same ID were stored")
	}
}

// Another application may use the ID of a filter that was removed with its process.
func TestRemoveFilterWithReusedID(t *testing.T) {
	for name, remove := range map[string]func(*StaticFilters) bool{
		"position": func(f *StaticFilters) bool { return f.RemoveFilter(0) == nil },
		"id":       func(f *StaticFilters) bool { return f.RemoveFilterById(5) == nil },
		"sync":     func(f *StaticFilters) bool { return f.Sync() == nil },
	} {
		table := &filterTable{}
		filters := table.install(t)
		mine := numbered(1)
		mine.Protocol, mine.UniqueFilterID, mine.ProcessID = 17, 5, 1234
		addAll(t, filters, mine, numbered(2))
		table.exit(1234)
		table.entries = append(table.entries, foreignWithID(100, 5), foreignWithID(101, 5|companionIDFlag))
		if !remove(filters) {
			t.Errorf("%s: filter that is gone was not removed from the list", name)
		}
		filters.expect(t, 2)
		table.expect(t, 2, 100, 101)
	}
}

func TestRemoveFilterByIdKeepsUnrelatedIPv6Filter(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	both, single := numbered(1), numbered(2)
	both.Protocol, both.UniqueFilterID, single.UniqueFilterID = 17, 76, 77
	addAll(t, filters, both, single)
	foreign := foreignWithID(100, 77|companionIDFlag)
	foreign.ValidFields |= A.NETWORK_LAYER_VALID
	foreign.NetworkFilter.SetIPv6(A.IPv6Filter{ValidFields: A.IP_V6_FILTER_PROTOCOL, Protocol: 6})
	table.entries = append(table.entries, foreign)
	entries := append([]A.StaticFilter(nil), table.entries...)

	for _, restarted := range []bool{false, true} {
		table.entries = append([]A.StaticFilter(nil), entries...)
		if restarted {
			filters = &StaticFilters{NdisApi: filters.NdisApi}
		}
		if filters.RemoveFilterById(76) != nil || filters.RemoveFilterById(77) != nil {
			t.Error("filter was not removed")
		}
		table.expect(t, 100)
	}
}

func TestDuplicateOfGeneratedID(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	both := numbered(1)
	both.Protocol = 17
	addAll(t, filters, both)
	for i := 0; i < 2; i++ { // the IPv4 and the IPv6 entry
		table.entries = append(table.entries[:2:2], foreignWithID(100, table.entries[i].UniqueFilterID))
		if filters.RemoveFilter(0) == nil || filters.RemoveFilterById(table.entries[0].UniqueFilterID) == nil || len(table.entries) != 3 {
			t.Error("filter was removed together with one of another application")
		}
	}

	// The same applies if a filter that was just added has to be removed again.
	added := 0
	table.entries, filters.Filters = nil, nil
	table.onCall = func(code uint32) error {
		if code == A.IOCTL_NDISRD_ADD_PACKET_FILTER_BACK {
			if added++; added == 2 {
				table.entries = append(table.entries, foreignWithID(100, table.entries[0].UniqueFilterID))
				return windows.ERROR_GEN_FAILURE
			}
		}
		return nil
	}
	if filters.AddFilterBack(&both) == nil {
		t.Error("failure was not reported")
	}
	table.expect(t, 1, 100)
}

func TestStoreTableWithConflictingCompanionID(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	both := numbered(2)
	both.Protocol, both.UniqueFilterID = 17, 6
	addAll(t, filters, both)
	table.entries = append(table.entries, foreignWithID(100, 6|companionIDFlag))
	if _, err := filters.LoadTable(); err != nil {
		t.Fatal(err)
	}
	if err := filters.StoreTable(); err != nil {
		t.Fatal(err)
	}
	if filters.RemoveFilter(0) != nil {
		t.Error("filter was not removed")
	}
	table.expect(t, 100)
}

func TestRemoveFilterByGeneratedID(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	both := numbered(2)
	both.Protocol = 17
	addAll(t, filters, numbered(1), both, numbered(3))
	for _, index := range []int{1, 0} { // the IPv4 entry of the second filter, then the first filter
		if filters.RemoveFilterById(table.entries[index].UniqueFilterID) != nil {
			t.Error("filter was not removed")
		}
	}
	filters.expect(t, 3)
	if err := filters.StoreTable(); err != nil {
		t.Fatal(err)
	}
	table.expect(t, 3)
}

func TestInsertFilterWhileProcessExits(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	bound := numbered(1)
	bound.ProcessID = 1234
	addAll(t, filters, bound, numbered(2), numbered(3), Filter{SourcePort: [2]uint16{4, 4}, Protocol: 17})
	table.afterRead = func() { table.exit(1234) }

	inserted := Filter{SourcePort: [2]uint16{9, 9}, Protocol: 17}
	if filters.InsertFilter(&inserted, 2) != nil {
		t.Fatal("filter was not inserted")
	}
	filters.expect(t, 1, 2, 9, 3, 4)
	table.expect(t, 2, 9, 9, 3, 4, 4)
	for i, selector := range []uint32{A.IPV4, A.IPV6} {
		if table.entries[1+i].NetworkFilter.Selector != selector {
			t.Errorf("entry %d has selector %d", i, table.entries[1+i].NetworkFilter.Selector)
		}
	}
}

func TestInsertFilterWhileTableGrows(t *testing.T) {
	for _, protocol := range []uint8{0, 17} {
		table := &filterTable{}
		filters := table.install(t)
		addAll(t, filters, numbered(1), numbered(2), numbered(3))
		grown := false
		table.afterRead = func() {
			if !grown {
				grown = true
				table.entries = append([]A.StaticFilter{foreignPorts(100)}, table.entries...)
			}
		}
		inserted := numbered(9)
		inserted.Protocol = protocol
		if filters.InsertFilter(&inserted, 1) != nil {
			t.Fatal("filter was not inserted")
		}
		filters.expect(t, 1, 9, 2, 3)
		if protocol == 0 {
			table.expect(t, 100, 1, 9, 2, 3)
		} else {
			table.expect(t, 100, 1, 9, 9, 2, 3)
		}
	}
}

func TestInsertFilterIntoReorderedTable(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	addAll(t, filters, numbered(1), numbered(2))
	table.entries[0], table.entries[1] = table.entries[1], table.entries[0]
	inserted := numbered(9)
	if filters.InsertFilter(&inserted, 1) == nil {
		t.Error("filter was inserted although there is no right place for it")
	}
	table.expect(t, 2, 1)
	filters.expect(t, 1, 2)
}

func TestAddFilterKeepsNothingOnFailure(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	addAll(t, filters, numbered(1), numbered(2))
	filter := Filter{SourcePort: [2]uint16{9, 9}, Protocol: 17}
	for _, code := range []uint32{
		A.IOCTL_NDISRD_ADD_PACKET_FILTER_FRONT, A.IOCTL_NDISRD_ADD_PACKET_FILTER_BACK,
		A.IOCTL_NDISRD_INSERT_FILTER_BY_INDEX, A.IOCTL_NDISRD_GET_PACKET_FILTERS,
	} {
		table.failCode = code
		for position := 0; position <= 2; position++ {
			before := len(filters.Filters)
			if filters.InsertFilter(&filter, position) == nil {
				table.failCode = 0
				if filters.RemoveFilter(position) != nil {
					t.Fatal("filter was not removed")
				}
				table.failCode = code
			}
			if len(filters.Filters) != before || len(table.entries) != 2 {
				t.Errorf("%#x, position %d: %d filters, %d entries", code, position, len(filters.Filters), len(table.entries))
			}
		}
	}
	table.expect(t, 1, 2)
}

func TestRemoveFilterById(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	first, second := numbered(1), numbered(2)
	first.UniqueFilterID, second.UniqueFilterID = 77, 78
	first.Protocol = 17
	addAll(t, filters, first, second)
	if filters.RemoveFilterById(0) == nil || filters.RemoveFilterById(79) == nil {
		t.Error("unknown filter was removed")
	}
	if filters.AddFilterBack(&second) == nil {
		t.Error("filter with the same ID was added")
	}
	if filters.RemoveFilterById(77) != nil {
		t.Error("filter was not removed")
	}
	filters.expect(t, 2)
	table.expect(t, 2)
}

func TestRemoveFilterByIdWithoutListEntry(t *testing.T) {
	table := &filterTable{}
	first := table.install(t)
	both, single := numbered(1), numbered(2)
	both.Protocol, both.UniqueFilterID = 17, 77
	single.UniqueFilterID = 78
	addAll(t, first, both, single, numbered(3))
	reserved := numbered(4)
	reserved.UniqueFilterID = 1<<63 | 79
	if first.AddFilterBack(&reserved) == nil {
		t.Error("filter with a reserved ID was added")
	}
	foreign := foreignPorts(4) // similar IDs do not make two entries one filter
	foreign.ValidFields |= A.FILTER_ID_VALID
	foreign.UniqueFilterID = 1<<63 | 78
	table.entries = append(table.entries, foreign)

	// As if the application was restarted, without LoadTable.
	restarted := &StaticFilters{NdisApi: first.NdisApi}
	if restarted.AddFilterBack(&single) == nil || restarted.InsertFilter(&both, 0) == nil {
		t.Error("filter was added although its ID is in use")
	}
	table.failCode = A.IOCTL_NDISRD_DELETE_FILTER_BY_ID
	if restarted.RemoveFilterById(77) == nil || restarted.RemoveFilterById(5) == nil {
		t.Error("failure was not reported")
	}
	table.failCode = 0
	if restarted.RemoveFilterById(77) != nil {
		t.Error("filter was not removed")
	}
	table.expect(t, 2, 3, 4)
	if restarted.RemoveFilterById(78) != nil || restarted.RemoveFilterById(78) == nil {
		t.Error("filter was not removed")
	}
	table.expect(t, 3, 4)
}

// If only one of the two entries can be removed, the other one must still be removable by the ID of the
// filter, also after the table is loaded or stored again.
func TestRemoveFilterAfterPartialFailure(t *testing.T) {
	for _, generated := range []bool{false, true} {
		for failing := 0; failing < 2; failing++ {
			for _, step := range []string{"retry", "load", "store", "restart"} {
				table := &filterTable{}
				filters := table.install(t)
				filter := numbered(1)
				filter.Protocol = 17
				if !generated {
					filter.UniqueFilterID = 77
				}
				addAll(t, filters, filter, numbered(2))
				id := table.entries[0].UniqueFilterID
				table.failDeleteID = table.entries[failing].UniqueFilterID
				if filters.RemoveFilter(0) == nil {
					t.Fatal("failure was not reported")
				}
				table.failDeleteID = 0

				if step == "load" || step == "store" {
					if _, err := filters.LoadTable(); err != nil {
						t.Fatal(err)
					}
				}
				if step == "store" {
					if err := filters.StoreTable(); err != nil {
						t.Fatal(err)
					}
				}
				if step == "restart" {
					filters = &StaticFilters{NdisApi: filters.NdisApi}
				}
				if step == "retry" && generated {
					if filters.RemoveFilter(0) != nil {
						t.Error("filter was not removed")
					}
				} else if filters.RemoveFilterById(id) != nil && !generated {
					t.Errorf("entry %d, %s: filter was not removed by its ID", failing, step)
				}
				if !generated || step == "retry" {
					table.expect(t, 2)
				}
			}
		}
	}

	// A table that only has the second entry, however this has happened.
	table := &filterTable{}
	filters := table.install(t)
	filter := numbered(1)
	filter.Protocol, filter.UniqueFilterID = 17, 77
	addAll(t, filters, filter, numbered(2))
	table.entries = table.entries[1:]
	for _, step := range []func() error{
		func() error { _, err := filters.LoadTable(); return err }, filters.StoreTable,
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	// It may be a filter of another application, so this takes its own ID.
	if filters.RemoveFilterById(77) == nil || filters.RemoveFilterById(77|companionIDFlag) != nil {
		t.Error("remaining entry was not removed by its own ID only")
	}
	filters.expect(t, 2)
	table.expect(t, 2)
}

// A failed insertion must only take back what it has added itself.
func TestFailedInsertKeepsFiltersOfOthers(t *testing.T) {
	for name, test := range map[string]struct {
		protocol        uint8
		refuseDuplicate bool
	}{
		"refused": {0, true}, "accepted": {0, false}, "refused_both": {17, true}, "accepted_both": {17, false},
	} {
		table := &filterTable{refuseDuplicate: test.refuseDuplicate}
		filters := table.install(t)
		addAll(t, filters, numbered(1), numbered(2))
		theirs := foreignPorts(100)
		theirs.ValidFields |= A.FILTER_ID_VALID
		theirs.UniqueFilterID = 77
		reads := 0
		table.afterRead = func() {
			if reads++; reads == 2 { // after the ID was checked
				table.entries = append([]A.StaticFilter{theirs}, table.entries...)
			}
		}
		inserted := numbered(9)
		inserted.Protocol, inserted.UniqueFilterID = test.protocol, 77
		if filters.InsertFilter(&inserted, 1) == nil {
			t.Errorf("%s: filter was inserted although its ID is in use", name)
		}
		if len(table.entries) == 0 || table.entries[0] != theirs {
			t.Errorf("%s: the filter of the other application was removed", name)
		}
		if test.refuseDuplicate {
			table.expect(t, 100, 1, 2)
		}
		filters.expect(t, 1, 2)
	}
}

func TestRemoveSplitFilterById(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	filter := numbered(1)
	filter.Protocol, filter.UniqueFilterID = 17, 77
	addAll(t, filters, filter, numbered(2))
	// Another application puts an entry between the two of the filter.
	table.entries = []A.StaticFilter{table.entries[0], foreignPorts(9), table.entries[1], table.entries[2]}
	if _, err := filters.LoadTable(); err != nil {
		t.Fatal(err)
	}
	filters.expect(t, 1, 9, 1, 2)
	if filters.RemoveFilterById(77) != nil {
		t.Error("filter was not removed")
	}
	filters.expect(t, 9, 2)
	table.expect(t, 9, 2)
}

// Whatever fails or happens in between, a filter that was removed by its ID must not come back with StoreTable, also
// if its two entries are separate filters in the list.
func TestRemovedSplitFilterStaysRemoved(t *testing.T) {
	const processID = 1234
	withoutID := func(entries []A.StaticFilter, id uint64) []A.StaticFilter {
		var left []A.StaticFilter
		for i := range entries {
			if entries[i].UniqueFilterID != id {
				left = append(left, entries[i])
			}
		}
		return left
	}
	nothing := func(*filterTable) {}
	type change struct {
		name string
		run  func(*filterTable)
	}
	changes := []change{
		{"nothing", nothing},
		{"exit", func(d *filterTable) { d.exit(processID) }},
		{"IPv4 entry removed", func(d *filterTable) { d.entries = withoutID(d.entries, 77) }},
		{"IPv6 entry removed", func(d *filterTable) { d.entries = withoutID(d.entries, 77|companionIDFlag) }},
	}
	for _, failure := range []string{"none", "IPv4", "IPv6", "first read", "second read"} {
		for _, before := range changes {
			for _, between := range changes {
				name := failure + ", " + before.name + ", " + between.name
				table := &filterTable{}
				filters := table.install(t)
				filter := numbered(1)
				filter.Protocol, filter.UniqueFilterID, filter.ProcessID = 17, 77, processID
				addAll(t, filters, filter, numbered(2))
				table.entries = []A.StaticFilter{table.entries[0], foreignPorts(9), table.entries[1], table.entries[2]}
				if _, err := filters.LoadTable(); err != nil {
					t.Fatal(err)
				}
				before.run(table)

				sizes := 0
				table.onCall = func(code uint32) error {
					if code == A.IOCTL_NDISRD_GET_PACKET_FILTERS_TABLESIZE {
						sizes++
						if failure == "first read" && sizes == 1 || failure == "second read" && sizes == 2 {
							return windows.ERROR_GEN_FAILURE
						}
					}
					return nil
				}
				switch failure {
				case "IPv4":
					table.failDeleteID = 77
				case "IPv6":
					table.failDeleteID = 77 | companionIDFlag
				}
				err := filters.RemoveFilterById(77)
				table.onCall, table.failDeleteID = nil, 0
				if err != nil {
					between.run(table)
					// The whole filter may be gone by now, and the list with it.
					if err := filters.RemoveFilterById(77); err != nil && err != ErrFilterNotFound {
						t.Errorf("%s: %v", name, err)
					}
				} else if failure != "none" && before.name == "nothing" && failure != "second read" {
					t.Errorf("%s: failure was not reported", name)
				}
				table.expect(t, 9, 2)
				filters.expect(t, 9, 2)
				if err := filters.StoreTable(); err != nil {
					t.Fatal(err)
				}
				table.expect(t, 9, 2)
				if t.Failed() {
					t.Fatal(name)
				}
			}
		}
	}
}

// The driver may have the IPv6 entry although the list was loaded without it, or the other way round.
func TestRemoveFilterByIdTakesBothEntries(t *testing.T) {
	for _, missing := range []int{0, 1} {
		table := &filterTable{}
		filters := table.install(t)
		filter := numbered(1)
		filter.Protocol, filter.UniqueFilterID = 17, 77
		addAll(t, filters, filter, numbered(2))
		all := table.entries
		table.entries = append([]A.StaticFilter{all[1-missing]}, all[2])
		if _, err := filters.LoadTable(); err != nil {
			t.Fatal(err)
		}
		table.entries = all
		if err := filters.RemoveFilterById(77); err != nil {
			t.Error(err)
		}
		table.expect(t, 2)
		filters.expect(t, 2)
	}
}

// A filter for IPv4 only that was added here has no second entry, so a matching one belongs to another application.
func TestRemoveFilterByIdOfSingleVersion(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	filter := numbered(1)
	filter.Protocol, filter.UniqueFilterID = 17, 77
	addAll(t, filters, filter)
	theirs := table.entries[1]
	table.entries, filters.Filters = nil, nil
	filter.SourceAddress = net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}
	addAll(t, filters, filter)
	table.entries = append(table.entries, theirs)
	if err := filters.RemoveFilterById(77); err != nil {
		t.Error(err)
	}
	if len(table.entries) != 1 || table.entries[0] != theirs {
		t.Errorf("driver has %d entries", len(table.entries))
	}
}

// foreignPorts returns an entry like numbered, but without a unique ID.
func foreignPorts(number uint16) A.StaticFilter {
	filter := numbered(number)
	entries, err := toStaticFilters(&filter)
	if err != nil {
		panic(err)
	}
	return entries[0]
}

func TestLoadTableWhileItGrows(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	addAll(t, filters, numbered(1))
	growth := 40
	table.onCall = func(code uint32) error {
		if code == A.IOCTL_NDISRD_GET_PACKET_FILTERS {
			for ; growth > 0; growth-- {
				table.entries = append(table.entries, foreignPorts(2))
			}
		}
		return nil
	}
	if _, err := filters.LoadTable(); err != nil || len(filters.Filters) != 41 {
		t.Errorf("loaded %d filters, err = %v", len(filters.Filters), err)
	}
}

func TestLoadAndStoreTable(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	addAll(t, filters, numbered(7), numbered(8))
	table.reported = 1 // one filter disappears between the calls
	if loaded, err := filters.LoadTable(); err != nil || loaded.TableSize != 2 {
		t.Fatalf("table = %+v, err = %v", loaded, err)
	}
	table.reported = 0
	filters.expect(t, 7, 8)
	if err := filters.StoreTable(); err != nil || table.resets != 0 {
		t.Fatalf("resets = %d, err = %v", table.resets, err)
	}

	// The list is public, so it may hold copies and new filters when it is stored.
	filters.Filters = append(filters.Filters, filters.Filters[0], numbered(9))
	if err := filters.StoreTable(); err != nil {
		t.Fatal(err)
	}
	table.expect(t, 7, 8, 7, 9)
	if filters.RemoveFilter(2) != nil {
		t.Error("copy was not removed")
	}
	filters.expect(t, 7, 8, 9)
	table.expect(t, 7, 8, 9)

	filters.Filters[0].UniqueFilterID, filters.Filters[1].UniqueFilterID = 5, 5
	if filters.StoreTable() == nil {
		t.Error("filters with the same ID were stored")
	}

	table.entries = nil
	if _, err := filters.LoadTable(); err != nil || len(filters.Filters) != 0 {
		t.Fatalf("filters = %v, err = %v", filters.Filters, err)
	}
	if err := filters.StoreTable(); err != nil || table.resets != 1 {
		t.Fatalf("empty table: resets = %d, err = %v", table.resets, err)
	}
}

// foreignEntries returns entries as other applications may set them, without unique IDs and with
// conditions that a Filter cannot express.
func foreignEntries() []A.StaticFilter {
	entries := make([]A.StaticFilter, 5)
	for i := range entries {
		entries[i].DirectionFlags = A.PACKET_FLAG_ON_RECEIVE
		entries[i].FilterAction = A.FILTER_PACKET_DROP
	}

	entries[0].ValidFields = A.NETWORK_LAYER_VALID // all IPv6
	entries[0].NetworkFilter.SetIPv6(A.IPv6Filter{})

	ranged := A.IPv4Filter{ValidFields: A.IP_V4_FILTER_SRC_ADDRESS | A.IP_V4_FILTER_PROTOCOL, Protocol: 6}
	ranged.SourceAddress.SetRange(A.IPv4Range{StartIP: 1, EndIP: 9})
	entries[1].ValidFields = A.NETWORK_LAYER_VALID | A.TRANSPORT_LAYER_VALID
	entries[1].NetworkFilter.SetIPv4(ranged)
	entries[1].TransportFilter.SetTCPUDP(A.TCPUDPFilter{ValidFields: A.TCPUDP_TCP_FLAGS, TCPFlags: 2})

	entries[2].ValidFields = A.NETWORK_LAYER_VALID | A.TRANSPORT_LAYER_VALID // ICMP echo requests
	entries[2].NetworkFilter.SetIPv4(A.IPv4Filter{ValidFields: A.IP_V4_FILTER_PROTOCOL, Protocol: 1})
	entries[2].TransportFilter.SetICMP(A.ICMPFilter{ValidFields: A.ICMP_TYPE, TypeRange: A.ByteRange{StartRange: 8, EndRange: 8}})

	entries[3] = entries[0] // a duplicate
	entries[4].ValidFields = A.NETWORK_LAYER_VALID
	entries[4].NetworkFilter.Selector = 9 // unknown to this library
	return entries
}

func TestStoreTableKeepsForeignConditions(t *testing.T) {
	table := &filterTable{entries: foreignEntries()}
	filters := table.install(t)
	if _, err := filters.LoadTable(); err != nil {
		t.Fatal(err)
	}
	if len(filters.Filters) != len(table.entries) {
		t.Fatalf("filters = %d", len(filters.Filters))
	}
	if filters.Contains(&Filter{Action: A.FilterActionDrop}) {
		t.Error("an entry with conditions equals a filter without any")
	}
	visible := filters.Filters[1]
	visible.StaticFilter = nil
	if filters.Contains(&visible) || !filters.Contains(&filters.Filters[1]) {
		t.Error("hidden conditions were not compared")
	}
	if err := filters.StoreTable(); err != nil {
		t.Fatal(err)
	}
	for i, want := range foreignEntries() {
		got := table.entries[i]
		got.ValidFields &^= A.FILTER_ID_VALID
		got.UniqueFilterID = 0
		if got != want {
			t.Errorf("entry %d changed:\n got %+v\nwant %+v", i, got, want)
		}
	}
}

func TestChangedForeignFiltersAreNotWidened(t *testing.T) {
	table := &filterTable{entries: foreignEntries()}
	filters := table.install(t)
	if _, err := filters.LoadTable(); err != nil {
		t.Fatal(err)
	}
	for i := range filters.Filters {
		filters.Filters[i].Action = A.FilterActionPass
	}
	filters.Filters[1].DestinationAddress = cidr(t, "192.0.2.0/24")
	filters.Filters[1].DestinationPort = [2]uint16{80, 80}
	if err := filters.StoreTable(); err != nil {
		t.Fatal(err)
	}
	want := foreignEntries()
	for i, entry := range table.entries {
		if entry.FilterAction != A.FILTER_PACKET_PASS || i != 1 &&
			(entry.NetworkFilter != want[i].NetworkFilter || entry.TransportFilter != want[i].TransportFilter) {
			t.Errorf("entry %d: %+v", i, entry)
		}
	}
	ipv4, ports := table.entries[1].NetworkFilter.GetIPv4(), table.entries[1].TransportFilter.GetTCPUDP()
	if source := ipv4.SourceAddress.GetRange(); source == nil || source.EndIP != 9 || ipv4.Protocol != 6 ||
		ipv4.ValidFields != A.IP_V4_FILTER_SRC_ADDRESS|A.IP_V4_FILTER_DEST_ADDRESS|A.IP_V4_FILTER_PROTOCOL {
		t.Errorf("network conditions: %+v", ipv4)
	}
	if ports.ValidFields != A.TCPUDP_DEST_PORT|A.TCPUDP_TCP_FLAGS || ports.TCPFlags != 2 || ports.DestinationPort.EndRange != 80 {
		t.Errorf("transport conditions: %+v", ports)
	}

	// Ports cannot be combined with ICMP types, and nothing is known about the last entry.
	filters.Filters[2].DestinationPort = [2]uint16{80, 80}
	if filters.StoreTable() == nil {
		t.Error("ICMP conditions were replaced")
	}
	filters.Filters[2].DestinationPort = [2]uint16{}
	filters.Filters[4].Protocol = 6
	if filters.StoreTable() == nil {
		t.Error("unknown conditions were replaced")
	}
}

// Entries without a unique ID could only be removed by index, which is not safe: a process may exit, or
// another application may change the table, right before the request.
func TestRemoveFilterWithoutID(t *testing.T) {
	bound := foreignEntries()
	bound[0].ValidFields |= A.PROCESS_ID_VALID
	bound[0].ProcessID = 1234
	table := &filterTable{entries: bound}
	filters := table.install(t)
	if _, err := filters.LoadTable(); err != nil {
		t.Fatal(err)
	}
	table.afterRead = func() { table.exit(1234) }
	if filters.RemoveFilter(1) == nil || len(filters.Filters) != 5 {
		t.Error("filter was removed by its index")
	}
	if !reflect.DeepEqual(table.entries, foreignEntries()[1:]) {
		t.Errorf("entries have changed: %+v", table.entries)
	}
	if filters.RemoveFilter(0) != nil || len(filters.Filters) != 4 {
		t.Error("filter that is gone was not removed from the list")
	}

	if err := filters.StoreTable(); err != nil {
		t.Fatal(err)
	}
	if filters.RemoveFilter(0) != nil || len(filters.Filters) != 3 || len(table.entries) != 3 {
		t.Error("filter was not removed after it was stored with an ID")
	}
	for i, want := range foreignEntries()[2:] {
		if table.entries[i].NetworkFilter != want.NetworkFilter {
			t.Errorf("entry %d was replaced", i)
		}
	}
}

// Runs random changes while requests fail, processes exit and another application changes the table.
func TestStaticFiltersUnderRandomFailures(t *testing.T) {
	const foreignBase, processID = 1000, 1234
	for seed := int64(0); seed < 300; seed++ {
		random := rand.New(rand.NewSource(seed))
		table := &filterTable{}
		filters := table.install(t)
		failures := random.Intn(4) // in percent
		next, deleteFailed := uint16(1), false
		var foreign []uint16
		table.onCall = func(code uint32) error {
			if random.Intn(100) < failures {
				deleteFailed = deleteFailed || code == A.IOCTL_NDISRD_DELETE_FILTER_BY_ID || code == A.IOCTL_NDISRD_GET_PACKET_FILTERS ||
					code == A.IOCTL_NDISRD_GET_PACKET_FILTERS_TABLESIZE
				return windows.ERROR_GEN_FAILURE
			}
			switch random.Intn(20) {
			case 0:
				table.exit(processID)
			case 1:
				number := uint16(foreignBase + len(foreign))
				foreign = append([]uint16{number}, foreign...)
				table.entries = append([]A.StaticFilter{foreignPorts(number)}, table.entries...)
			}
			return nil
		}

		for step := 0; step < 30; step++ {
			deleteFailed = false
			before := append([]Filter(nil), filters.Filters...)
			filter := numbered(next)
			next++
			filter.Protocol = uint8(random.Intn(2)) * 17
			filter.UniqueFilterID = uint64(random.Intn(2)) * uint64(next)
			filter.ProcessID = uint64(random.Intn(2)) * processID
			position := random.Intn(len(before) + 1)
			change, success := 0, false
			switch operation := random.Intn(6); {
			case operation < 4:
				change, success = 1, filters.InsertFilter(&filter, position) == nil
			case position == len(before):
			case operation == 4 || before[position].UniqueFilterID == 0:
				change, success = -1, filters.RemoveFilter(position) == nil
			default:
				change, success = -1, filters.RemoveFilterById(before[position].UniqueFilterID) == nil
			}
			if !success {
				change = 0
			}
			if len(filters.Filters) != len(before)+change {
				t.Fatalf("seed %d, step %d: %d filters after %d, change %d", seed, step, len(filters.Filters), len(before), change)
			}

			// The driver has the filters of the list in the same order, those of the other application, and
			// nothing else unless removing something has failed.
			positions := map[uint16]int{}
			for i := range filters.Filters {
				positions[filters.Filters[i].SourcePort[0]] = i
			}
			last := -1
			var others []uint16
			for i := range table.entries {
				number := table.entries[i].TransportFilter.GetTCPUDP().SourcePort.StartRange
				if number >= foreignBase {
					others = append(others, number)
					continue
				}
				current, listed := positions[number]
				if !listed {
					if !deleteFailed {
						t.Fatalf("seed %d, step %d: filter %d is left in the driver", seed, step, number)
					}
					continue
				}
				if current < last {
					t.Fatalf("seed %d, step %d: filter %d is in the wrong place", seed, step, number)
				}
				last = current
			}
			if !reflect.DeepEqual(others, foreign) {
				t.Fatalf("seed %d, step %d: filters of the other application are %v, want %v", seed, step, others, foreign)
			}
			if deleteFailed {
				// Drop what is left in the driver, so that the next step can be checked again.
				var entries []A.StaticFilter
				for i := range table.entries {
					number := table.entries[i].TransportFilter.GetTCPUDP().SourcePort.StartRange
					if _, listed := positions[number]; listed || number >= foreignBase {
						entries = append(entries, table.entries[i])
					}
				}
				table.entries = entries
			}
		}

		// Filters with an ID can be removed by it after the table was loaded, even if only a part is left.
		table.onCall = nil
		for i := 0; i < len(table.entries); i++ {
			if random.Intn(4) == 0 && table.entries[i].UniqueFilterID != 0 {
				table.entries = append(table.entries[:i:i], table.entries[i+1:]...)
			}
		}
		if _, err := filters.LoadTable(); err != nil {
			t.Fatal(err)
		}
		for id := uint64(1); id <= uint64(next); id++ {
			for _, entryID := range []uint64{id, id | companionIDFlag} {
				left := countID(&A.StaticFilterTable{StaticFilters: table.entries}, entryID) > 0
				if (filters.RemoveFilterById(entryID) == nil) != left {
					t.Fatalf("seed %d: removing filter %#x returned %v", seed, entryID, !left)
				}
			}
		}
		if _, err := filters.LoadTable(); err != nil {
			t.Fatal(err)
		}
		for i := range table.entries {
			if id := table.entries[i].UniqueFilterID; id != 0 && !isGeneratedID(id) {
				t.Fatalf("seed %d: an entry with ID %#x is left", seed, id)
			}
		}
	}
}

func TestRemoveFilterByIdAfterFailedStore(t *testing.T) {
	table := &filterTable{}
	f := table.install(t)
	first, second := numbered(1), numbered(2)
	first.UniqueFilterID, second.UniqueFilterID = 10, 20
	addAll(t, f, first, second)
	// The attempted edit swaps two IDs and leaves both unique.
	f.Filters[0].UniqueFilterID, f.Filters[1].UniqueFilterID = 20, 10
	table.failCode = A.IOCTL_NDISRD_SET_PACKET_FILTERS
	if f.StoreTable() == nil {
		t.Fatal("expected failed StoreTable")
	}
	table.failCode = 0
	table.expect(t, 1, 2)
	removed := f.RemoveFilterById(10) == nil
	t.Logf("RemoveFilterById(10) returned %v", removed)
	if len(table.entries) == 0 || table.entries[len(table.entries)-1].UniqueFilterID != 20 {
		t.Fatalf("unrelated ID 20 was deleted, remaining driver entries=%d", len(table.entries))
	}
}

func TestRemoveFilterByIdIgnoredIDField(t *testing.T) {
	unused := foreignWithID(1, 77)
	unused.ValidFields &^= A.FILTER_ID_VALID
	table := &filterTable{entries: []A.StaticFilter{unused, foreignWithID(2, 77)}}
	f := table.install(t)
	if _, err := f.LoadTable(); err != nil {
		t.Fatal(err)
	}
	if f.RemoveFilterById(77) != nil {
		t.Error("unused raw field blocked removal of the only rule with ID 77")
	}
	table.expect(t, 1)
	f.expect(t, 1)
}

func TestAddFilterIgnoresUnusedIDField(t *testing.T) {
	unused := foreignWithID(1, 77)
	unused.ValidFields &^= A.FILTER_ID_VALID
	table := &filterTable{entries: []A.StaticFilter{unused}}
	filters := table.install(t)
	if _, err := filters.LoadTable(); err != nil {
		t.Fatal(err)
	}
	added := numbered(2)
	added.UniqueFilterID = 77
	addAll(t, filters, added)
	table.expect(t, 1, 2)
	if filters.AddFilterBack(&added) == nil {
		t.Error("filter with an ID in use was added")
	}
}

// A filter must not lose its ID to another one without an error, in whatever order they are stored.
func TestStoreTableRefusesTakenID(t *testing.T) {
	table := &filterTable{}
	filters := table.install(t)
	first, second, both, plain := numbered(1), numbered(2), numbered(3), numbered(4)
	first.UniqueFilterID, second.UniqueFilterID = 5, 6
	both.Protocol, both.UniqueFilterID = 17, 7
	addAll(t, filters, first, second, both, plain)
	generated := table.entries[4].UniqueFilterID
	lone := foreignWithID(5, 8|companionIDFlag)
	lone.ValidFields |= A.NETWORK_LAYER_VALID
	lone.NetworkFilter.SetIPv6(A.IPv6Filter{ValidFields: A.IP_V6_FILTER_PROTOCOL, Protocol: 6})
	table.entries = append(table.entries, lone)
	entries := append([]A.StaticFilter(nil), table.entries...)

	for _, test := range []struct {
		index int
		id    uint64
	}{{0, 6}, {1, 5}, {0, 7}, {2, 5}, {3, 5}, {0, generated}, {2, generated}, {2, 8}, {0, 7 | companionIDFlag}, {2, 7 | companionIDFlag}} {
		if _, err := filters.LoadTable(); err != nil {
			t.Fatal(err)
		}
		filters.expect(t, 1, 2, 3, 4, 5)
		filters.Filters[test.index].UniqueFilterID = test.id
		if filters.StoreTable() == nil {
			t.Errorf("filter %d has got the ID %#x of another one", test.index, test.id)
			table.entries = append([]A.StaticFilter(nil), entries...)
		}
	}

	// Filters can still swap their IDs.
	if _, err := filters.LoadTable(); err != nil {
		t.Fatal(err)
	}
	filters.Filters[0].UniqueFilterID, filters.Filters[1].UniqueFilterID = 6, 5
	if err := filters.StoreTable(); err != nil {
		t.Fatal(err)
	}
	if filters.RemoveFilterById(5) != nil {
		t.Error("filter was not removed")
	}
	filters.expect(t, 1, 3, 4, 5)
}

func TestStoreTableIgnoresUnusedIDField(t *testing.T) {
	for _, id := range []uint64{7, 7 | companionIDFlag, generatedIDPrefix << 32} {
		unused := foreignWithID(1, id)
		unused.ValidFields &^= A.FILTER_ID_VALID
		table := &filterTable{entries: []A.StaticFilter{unused}}
		filters := table.install(t)
		if _, err := filters.LoadTable(); err != nil {
			t.Fatal(err)
		}
		added := numbered(2)
		added.Protocol, added.UniqueFilterID = 17, 7
		addAll(t, filters, added)
		if err := filters.StoreTable(); err != nil {
			t.Fatal(err)
		}
		if got := table.entries[0].UniqueFilterID; got == id || !isGeneratedID(got) {
			t.Errorf("the unused ID %#x was replaced by %#x", id, got)
		}
		if filters.RemoveFilterById(7) != nil {
			t.Error("filter was not removed")
		}
		table.expect(t, 1)
	}
}
