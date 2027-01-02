//go:build windows

package ndisapi

import (
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

const nativeStaticFilterSize = 232

// TestNativeLayout pins the structures shared with the driver to the packed layout declared in
// include/Common.h of the native SDK.
func TestNativeLayout(t *testing.T) {
	var (
		adapters TcpAdapterList
		buffer   IntermediateBuffer
		multi    EtherMultiRequest
		ras      RASLinkInfo
		filter   StaticFilter
		section  FastIOSection
	)

	for _, tc := range []struct {
		name      string
		got, want uintptr
	}{
		{"TCP_AdapterList", unsafe.Sizeof(adapters), 8836},
		{"TCP_AdapterList.m_nAdapterHandle", unsafe.Offsetof(adapters.AdapterHandle), 8196},
		{"TCP_AdapterList.m_nAdapterMediumList", unsafe.Offsetof(adapters.AdapterMediumList), 8452},
		{"TCP_AdapterList.m_czCurrentAddress", unsafe.Offsetof(adapters.CurrentAddress), 8580},
		{"TCP_AdapterList.m_usMTU", unsafe.Offsetof(adapters.MTU), 8772},
		{"INTERMEDIATE_BUFFER", IntermediateBufferSize, 1566},
		{"INTERMEDIATE_BUFFER.m_FilterID", unsafe.Offsetof(buffer.FilterID), 32},
		{"INTERMEDIATE_BUFFER.m_IBuffer", unsafe.Offsetof(buffer.Buffer), 52},
		{"ETH_M_REQUEST.EthPacket", unsafe.Offsetof(multi.EthernetPackets), 16},
		{"ADAPTER_MODE", unsafe.Sizeof(AdapterMode{}), 12},
		{"RAS_LINK_INFO", unsafe.Sizeof(ras), 2072},
		{"RAS_LINK_INFO.ProtocolBuffer", unsafe.Offsetof(ras.ProtocolBuffer), 24},
		{"RAS_LINKS", unsafe.Sizeof(RASLinks{}), 530436},
		{"IP_V4_FILTER", unsafe.Sizeof(IPv4Filter{}), 32},
		{"IP_V6_FILTER", unsafe.Sizeof(IPv6Filter{}), 80},
		{"TCPUDP_FILTER", unsafe.Sizeof(TCPUDPFilter{}), 16},
		{"ICMP_FILTER", unsafe.Sizeof(ICMPFilter{}), 8},
		{"STATIC_FILTER", unsafe.Sizeof(filter), nativeStaticFilterSize},
		{"STATIC_FILTER.m_LastReset", unsafe.Offsetof(filter.LastReset), 20},
		{"STATIC_FILTER.m_PacketsIn", unsafe.Offsetof(filter.PacketsIn), 24},
		{"STATIC_FILTER.m_DataLinkFilter", unsafe.Offsetof(filter.DataLinkFilter), 56},
		{"STATIC_FILTER.m_NetworkFilter", unsafe.Offsetof(filter.NetworkFilter), 80},
		{"STATIC_FILTER.m_TransportFilter", unsafe.Offsetof(filter.TransportFilter), 164},
		{"STATIC_FILTER.m_ulProcessId", unsafe.Offsetof(filter.ProcessID), 184},
		{"STATIC_FILTER.m_ulUniqueFilterId", unsafe.Offsetof(filter.UniqueFilterID), 192},
		{"STATIC_FILTER.m_ulReserved", unsafe.Offsetof(filter.Reserved), 200},
		{"FAST_IO_SECTION.fast_io_packets", unsafe.Offsetof(section.FastIOPackets), 8},
		{"FAST_IO_SECTION.fast_io_packets stride", unsafe.Sizeof(section.FastIOPackets[0]), 1566},
		{"INITIALIZE_FAST_IO_PARAMS", uintptr(initializeFastIOParamsSize), unsafe.Sizeof(uintptr(0)) + 4},
		{"UNSORTED_READ_SEND_REQUEST", uintptr(unsortedReadSendRequestSize), unsafe.Sizeof(uintptr(0)) + 4},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

func TestInsertStaticFilterSendsPackedRequest(t *testing.T) {
	filter := StaticFilter{Adapter: Handle{1, 2, 3}, FilterAction: FILTER_PACKET_DROP, PacketsIn: 7}
	called := false
	mockDeviceIoControl(t, func(_ windows.Handle, code uint32, in *byte, sizeIn uint32, _ *byte, _ uint32, _ *uint32, _ *windows.Overlapped) error {
		called = true
		if code != IOCTL_NDISRD_INSERT_FILTER_BY_INDEX || sizeIn != 4+nativeStaticFilterSize {
			t.Fatalf("code %#x size %d, want %#x size %d", code, sizeIn, uint32(IOCTL_NDISRD_INSERT_FILTER_BY_INDEX), 4+nativeStaticFilterSize)
		}
		request := (*[4 + nativeStaticFilterSize]byte)(unsafe.Pointer(in))
		if got := binary.LittleEndian.Uint32(request[:]); got != 5 {
			t.Errorf("position = %d, want 5", got)
		}
		var got StaticFilter
		copy((*[nativeStaticFilterSize]byte)(unsafe.Pointer(&got))[:], request[4:])
		if got != filter {
			t.Errorf("filter = %+v, want %+v", got, filter)
		}
		return nil
	})
	if err := (&NdisApi{}).InsertStaticFilter(&filter, 5); err != nil || !called {
		t.Fatalf("err = %v, called = %v", err, called)
	}
	if err := (&NdisApi{}).InsertStaticFilter(nil, 0); err == nil {
		t.Error("nil filter was accepted")
	}
}

func TestDeleteStaticFilterById(t *testing.T) {
	const id = uint64(0x1122334455667788)
	called := false
	mockDeviceIoControl(t, func(_ windows.Handle, code uint32, in *byte, sizeIn uint32, _ *byte, _ uint32, _ *uint32, _ *windows.Overlapped) error {
		called = true
		if code != 0x83002154 || sizeIn != 8 || *(*uint64)(unsafe.Pointer(in)) != id {
			t.Errorf("unexpected request %#x of %d bytes", code, sizeIn)
		}
		return nil
	})
	if err := (&NdisApi{}).DeleteStaticFilterById(id); err != nil || !called {
		t.Fatalf("err = %v, called = %v", err, called)
	}
}

// The native SDK refuses the reserved adapter value, since replacing it with zero would apply the
// filter to all adapters.
func TestUnmappedAdapterIsRejected(t *testing.T) {
	mockDeviceIoControl(t, func(windows.Handle, uint32, *byte, uint32, *byte, uint32, *uint32, *windows.Overlapped) error {
		t.Error("request reached the driver")
		return nil
	})
	api := &NdisApi{}
	filter := &StaticFilter{Adapter: Handle{0xFF, 0xFF, 0xFF, 0xFF}}
	for name, err := range map[string]error{
		"front":  api.AddStaticFilterFront(filter),
		"back":   api.AddStaticFilterBack(filter),
		"insert": api.InsertStaticFilter(filter, 0),
		"table":  api.SetPacketFilterTable(&StaticFilterTable{StaticFilters: []StaticFilter{{}, *filter}}),
	} {
		if err != windows.ERROR_INVALID_HANDLE {
			t.Errorf("%s: err = %v, want %v", name, err, windows.ERROR_INVALID_HANDLE)
		}
	}
}

func TestMultiPacketRequestsSendOnlyUsedEntries(t *testing.T) {
	api := &NdisApi{}
	entry := uint32(unsafe.Sizeof(EthernetPacket{}))
	var gotSize uint32
	calls := 0
	mockDeviceIoControl(t, func(_ windows.Handle, _ uint32, in *byte, sizeIn uint32, out *byte, sizeOut uint32, _ *uint32, _ *windows.Overlapped) error {
		calls++
		gotSize = sizeIn
		if out != nil {
			if in != out || sizeIn != sizeOut {
				t.Error("read request must use one buffer for input and output")
			}
			(*EtherMultiRequest)(unsafe.Pointer(out)).PacketsSuccess = 2
		}
		return nil
	})

	for _, n := range []uint32{1, 3, MaximumPacketBlock} {
		request := &EtherMultiRequest{PacketsNumber: n}
		want := 16 + n*entry
		if err := api.SendPacketsToAdapter(request); err != nil || gotSize != want {
			t.Errorf("SendPacketsToAdapter(%d): size %d, want %d, err %v", n, gotSize, want, err)
		}
		if err := api.SendPacketsToMstcp(request); err != nil || gotSize != want {
			t.Errorf("SendPacketsToMstcp(%d): size %d, want %d, err %v", n, gotSize, want, err)
		}
		var wantErr error
		if n < 2 {
			wantErr = windows.ERROR_INVALID_DATA // the fake driver claims to have read two packets
		}
		if err := api.ReadPackets(request); err != wantErr || gotSize != want {
			t.Errorf("ReadPackets(%d): size %d, want %d, err %v, want %v", n, gotSize, want, err, wantErr)
		}
	}

	calls = 0
	for _, n := range []uint32{0, MaximumPacketBlock + 1} {
		request := &EtherMultiRequest{PacketsNumber: n}
		if api.SendPacketsToAdapter(request) == nil || api.SendPacketsToMstcp(request) == nil || api.ReadPackets(request) == nil {
			t.Errorf("request with %d packets was accepted", n)
		}
	}
	if calls != 0 {
		t.Errorf("%d invalid requests reached the driver", calls)
	}
}

func TestUnsortedRequests(t *testing.T) {
	api := &NdisApi{}
	packets := []*IntermediateBuffer{{}, {}, {}}
	for name, tc := range map[string]struct {
		code uint32
		call func([]*IntermediateBuffer, uint32, *uint32) bool
	}{
		"read":             {IOCTL_NDISRD_READ_PACKETS_UNSORTED, api.ReadPacketsUnsorted},
		"send_to_adapters": {IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER_UNSORTED, api.SendPacketsToAdaptersUnsorted},
		"send_to_mstcp":    {IOCTL_NDISRD_SEND_PACKET_TO_MSTCP_UNSORTED, api.SendPacketsToMstcpUnsorted},
	} {
		t.Run(name, func(t *testing.T) {
			var result error
			reported := uint32(2)
			mockDeviceIoControl(t, func(_ windows.Handle, code uint32, in *byte, sizeIn uint32, _ *byte, sizeOut uint32, _ *uint32, _ *windows.Overlapped) error {
				request := (*unsortedReadSendRequest)(unsafe.Pointer(in))
				if code != tc.code || sizeIn != unsortedReadSendRequestSize || sizeOut != sizeIn || request.Packets != &packets[0] || request.PacketsNum != 3 {
					t.Errorf("unexpected request %#x, sizes %d/%d, %+v", code, sizeIn, sizeOut, request)
				}
				request.PacketsNum = reported
				return result
			})
			var n uint32
			if !tc.call(packets, 3, &n) || n != 2 {
				t.Errorf("count = %d, want 2", n)
			}
			reported = 10
			if !tc.call(packets, 3, &n) || n != 3 {
				t.Errorf("count = %d, want it clamped to 3", n)
			}
			if tc.call(packets, 4, &n) || n != 0 {
				t.Error("count beyond the slice was accepted")
			}
			result = errors.New("driver error")
			n = 9
			if tc.call(packets, 3, &n) || n != 0 {
				t.Error("driver error was not reported")
			}
		})
	}
}

func TestGetIntermediateBufferPoolSizeReturnsDriverValue(t *testing.T) {
	mockDeviceIoControl(t, func(_ windows.Handle, code uint32, _ *byte, _ uint32, out *byte, _ uint32, _ *uint32, _ *windows.Overlapped) error {
		if code != IOCTL_NDISRD_QUERY_IB_POOL_SIZE {
			t.Fatalf("unexpected IOCTL %#x", code)
		}
		*(*uint32)(unsafe.Pointer(out)) = 2048
		return nil
	})
	if size, err := (&NdisApi{}).GetIntermediateBufferPoolSize(); err != nil || size != 2048 {
		t.Fatalf("size = %d, err = %v", size, err)
	}
}

// Adapter names are usually taken as is from the fixed-size, NUL-padded driver array.
func TestNdiswanNamesAcceptNulPadding(t *testing.T) {
	mockNdiswanRegistry(t, map[string]*ndiswanTestKey{
		REGSTR_NETWORK_CONTROL_CLASS:                   {names: []string{"0001"}},
		REGSTR_NETWORK_CONTROL_CLASS + `\0001`:         {strings: map[string]string{"ComponentId": REGSTR_COMPONENTID_NDISWANIPV6}},
		REGSTR_NETWORK_CONTROL_CLASS + `\0001\Linkage`: {strings: map[string]string{"Export": `\DEVICE\{wan-guid}`}},
	})
	api := &NdisApi{}
	if !api.IsNdiswanIPv6("\\DEVICE\\{wan-guid}\x00\x00") {
		t.Error("padded adapter name was not identified through the registry")
	}
	if !api.IsNdiswanIPv6("\\Device\\NdisWanIpv6\x00\x00") {
		t.Error("padded device name was not identified")
	}
	if api.IsNdiswanIP("\\DEVICE\\NDISWANIPV6\x00") {
		t.Error("IPv6 device name was identified as IPv4")
	}
}

func TestAddressMasks(t *testing.T) {
	v4, v6 := net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")
	for _, tc := range []struct{ in, want net.IPNet }{
		{net.IPNet{IP: v4}, net.IPNet{IP: v4.To4(), Mask: net.CIDRMask(32, 32)}},
		{net.IPNet{IP: v4, Mask: net.CIDRMask(24, 32)}, net.IPNet{IP: v4.To4(), Mask: net.CIDRMask(24, 32)}},
		{net.IPNet{IP: v4, Mask: net.CIDRMask(96+24, 128)}, net.IPNet{IP: v4.To4(), Mask: net.CIDRMask(24, 32)}},
	} {
		if got := IPv4AddressToIPNet(IPv4AddressFromIP(tc.in)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("IPv4 %v: got %v, want %v", tc.in, got, tc.want)
		}
	}
	for _, tc := range []struct{ in, want net.IPNet }{
		{net.IPNet{IP: v6}, net.IPNet{IP: v6, Mask: net.CIDRMask(128, 128)}},
		{net.IPNet{IP: v6, Mask: net.CIDRMask(64, 128)}, net.IPNet{IP: v6, Mask: net.CIDRMask(64, 128)}},
	} {
		if got := IPv6AddressToIPNet(IPv6AddressFromIP(tc.in)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("IPv6 %v: got %v, want %v", tc.in, got, tc.want)
		}
	}
	if IPv4AddressFromIP(net.IPNet{IP: v4, Mask: net.IPMask{255}}) != nil || IPv6AddressFromIP(net.IPNet{IP: v6, Mask: net.CIDRMask(24, 32)}) != nil {
		t.Error("invalid mask was accepted")
	}
}
