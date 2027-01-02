//go:build windows

package netlib

import (
	"errors"
	"net"
	"reflect"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"

	A "github.com/wiresock/ndisapi-go/v2"
	"github.com/wiresock/ndisapi-go/v2/internal/winio"
)

func TestSockaddrLayout(t *testing.T) {
	data, err := getAddrFromIPPort(net.ParseIP("192.0.2.7"), 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	v4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(&data[0]))
	if v4.Family != syscall.AF_INET || syscall.Ntohs(v4.Port) != 0x1234 || v4.Addr != [4]byte{192, 0, 2, 7} {
		t.Errorf("IPv4 sockaddr = %+v", v4)
	}

	ip := net.ParseIP("2001:db8::7")
	if data, err = getAddrFromIPPort(ip, 0x1234); err != nil {
		t.Fatal(err)
	}
	v6 := (*syscall.RawSockaddrInet6)(unsafe.Pointer(&data[0]))
	if v6.Family != syscall.AF_INET6 || syscall.Ntohs(v6.Port) != 0x1234 || !reflect.DeepEqual(net.IP(v6.Addr[:]), ip) {
		t.Errorf("IPv6 sockaddr = %+v", v6)
	}

	if _, err = getAddrFromIPPort(nil, 0); err == nil {
		t.Error("invalid address was accepted")
	}
}

func TestNetworkAdapterReportsFailedClose(t *testing.T) {
	previous := winio.DeviceIoControl
	t.Cleanup(func() { winio.DeviceIoControl = previous })
	var failCode uint32
	var codes []uint32
	winio.DeviceIoControl = func(_ windows.Handle, code uint32, _ *byte, _ uint32, _ *byte, _ uint32, _ *uint32, _ *windows.Overlapped) error {
		if code == failCode {
			return windows.ERROR_GEN_FAILURE
		}
		codes = append(codes, code)
		return nil
	}
	adapter, err := NewNetworkAdapter(&A.NdisApi{}, A.Handle{1}, MacAddress{}, "name", "name", 0, 1500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.SetMode(3); err != nil {
		t.Fatal(err)
	}

	// The event must stay set as long as the mode is.
	codes, failCode = nil, A.IOCTL_NDISRD_SET_ADAPTER_MODE
	if adapter.Close() == nil || adapter.CurrentMode.Flags != 3 || len(codes) != 0 {
		t.Errorf("mode = %d, requests = %#x", adapter.CurrentMode.Flags, codes)
	}
	failCode = A.IOCTL_NDISRD_SET_EVENT
	if adapter.Close() == nil {
		t.Error("failure was not reported")
	}
	failCode = 0
	if err := adapter.Close(); err != nil || adapter.CurrentMode.Flags != 0 {
		t.Errorf("mode = %d, err = %v", adapter.CurrentMode.Flags, err)
	}
}

func TestNetworkAdapterQueriesItsOwnMode(t *testing.T) {
	handle := A.Handle{1, 2}
	previous := winio.DeviceIoControl
	t.Cleanup(func() { winio.DeviceIoControl = previous })
	winio.DeviceIoControl = func(_ windows.Handle, _ uint32, in *byte, _ uint32, _ *byte, _ uint32, _ *uint32, _ *windows.Overlapped) error {
		if mode := (*A.AdapterMode)(unsafe.Pointer(in)); mode.AdapterHandle == handle {
			mode.Flags = 3
		}
		return nil
	}
	adapter, err := NewNetworkAdapter(&A.NdisApi{}, handle, MacAddress{}, "\\DEVICE\\{guid}\x00\x00", "name", 0, 1500, nil)
	if err != nil {
		t.Fatal(err)
	}
	if adapter.InternalName != `\DEVICE\{guid}` {
		t.Errorf("internal name = %q", adapter.InternalName)
	}
	if mode := adapter.GetMode(); mode.Flags != 3 {
		t.Errorf("mode = %+v", mode)
	}
}

func TestNetworkAdapterReleasesOnlyItsOwnEvent(t *testing.T) {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(event)
	shared, err := NewNetworkAdapter(&A.NdisApi{}, A.Handle{1}, MacAddress{}, "name", "name", 0, 1500, &event)
	if err != nil {
		t.Fatal(err)
	}
	if err := shared.CloseEvent(); err != nil {
		t.Error(err)
	}
	if err := shared.SignalEvent(); err != nil {
		t.Errorf("the event of the caller was closed: %v", err)
	}

	own, err := NewNetworkAdapter(&A.NdisApi{}, A.Handle{1}, MacAddress{}, "name", "name", 0, 1500, nil)
	if err != nil {
		t.Fatal(err)
	}
	info := own.WithoutEvent()
	if info.SignalEvent() == nil || info.SetPacketEvent() == nil || info.CloseEvent() != nil || info.InternalName != "name" {
		t.Error("the copy has an event")
	}
	if err := own.SignalEvent(); err != nil {
		t.Errorf("the original has lost its event: %v", err)
	}
	if err := own.CloseEvent(); err != nil {
		t.Error(err)
	}
	if own.SignalEvent() == nil || own.CloseEvent() != nil {
		t.Error("the event was not released")
	}
}

func TestGetBestInterfaceReportsMissingAdapter(t *testing.T) {
	_, err := GetBestInterface(nil, "127.0.0.1") // there is always a route to this one
	if !errors.Is(err, ErrAdapterNotListed) {
		t.Errorf("err = %v", err)
	}
	if _, err = GetBestInterface(nil, "invalid"); err == nil || errors.Is(err, ErrAdapterNotListed) {
		t.Errorf("err = %v", err)
	}
}
