//go:build windows

package driver

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	A "github.com/wiresock/ndisapi-go/v2"
	"github.com/wiresock/ndisapi-go/v2/internal/winio"
)

// fakeDriver emulates the parts of the driver the packet filters rely on.
type fakeDriver struct {
	sync.Mutex
	adapters    *A.TcpAdapterList
	modes       map[A.Handle]uint32
	events      map[A.Handle]windows.Handle
	flushes     map[A.Handle]int
	gone        map[A.Handle]bool // adapters whose handle the driver does not know any more
	listEvent   windows.Handle
	queue       []A.IntermediateBuffer
	sections    []unsafe.Pointer
	toAdapter   int
	toMstcp     int
	onSetMode   func(A.AdapterMode) error
	failCode    uint32   // this request fails
	failAdapter A.Handle // if set, only SET_ADAPTER_MODE and SET_EVENT requests for this adapter fail
	invalidSize int
}

// TestMain keeps the tests away from a driver that is installed on the computer. A filter that a failed test
// left running retries in the background, also after the fake driver of that test is gone.
func TestMain(m *testing.M) {
	checkHandlesStrictly()
	winio.DeviceIoControl = func(windows.Handle, uint32, *byte, uint32, *byte, uint32, *uint32, *windows.Overlapped) error {
		return windows.ERROR_ACCESS_DENIED
	}
	openDriver = func() (*A.NdisApi, error) { return nil, windows.ERROR_ACCESS_DENIED }
	os.Exit(m.Run())
}

// checkHandlesStrictly lets Windows end the process if it uses an invalid handle. Some systems do this anyway, so it
// should also show up on the others.
func checkHandlesStrictly() {
	const (
		processStrictHandleCheckPolicy         = 3
		raiseExceptionOnInvalidHandleReference = 1 << 0
		handleExceptionsPermanentlyEnabled     = 1 << 1
	)
	flags := uint32(raiseExceptionOnInvalidHandleReference | handleExceptionsPermanentlyEnabled)
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetProcessMitigationPolicy")
	if ok, _, err := proc.Call(processStrictHandleCheckPolicy, uintptr(unsafe.Pointer(&flags)), unsafe.Sizeof(flags)); ok == 0 {
		fmt.Println("invalid handles are not checked strictly:", err)
	}
}

func newFakeDriver(t *testing.T, adapterNames ...string) *fakeDriver {
	t.Helper()
	d := &fakeDriver{modes: map[A.Handle]uint32{}, events: map[A.Handle]windows.Handle{}, flushes: map[A.Handle]int{}, gone: map[A.Handle]bool{}}
	d.setAdapters(adapterNames...)

	previousIoControl, previousOpen := winio.DeviceIoControl, openDriver
	winio.DeviceIoControl = d.deviceIoControl
	openDriver = func() (*A.NdisApi, error) { return &A.NdisApi{}, nil }
	t.Cleanup(func() { winio.DeviceIoControl, openDriver = previousIoControl, previousOpen })

	return d
}

func (d *fakeDriver) setAdapters(names ...string) {
	list := &A.TcpAdapterList{AdapterCount: uint32(len(names))}
	for i, name := range names {
		copy(list.AdapterNameList[i][:], name)
		list.AdapterHandle[i] = A.Handle{name[len(name)-1]}
	}
	d.Lock()
	d.adapters = list
	d.Unlock()
}

func (d *fakeDriver) adapterList() *A.TcpAdapterList {
	d.Lock()
	defer d.Unlock()
	return d.adapters
}

func (d *fakeDriver) deviceIoControl(_ windows.Handle, code uint32, in *byte, sizeIn uint32, out *byte, _ uint32, returned *uint32, _ *windows.Overlapped) error {
	d.Lock()
	defer d.Unlock()

	if d.failCode != 0 && code == d.failCode &&
		(d.failAdapter == A.Handle{} || d.failAdapter == *(*A.Handle)(unsafe.Pointer(in))) { // the first field of both
		return windows.ERROR_GEN_FAILURE
	}

	switch code {
	case A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.IOCTL_NDISRD_GET_ADAPTER_MODE, A.IOCTL_NDISRD_SET_EVENT, A.IOCTL_NDISRD_FLUSH_ADAPTER_QUEUE:
		if d.gone[*(*A.Handle)(unsafe.Pointer(in))] {
			return windows.ERROR_INVALID_HANDLE // as driver 3.8.4 does for an adapter that was removed
		}
	}

	pointerSize := uint32(unsafe.Sizeof(uintptr(0)))
	switch code {
	case A.IOCTL_NDISRD_GET_TCPIP_INTERFACES:
		*(*A.TcpAdapterList)(unsafe.Pointer(out)) = *d.adapters
	case A.IOCTL_NDISRD_SET_ADAPTER_MODE:
		mode := (*A.AdapterMode)(unsafe.Pointer(in))
		if d.onSetMode != nil {
			if err := d.onSetMode(*mode); err != nil {
				return err
			}
		}
		d.modes[mode.AdapterHandle] = mode.Flags
	case A.IOCTL_NDISRD_GET_ADAPTER_MODE:
		mode := (*A.AdapterMode)(unsafe.Pointer(in))
		mode.Flags = d.modes[mode.AdapterHandle]
	case A.IOCTL_NDISRD_SET_EVENT:
		event := (*A.AdapterEvent)(unsafe.Pointer(in))
		d.events[event.AdapterHandle] = event.Event
	case A.IOCTL_NDISRD_FLUSH_ADAPTER_QUEUE:
		d.flushes[*(*A.Handle)(unsafe.Pointer(in))]++
	case A.IOCTL_NDISRD_SET_ADAPTER_EVENT:
		d.listEvent = *(*windows.Handle)(unsafe.Pointer(in))
	case A.IOCTL_NDISRD_READ_PACKETS:
		request := (*A.EtherMultiRequest)(unsafe.Pointer(in))
		if sizeIn != 16+request.PacketsNumber*pointerSize {
			d.invalidSize++
		}
		n := 0
		for ; n < int(request.PacketsNumber) && n < len(d.queue); n++ {
			*request.EthernetPackets[n].Buffer = d.queue[n]
		}
		d.queue = d.queue[n:]
		if n == 0 {
			return windows.ERROR_GEN_FAILURE
		}
		request.PacketsSuccess = uint32(n)
	case A.IOCTL_NDISRD_SEND_PACKETS_TO_ADAPTER:
		d.toAdapter += int((*A.EtherMultiRequest)(unsafe.Pointer(in)).PacketsNumber)
	case A.IOCTL_NDISRD_SEND_PACKETS_TO_MSTCP:
		d.toMstcp += int((*A.EtherMultiRequest)(unsafe.Pointer(in)).PacketsNumber)
	case A.IOCTL_NDISRD_READ_PACKETS_UNSORTED, A.IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER_UNSORTED, A.IOCTL_NDISRD_SEND_PACKET_TO_MSTCP_UNSORTED:
		if sizeIn != pointerSize+4 {
			d.invalidSize++
		}
		request := (*struct {
			packets *[1 << 16]*A.IntermediateBuffer
			num     uint32
		})(unsafe.Pointer(in))
		switch code {
		case A.IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER_UNSORTED:
			d.toAdapter += int(request.num)
		case A.IOCTL_NDISRD_SEND_PACKET_TO_MSTCP_UNSORTED:
			d.toMstcp += int(request.num)
		default:
			n := 0
			for ; n < int(request.num) && n < len(d.queue); n++ {
				*request.packets[n] = d.queue[n]
			}
			d.queue = d.queue[n:]
			request.num = uint32(n)
		}
	case A.IOCTL_NDISRD_INITIALIZE_FAST_IO, A.IOCTL_NDISRD_ADD_SECOND_FAST_IO_SECTION:
		if sizeIn != pointerSize+4 {
			d.invalidSize++
		}
		if code == A.IOCTL_NDISRD_INITIALIZE_FAST_IO {
			d.sections = nil
		}
		d.sections = append(d.sections, unsafe.Pointer((*A.InitializeFastIOParams)(unsafe.Pointer(in)).Header))
	}
	*returned = 0
	return nil
}

// testPackets returns n packets, every other one being outgoing, that carry their index as the payload.
func testPackets(adapter A.Handle, n int) []A.IntermediateBuffer {
	packets := make([]A.IntermediateBuffer, n)
	for i := range packets {
		packets[i].HAdapterQLinkUnion.SetAdapter(adapter)
		packets[i].DeviceFlags = A.PACKET_FLAG_ON_SEND << uint(i%2)
		packets[i].Length = 60
		packets[i].Buffer[0], packets[i].Buffer[1] = byte(i), byte(i>>8)
		packets[i].Buffer[A.MAX_ETHER_FRAME-1] = byte(i)
	}
	return packets
}

// receive queues packets and signals the event of the adapter just once.
func (d *fakeDriver) receive(adapter A.Handle, n int) {
	d.Lock()
	defer d.Unlock()
	d.queue = append(d.queue, testPackets(adapter, n)...)
	_ = windows.SetEvent(d.events[adapter])
}

// writeSection writes packets to a shared section the way the driver does.
func writeSection(section unsafe.Pointer, first int, packets []A.IntermediateBuffer) {
	join := (*uint32)(section)
	var state A.FastIOWriteUnion
	state.SetNumberOfPackets(uint16(first))
	state.SetWriteInProgressFlag(1)
	atomic.StoreUint32(join, *state.GetJoin())
	for i := range packets {
		target := (*A.PackedIntermediateBuffer)(unsafe.Pointer(uintptr(section) + 8 + uintptr(first+i)*1566))
		copy(target[:], (*A.PackedIntermediateBuffer)(unsafe.Pointer(&packets[i]))[:])
	}
	state.SetNumberOfPackets(uint16(first + len(packets)))
	state.SetWriteInProgressFlag(0)
	atomic.StoreUint32(join, *state.GetJoin())
}

func (d *fakeDriver) sent() (toAdapter, toMstcp int) {
	d.Lock()
	defer d.Unlock()
	return d.toAdapter, d.toMstcp
}

func (d *fakeDriver) mode(adapter A.Handle) uint32 {
	d.Lock()
	defer d.Unlock()
	return d.modes[adapter]
}

// fail makes the given requests for an adapter fail.
func (d *fakeDriver) fail(code uint32, adapter A.Handle) {
	d.Lock()
	defer d.Unlock()
	d.failCode, d.failAdapter = code, adapter
}

func (d *fakeDriver) flushCount(adapter A.Handle) int {
	d.Lock()
	defer d.Unlock()
	return d.flushes[adapter]
}

func (d *fakeDriver) event(adapter A.Handle) windows.Handle {
	d.Lock()
	defer d.Unlock()
	return d.events[adapter]
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if condition() {
			return
		}
	}
	t.Fatalf("timed out waiting until %s", what)
}

// closeInTime fails instead of blocking the whole test run if Close hangs.
func closeInTime(t *testing.T, filter PacketFilter) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- filter.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close hangs")
	}
}
