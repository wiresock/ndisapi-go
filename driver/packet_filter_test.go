//go:build windows

package driver

import (
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	A "github.com/wiresock/ndisapi-go/v2"
	"github.com/wiresock/ndisapi-go/v2/internal/winio"
	N "github.com/wiresock/ndisapi-go/v2/netlib"
)

const tunnelMode = A.MSTCP_FLAG_SENT_TUNNEL | A.MSTCP_FLAG_RECV_TUNNEL

var testAdapter = A.Handle{'0'}

type testFilter struct {
	PacketFilter
	start func() error
	api   *A.NdisApi
}

// forEachFilter runs a test with each filter type. The filters pass all packets and count the callbacks.
func forEachFilter(t *testing.T, test func(t *testing.T, d *fakeDriver, ctx context.Context, cancel context.CancelFunc, filter testFilter, seen *int32)) {
	for _, name := range []string{"simple", "queued", "multi", "fastio", "fastio_poll"} {
		t.Run(name, func(t *testing.T) {
			d := newFakeDriver(t, "adapter0", "adapter1")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var seen int32
			callback := func(A.Handle, *A.IntermediateBuffer) A.FilterAction {
				atomic.AddInt32(&seen, 1)
				return A.FilterActionPass
			}

			var filter testFilter
			var err error
			api := &A.NdisApi{}
			switch name {
			case "simple":
				var f *SimplePacketFilter
				f, err = NewSimplePacketFilter(ctx, api, d.adapterList(), callback, callback)
				filter = testFilter{PacketFilter: f, start: func() error { return f.StartFilter(0) }}
			case "queued":
				var f *QueuedPacketFilter
				f, err = NewQueuedPacketFilter(ctx, api, d.adapterList(), callback, callback)
				filter = testFilter{PacketFilter: f, start: func() error { return f.StartFilter(0) }}
			case "multi":
				multi := func(h A.Handle, b *A.IntermediateBuffer) (A.FilterAction, *A.Handle) {
					return callback(h, b), nil
				}
				var f *QueuedMultiInterfacePacketFilter
				f, err = NewQueuedMultiInterfacePacketFilter(ctx, api, d.adapterList(), multi, multi)
				filter = testFilter{PacketFilter: f, start: func() error { return f.StartFilter(0) }}
			default:
				var f *FastIOPacketFilter
				f, err = NewFastIOPacketFilter(ctx, api, d.adapterList(), callback, callback, name == "fastio")
				filter = testFilter{PacketFilter: f, start: func() error { return f.StartFilter(0) }}
			}
			if err != nil {
				t.Fatal(err)
			}
			filter.api = api
			test(t, d, ctx, cancel, filter, &seen)
		})
	}
}

func TestFiltersStartAndCloseRepeatedly(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		for i := 0; i < 50; i++ {
			if err := filter.start(); err != nil {
				t.Fatal(err)
			}
			if filter.GetFilterState() != FilterStateRunning || d.mode(testAdapter) != tunnelMode {
				t.Fatal("filter is not running after start")
			}
			if filter.start() == nil || filter.Reconfigure() == nil {
				t.Fatal("running filter was started or reconfigured")
			}
			closeInTime(t, filter)
			if filter.GetFilterState() != FilterStateStopped || d.mode(testAdapter) != 0 {
				t.Fatal("filter is not stopped after close")
			}
			if filter.Close() == nil {
				t.Fatal("stopped filter was closed")
			}
		}
		if err := filter.Reconfigure(); err != nil {
			t.Fatal(err)
		}
	})
}

// A burst larger than one read request must be processed although its event is signaled only once.
func TestFiltersPassWholeBurst(t *testing.T) {
	const packets = 1300
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, seen *int32) {
		for run := 1; run <= 2; run++ { // must also work after a restart
			if err := filter.start(); err != nil {
				t.Fatal(err)
			}
			if _, ok := filter.PacketFilter.(*FastIOPacketFilter); ok {
				writeSection(d.sections[0], 0, testPackets(testAdapter, 650))
				writeSection(d.sections[3], 0, testPackets(testAdapter, 650))
				d.receive(testAdapter, 0)
			} else {
				d.receive(testAdapter, packets)
			}
			eventually(t, "all packets are sent", func() bool {
				toAdapter, toMstcp := d.sent()
				return toAdapter == run*packets/2 && toMstcp == run*packets/2
			})
			if got := atomic.LoadInt32(seen); got != int32(run*packets) {
				t.Errorf("callbacks = %d, want %d", got, run*packets)
			}
			closeInTime(t, filter)
		}
		if d.invalidSize != 0 {
			t.Errorf("%d requests had an unexpected size", d.invalidSize)
		}
	})
}

func TestFiltersCloseWhenContextIsCanceled(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, cancel context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		cancel()
		eventually(t, "the filter is stopped", func() bool { return filter.GetFilterState() == FilterStateStopped })
		if d.mode(testAdapter) != 0 {
			t.Error("adapter was left in the tunnel mode")
		}
		if filter.start() == nil {
			t.Error("filter was started with a canceled context")
		}
	})
}

func TestSingleFiltersRecoverFromFailedStart(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		single, ok := filter.PacketFilter.(SingleInterfacePacketFilter)
		if !ok {
			t.Skip("not a single interface filter")
		}
		for _, idx := range []int{-1, 2} {
			if single.StartFilter(idx) == nil {
				t.Errorf("adapter index %d was accepted", idx)
			}
		}
		codes := []uint32{A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.IOCTL_NDISRD_SET_EVENT}
		if fastIO, ok := single.(*FastIOPacketFilter); ok {
			codes = append(codes, A.IOCTL_NDISRD_INITIALIZE_FAST_IO, A.IOCTL_NDISRD_ADD_SECOND_FAST_IO_SECTION)
			if !fastIO.waitOnPoll {
				codes = []uint32{A.IOCTL_NDISRD_SET_ADAPTER_MODE}
			}
		}
		for _, code := range codes {
			d.failCode = code
			if filter.start() == nil || filter.GetFilterState() != FilterStateStopped {
				t.Errorf("failure of %#x: state = %v", code, filter.GetFilterState())
			}
		}
		d.failCode = 0
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		closeInTime(t, filter)
	})
}

// The list must be the one that StartFilter uses, also if the driver has another one by now.
func TestSingleFiltersReturnTheirInterfaceList(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		single, ok := filter.PacketFilter.(interface {
			SingleInterfacePacketFilter
			GetInterfaceList() []*N.NetworkAdapter
		})
		if !ok {
			return
		}
		expect := func(want ...string) {
			t.Helper()
			var got []string
			for _, adapter := range single.GetInterfaceList() {
				got = append(got, adapter.InternalName)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("list = %v, want %v", got, want)
			}
		}
		d.setAdapters("adapter2", "adapter0")
		expect("adapter0", "adapter1")
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.expectModes(t, tunnelMode, 0, 0)
		closeInTime(t, filter)
		if err := single.Reconfigure(); err != nil {
			t.Fatal(err)
		}
		expect("adapter2", "adapter0")
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.expectModes(t, 0, 0, tunnelMode)
		closeInTime(t, filter)
	})
}

// The caller may change the returned list and its adapters, for example sort them, also while the filter is running.
func TestFiltersDoNotUseTheReturnedInterfaceList(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		list := filter.PacketFilter.(interface{ GetInterfaceList() []*N.NetworkAdapter }).GetInterfaceList
		change := func() {
			adapters := list()
			adapters[0], adapters[1] = adapters[1], adapters[0]
			for _, adapter := range adapters {
				if adapter.SetPacketEvent() == nil || adapter.SignalEvent() == nil || adapter.CloseEvent() != nil {
					t.Error("the returned adapter has a packet event")
				}
				adapter.InternalName, adapter.CurrentMode.AdapterHandle = "changed", A.Handle{'9'}
			}
		}
		change()
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		event := d.event(testAdapter)
		change()
		if d.event(testAdapter) != event {
			t.Error("the packet event in the driver has changed")
		}
		if got := list(); got[0].InternalName != "adapter0" || got[1].GetAdapter() != (A.Handle{'1'}) {
			t.Error("the list of the filter has changed")
		}
		closeInTime(t, filter)
		d.expectModes(t, 0, 0)
		if d.flushCount(testAdapter) != 1 || d.flushCount(A.Handle{'1'}) != 0 {
			t.Errorf("flushes = %v", d.flushes)
		}
	})
}

// handleCount returns the number of handles that this process has open.
func handleCount(t *testing.T) int {
	t.Helper()
	if windows.NewLazySystemDLL("ntdll.dll").NewProc("wine_get_version").Find() == nil {
		return wineHandleCount()
	}
	var count uint32
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessHandleCount")
	if ok, _, err := proc.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&count))); ok == 0 || count == 0 {
		t.Fatalf("GetProcessHandleCount returned %d: %v", count, err)
	}
	return int(count)
}

// wineHandleCount tries the possible values, because GetProcessHandleCount does not work under Wine. Windows may end the
// process for this.
func wineHandleCount() int {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation")
	count := 0
	for handle := uintptr(4); handle < 1<<14; handle += 4 {
		var flags uint32
		if ok, _, _ := proc.Call(handle, uintptr(unsafe.Pointer(&flags))); ok != 0 {
			count++
		}
	}
	return count
}

func TestFiltersReleaseEvents(t *testing.T) {
	// The Go runtime opens a few handles for each of its threads. So limit their number, start most of them before
	// counting, and do enough runs to tell a lost handle per run from a few new threads.
	const warmUps, runs, limit = 10, 100, 50
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	expect := func(t *testing.T, what string, run func()) {
		t.Helper()
		for i := 0; i < warmUps; i++ {
			run()
		}
		before := handleCount(t)
		for i := 0; i < runs; i++ {
			run()
		}
		after := handleCount(t)
		for deadline := time.Now().Add(2 * time.Second); after >= before+limit && time.Now().Before(deadline); {
			time.Sleep(10 * time.Millisecond) // some are released in the background
			after = handleCount(t)
		}
		if after >= before+limit {
			t.Errorf("%s %d times: %d handles, then %d", what, runs, before, after)
		}
	}
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		expect(t, "reconfiguring", func() {
			if err := filter.Reconfigure(); err != nil {
				t.Fatal(err)
			}
		})
		expect(t, "starting and closing", func() {
			if err := filter.start(); err != nil {
				t.Fatal(err)
			}
			closeInTime(t, filter)
		})
		d.fail(A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.Handle{})
		expect(t, "failing to start", func() {
			if filter.start() == nil {
				t.Fatal("filter was started")
			}
		})
	})
	t.Run("multi filter of a canceled context", func(t *testing.T) {
		d := newFakeDriver(t, "adapter0", "adapter1")
		for _, closeFirst := range []bool{true, false} {
			expect(t, fmt.Sprintf("creating and canceling (closed first: %v)", closeFirst), func() {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				filter, err := NewQueuedMultiInterfacePacketFilter(ctx, &A.NdisApi{}, d.adapterList(), passMulti, passMulti)
				if err != nil {
					t.Fatal(err)
				}
				if err := filter.StartFilter(0); err != nil {
					t.Fatal(err)
				}
				if closeFirst {
					closeInTime(t, filter)
				}
				cancel()
				eventually(t, "the filter is stopped", func() bool { return filter.GetFilterState() == FilterStateStopped })
			})
		}
	})
}

func TestQueuedFilterInsertsPacketsIntoLastFilteredAdapter(t *testing.T) {
	first, second := testAdapter, A.Handle{'1'}
	for _, test := range []struct {
		name   string
		start  int // the adapter to start on first, or -1
		change func(*testing.T, *fakeDriver, *QueuedPacketFilter)
		want   *A.Handle // nil if inserting must fail
	}{
		{"never started", -1, func(*testing.T, *fakeDriver, *QueuedPacketFilter) {}, nil},
		{"never started successfully", -1, func(t *testing.T, d *fakeDriver, f *QueuedPacketFilter) {
			d.fail(A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.Handle{})
			if f.StartFilter(1) == nil {
				t.Fatal("filter was started")
			}
		}, nil},
		{"running", 1, func(*testing.T, *fakeDriver, *QueuedPacketFilter) {}, &second},
		{"handle reassigned while running", 1, func(t *testing.T, d *fakeDriver, _ *QueuedPacketFilter) {
			d.setAdapters("adapter0", "other1")
		}, nil},
		{"not listed while running", 1, func(t *testing.T, d *fakeDriver, _ *QueuedPacketFilter) {
			d.setAdapters("adapter0")
		}, &second},
		{"closed", 1, func(t *testing.T, _ *fakeDriver, f *QueuedPacketFilter) { closeInTime(t, f) }, &second},
		{"not listed any more", 1, func(t *testing.T, d *fakeDriver, f *QueuedPacketFilter) {
			closeInTime(t, f)
			d.setAdapters("adapter0")
			if err := f.Reconfigure(); err != nil {
				t.Fatal(err)
			}
		}, &second},
		{"failed to start on another adapter", 0, func(t *testing.T, d *fakeDriver, f *QueuedPacketFilter) {
			closeInTime(t, f)
			d.fail(A.IOCTL_NDISRD_SET_ADAPTER_MODE, second)
			if f.StartFilter(1) == nil {
				t.Fatal("filter was started")
			}
		}, &first},
		{"failed to start on a reassigned handle", 0, func(t *testing.T, d *fakeDriver, f *QueuedPacketFilter) {
			closeInTime(t, f)
			d.setAdapters("adapter0", "other1")
			if f.StartFilter(1) == nil {
				t.Fatal("filter was started")
			}
		}, &first},
		{"started on another adapter", 0, func(t *testing.T, _ *fakeDriver, f *QueuedPacketFilter) {
			closeInTime(t, f)
			if err := f.StartFilter(1); err != nil {
				t.Fatal(err)
			}
		}, &second},
		{"handle reassigned", 0, func(t *testing.T, d *fakeDriver, f *QueuedPacketFilter) {
			closeInTime(t, f)
			d.setAdapters("other0", "adapter1")
		}, nil},
		{"handle reassigned, then reconfigured", 0, func(t *testing.T, d *fakeDriver, f *QueuedPacketFilter) {
			closeInTime(t, f)
			d.setAdapters("other0", "adapter1")
			if err := f.Reconfigure(); err != nil {
				t.Fatal(err)
			}
		}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			d := newFakeDriver(t, "adapter0", "adapter1")
			pass := func(A.Handle, *A.IntermediateBuffer) A.FilterAction { return A.FilterActionPass }
			filter, err := NewQueuedPacketFilter(context.Background(), &A.NdisApi{}, d.adapterList(), pass, pass)
			if err != nil {
				t.Fatal(err)
			}
			var targets []A.Handle
			ioControl := winio.DeviceIoControl
			winio.DeviceIoControl = func(h windows.Handle, code uint32, in *byte, sizeIn uint32, out *byte, sizeOut uint32, returned *uint32, o *windows.Overlapped) error {
				if code == A.IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER || code == A.IOCTL_NDISRD_SEND_PACKET_TO_MSTCP {
					targets = append(targets, (*A.EtherRequest)(unsafe.Pointer(in)).AdapterHandle)
					return nil
				}
				return ioControl(h, code, in, sizeIn, out, sizeOut, returned, o)
			}
			if test.start >= 0 {
				if err := filter.StartFilter(test.start); err != nil {
					t.Fatal(err)
				}
			}
			test.change(t, d, filter)
			d.fail(0, A.Handle{})

			toAdapter := filter.InsertPacketToAdapter(&A.IntermediateBuffer{})
			toMstcp := filter.InsertPacketToMstcp(&A.IntermediateBuffer{})
			if test.want == nil {
				if toAdapter == nil || toMstcp == nil || len(targets) != 0 {
					t.Errorf("packets were inserted into %v, errors: %v, %v", targets, toAdapter, toMstcp)
				}
			} else if toAdapter != nil || toMstcp != nil || len(targets) != 2 || targets[0] != *test.want || targets[1] != *test.want {
				t.Errorf("packets were inserted into %v instead of %v, errors: %v, %v", targets, *test.want, toAdapter, toMstcp)
			}
			if filter.GetFilterState() == FilterStateRunning {
				closeInTime(t, filter)
			}
		})
	}
}

func TestMultiFilterFollowsAdapterChanges(t *testing.T) {
	d := newFakeDriver(t, "adapter0", "adapter1")
	pass := func(A.Handle, *A.IntermediateBuffer) (A.FilterAction, *A.Handle) { return A.FilterActionPass, nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	filter, err := NewQueuedMultiInterfacePacketFilter(ctx, &A.NdisApi{}, d.adapterList(), pass, pass)
	if err != nil {
		t.Fatal(err)
	}
	if err := filter.StartFilter(0); err != nil {
		t.Fatal(err)
	}
	filter.FilterNetworkAdapter("adapter2")

	d.setAdapters("adapter0", "adapter1", "adapter2")
	if err := filter.adapterEvent.Signal(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the new adapter is filtered", func() bool { return d.mode(A.Handle{'2'}) == tunnelMode })
	if d.mode(testAdapter) != tunnelMode || d.mode(A.Handle{'1'}) != 0 {
		t.Error("modes of the other adapters have changed")
	}
	if got := len(filter.GetInterfaceList()); got != 3 {
		t.Errorf("interfaces = %d, want 3", got)
	}
	closeInTime(t, filter)
}

func passMulti(A.Handle, *A.IntermediateBuffer) (A.FilterAction, *A.Handle) {
	return A.FilterActionPass, nil
}

func newMultiFilter(t *testing.T, d *fakeDriver) *QueuedMultiInterfacePacketFilter {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	filter, err := NewQueuedMultiInterfacePacketFilter(ctx, &A.NdisApi{}, d.adapterList(), passMulti, passMulti)
	if err != nil {
		t.Fatal(err)
	}
	return filter
}

func (d *fakeDriver) expectModes(t *testing.T, want ...uint32) {
	t.Helper()
	for i, mode := range want {
		if got := d.mode(A.Handle{'0' + byte(i)}); got != mode {
			t.Errorf("mode of adapter %d = %d, want %d", i, got, mode)
		}
	}
}

func TestMultiFilterStartsOnRequestedAdapters(t *testing.T) {
	d := newFakeDriver(t, "adapter0", "adapter1", "adapter2")
	filter := newMultiFilter(t, d)
	for _, test := range []struct {
		configured string
		indexes    []uint32
		modes      []uint32
	}{
		{"", []uint32{0}, []uint32{tunnelMode, 0, 0}},
		{"", []uint32{1}, []uint32{0, tunnelMode, 0}},
		{"", nil, []uint32{tunnelMode, tunnelMode, tunnelMode}},
		{"adapter2", nil, []uint32{0, 0, tunnelMode}},
		{"adapter2", []uint32{0, 0}, []uint32{tunnelMode, 0, tunnelMode}},
	} {
		if test.configured != "" {
			if err := filter.FilterNetworkAdapter(test.configured); err != nil {
				t.Fatal(err)
			}
		}
		if err := filter.StartFilter(test.indexes...); err != nil {
			t.Fatal(err)
		}
		d.expectModes(t, test.modes...)
		closeInTime(t, filter)
		d.expectModes(t, 0, 0, 0)
		if test.configured != "" {
			if err := filter.UnfilterNetworkAdapter(test.configured); err != nil {
				t.Fatal(err)
			}
		}
		if got := filter.GetFilteredAdapters(); len(got) != 0 {
			t.Errorf("%v is still filtered", got)
		}
	}
}

// The list is updated in the background, which must not change the meaning of an index.
func TestMultiFilterKeepsIndexesOnAdapterChange(t *testing.T) {
	d := newFakeDriver(t, "adapter0", "adapter1", "adapter2")
	filter := newMultiFilter(t, d)
	d.setAdapters("adapter1", "adapter2", "adapter3")
	if err := filter.adapterEvent.Signal(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the adapter list is updated", func() bool { return filter.GetInterfaceList()[0].InternalName == "adapter1" })

	if err := filter.StartFilter(1); err != nil {
		t.Fatal(err)
	}
	d.expectModes(t, 0, tunnelMode, 0, 0)
	closeInTime(t, filter)
	if filter.StartFilter(0) == nil {
		t.Error("filter was started on an adapter that is gone")
	}
	d.expectModes(t, 0, 0, 0, 0)

	if err := filter.Reconfigure(); err != nil {
		t.Fatal(err)
	}
	if err := filter.StartFilter(1); err != nil {
		t.Fatal(err)
	}
	d.expectModes(t, 0, 0, tunnelMode, 0)
	closeInTime(t, filter)
}

func TestMultiFilterReportsFailedStart(t *testing.T) {
	d := newFakeDriver(t, "adapter0", "adapter1")
	filter := newMultiFilter(t, d)
	fail := func(name string, indexes ...uint32) {
		t.Helper()
		if filter.StartFilter(indexes...) == nil {
			t.Errorf("%s: start succeeded", name)
		}
		if filter.GetFilterState() != FilterStateStopped || len(filter.GetFilteredAdapters()) != 0 {
			t.Errorf("%s: state = %v, adapters = %v", name, filter.GetFilterState(), filter.GetFilteredAdapters())
		}
		d.expectModes(t, 0, 0)
	}

	fail("invalid index", 0, 2)
	fail("huge index", 1<<32-1)
	d.failCode = A.IOCTL_NDISRD_SET_ADAPTER_MODE
	fail("mode")
	d.failCode = A.IOCTL_NDISRD_SET_EVENT
	fail("event", 1)
	d.failCode, d.failAdapter = A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.Handle{'1'}
	fail("mode of the second adapter", 0, 1)

	if err := filter.StartFilter(0); err != nil {
		t.Fatal(err)
	}
	if filter.FilterNetworkAdapter("adapter1") == nil {
		t.Error("adapter that cannot be filtered was accepted")
	}
	d.expectModes(t, tunnelMode, 0)
	closeInTime(t, filter)
	if err := filter.StartFilter(0); err != nil {
		t.Fatalf("the refused adapter prevents a restart: %v", err)
	}
	closeInTime(t, filter)

	d.setAdapters()
	if err := filter.Reconfigure(); err != nil {
		t.Fatal(err)
	}
	fail("no adapters")
}

// A filter must keep reading as long as its adapter is in the tunnel mode, or the traffic is blocked.
func TestFiltersKeepRunningUntilAdapterIsRestored(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, seen *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		for _, code := range []uint32{A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.IOCTL_NDISRD_GET_TCPIP_INTERFACES} {
			d.fail(code, A.Handle{})
			if err := filter.Close(); err == nil || err == errNotRunning {
				t.Fatalf("%#x: failure was not reported: %v", code, err)
			}
			if filter.GetFilterState() != FilterStateRunning || filter.start() == nil {
				t.Fatalf("%#x: filter is not running", code)
			}
			d.expectModes(t, tunnelMode)

			before := atomic.LoadInt32(seen)
			if _, ok := filter.PacketFilter.(*FastIOPacketFilter); ok {
				writeSection(d.sections[0], 0, testPackets(testAdapter, 10))
				d.receive(testAdapter, 0)
			} else {
				d.receive(testAdapter, 10)
			}
			eventually(t, "the packets are filtered", func() bool { return atomic.LoadInt32(seen) == before+10 })
		}
		d.fail(0, A.Handle{})
		closeInTime(t, filter)
		d.expectModes(t, 0)
		if d.event(testAdapter) != 0 || filter.GetFilterState() != FilterStateStopped {
			t.Error("filter was not closed")
		}
	})
}

func TestFiltersRetryCloseAfterContextIsCanceled(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, cancel context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.fail(A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.Handle{})
		cancel()
		time.Sleep(30 * time.Millisecond)
		if filter.GetFilterState() == FilterStateStopped {
			t.Error("filter has stopped although the adapter is in the tunnel mode")
		}
		d.fail(0, A.Handle{})
		eventually(t, "the filter is stopped", func() bool { return filter.GetFilterState() == FilterStateStopped })
		d.expectModes(t, 0)
	})
}

// The handle of an adapter that is gone may be given to another one, which must be left alone.
func TestFiltersLeaveReassignedHandleAlone(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.fail(A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.Handle{})
		if filter.Close() == nil {
			t.Fatal("failure was not reported")
		}
		event := d.event(testAdapter)
		d.setAdapters("another0", "adapter1")
		d.fail(0, A.Handle{})
		closeInTime(t, filter)
		d.expectModes(t, tunnelMode) // as set by whoever uses it now
		if d.event(testAdapter) != event || d.flushCount(testAdapter) != 0 {
			t.Error("the other adapter was changed")
		}
	})
}

// The same applies if the handle was given to another adapter before the filter is started.
func TestFiltersDoNotStartOnReassignedHandle(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		const event = windows.Handle(0x1234) // of whoever uses the other adapter
		d.setAdapters("another0", "adapter1")
		d.Lock()
		d.events[testAdapter] = event
		d.Unlock()
		if filter.start() == nil {
			t.Error("filter was started on another adapter")
			closeInTime(t, filter)
		}
		d.expectModes(t, 0)
		if d.event(testAdapter) != event || d.flushCount(testAdapter) != 0 {
			t.Error("the other adapter was changed")
		}
		if filter.GetFilterState() != FilterStateStopped {
			t.Error("filter is not stopped")
		}

		d.setAdapters("adapter0", "adapter1")
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.expectModes(t, tunnelMode)
		closeInTime(t, filter)
		d.expectModes(t, 0)
	})
}

// There is nothing to restore if the adapter is gone, so this must not prevent closing the filter.
func TestFiltersCloseWithoutAdapter(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.setAdapters("adapter1")
		d.Lock()
		d.gone[testAdapter] = true
		d.Unlock()
		closeInTime(t, filter)
	})
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, cancel context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.setAdapters("adapter1")
		d.Lock()
		d.gone[testAdapter] = true
		d.Unlock()
		cancel()
		eventually(t, "the filter is stopped", func() bool { return filter.GetFilterState() == FilterStateStopped })
	})
}

// The same applies if the adapter is removed while the filter is being closed.
func TestFiltersCloseWhileAdapterIsRemoved(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.Lock()
		d.onSetMode = func(A.AdapterMode) error { // called with the lock held
			list := *d.adapters
			list.AdapterCount = 1
			list.AdapterNameList[0], list.AdapterHandle[0] = list.AdapterNameList[1], list.AdapterHandle[1]
			d.adapters = &list
			d.gone[testAdapter] = true
			return windows.ERROR_INVALID_HANDLE
		}
		d.Unlock()
		closeInTime(t, filter)
	})
}

// cancelingContext is canceled right after its state was queried once.
type cancelingContext struct {
	context.Context
	once sync.Once
	then func()
	done int32 // whether the cancellation was seen
}

func (c *cancelingContext) Err() error {
	err := c.Context.Err()
	if err != nil {
		atomic.StoreInt32(&c.done, 1)
	}
	c.once.Do(c.then)
	return err
}

// The monitor must not miss that the context is done while it handles an adapter change.
func TestMultiFilterMonitorStops(t *testing.T) {
	d := newFakeDriver(t, "adapter0")
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	var filter *QueuedMultiInterfacePacketFilter
	ready := make(chan struct{})
	ctx := &cancelingContext{Context: parent, then: func() {
		<-ready
		_ = filter.adapterEvent.Reset()
		cancel()
		for i := 0; i < 1000; i++ { // until the signal is there
			if event, _ := filter.adapterEvent.Wait(0); event == windows.WAIT_OBJECT_0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
	}}
	filter, err := NewQueuedMultiInterfacePacketFilter(ctx, &A.NdisApi{}, d.adapterList(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	close(ready)
	if err := filter.adapterEvent.Signal(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the monitor has seen the cancellation", func() bool { return atomic.LoadInt32(&ctx.done) != 0 })
}

// A request also fails with the error for an adapter that is gone if the NdisApi was closed in the meantime.
func TestFiltersKeepRunningIfNdisApiIsClosedMeanwhile(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.setAdapters("adapter1")
		d.Lock()
		d.onSetMode = func(A.AdapterMode) error {
			filter.api.Close()
			return windows.ERROR_GEN_FAILURE
		}
		d.Unlock()
		if filter.Close() == nil || filter.GetFilterState() != FilterStateRunning {
			t.Error("filter was closed although the adapter is in the tunnel mode")
		}
		d.Lock()
		d.onSetMode = nil
		d.Unlock()
		closeInTime(t, filter)
		d.expectModes(t, 0)
	})
}

// An adapter that is only missing in the list may come back in the tunnel mode, so it still needs a reader.
func TestFiltersKeepRunningForUnlistedAdapter(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.setAdapters("adapter1")
		d.fail(A.IOCTL_NDISRD_SET_ADAPTER_MODE, testAdapter)
		if filter.Close() == nil || filter.GetFilterState() != FilterStateRunning {
			t.Error("filter was closed although the adapter is in the tunnel mode")
		}
		d.fail(0, A.Handle{})
		closeInTime(t, filter)
		d.expectModes(t, 0)
	})
}

// If the driver does not tell the mode of such an adapter either, it may still be tunneled.
func TestFiltersKeepRunningIfModeIsUnknown(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		d.setAdapters("adapter1")
		d.Lock()
		d.onSetMode = func(A.AdapterMode) error { return windows.ERROR_GEN_FAILURE }
		d.Unlock()
		d.fail(A.IOCTL_NDISRD_GET_ADAPTER_MODE, testAdapter)
		if filter.Close() == nil || filter.GetFilterState() != FilterStateRunning {
			t.Error("filter was closed although the adapter may be in the tunnel mode")
		}
		d.fail(0, A.Handle{})
		d.Lock()
		d.onSetMode = nil
		d.Unlock()
		closeInTime(t, filter)
		d.expectModes(t, 0)
	})
}

// A Fast I/O filter that fails to start must not clear the packet event of the filter that reads the adapter.
func TestFastIOFailedStartKeepsEventOfOtherFilter(t *testing.T) {
	d := newFakeDriver(t, "adapter0")
	first, err := NewSimplePacketFilter(context.Background(), &A.NdisApi{}, d.adapterList(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.StartFilter(0); err != nil {
		t.Fatal(err)
	}
	defer closeInTime(t, first)
	event := d.event(testAdapter)

	second, err := NewFastIOPacketFilter(context.Background(), &A.NdisApi{}, d.adapterList(), nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	openFake := openDriver
	openDriver = func() (*A.NdisApi, error) { return nil, windows.ERROR_ACCESS_DENIED }
	if second.StartFilter(0) == nil {
		t.Error("filter was started without a driver handle")
	}
	openDriver = openFake
	for _, code := range []uint32{A.IOCTL_NDISRD_INITIALIZE_FAST_IO, A.IOCTL_NDISRD_ADD_SECOND_FAST_IO_SECTION, A.IOCTL_NDISRD_SET_EVENT} {
		d.fail(code, A.Handle{})
		if second.StartFilter(0) == nil {
			t.Errorf("filter was started although request %#x has failed", code)
		}
		d.fail(0, A.Handle{})
	}
	if d.event(testAdapter) != event {
		t.Error("the packet event of the other filter was changed")
	}
}

// Nobody can read the packets once the NdisApi is closed, so the filter must restore the adapter and stop.
func TestFiltersCloseAfterNdisApi(t *testing.T) {
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, cancel context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		filter.api.Close()
		openFake := openDriver
		openDriver = func() (*A.NdisApi, error) { return nil, windows.ERROR_ACCESS_DENIED }
		if filter.Close() == nil {
			t.Error("failure was not reported")
		}
		openDriver = openFake
		closeInTime(t, filter)
		d.expectModes(t, 0)
		if d.event(testAdapter) != 0 {
			t.Error("the packet event is still set")
		}
		if filter.start() == nil || filter.GetFilterState() != FilterStateStopped {
			t.Error("filter was started with a closed NdisApi")
		}
	})
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, cancel context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		cancel()
		filter.api.Close()
		eventually(t, "the filter is stopped", func() bool { return filter.GetFilterState() == FilterStateStopped })
		d.expectModes(t, 0)
	})
	forEachFilter(t, func(t *testing.T, d *fakeDriver, _ context.Context, _ context.CancelFunc, filter testFilter, _ *int32) {
		if err := filter.start(); err != nil {
			t.Fatal(err)
		}
		filter.api.Close()
		openFake := openDriver
		openDriver = func() (*A.NdisApi, error) { return nil, windows.ERROR_FILE_NOT_FOUND } // uninstalled
		closeInTime(t, filter)
		openDriver = openFake
	})
}

func TestMultiFilterRetriesFailedCleanup(t *testing.T) {
	for _, code := range []uint32{A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.IOCTL_NDISRD_SET_EVENT} {
		for name, retry := range map[string]func(*QueuedMultiInterfacePacketFilter) error{
			"unfilter": func(f *QueuedMultiInterfacePacketFilter) error { return f.UnfilterNetworkAdapter("adapter1") },
			"update":   func(f *QueuedMultiInterfacePacketFilter) error { return f.UpdateAdaptersFilterState() },
			"close":    func(f *QueuedMultiInterfacePacketFilter) error { return f.Close() },
		} {
			d := newFakeDriver(t, "adapter0", "adapter1")
			filter := newMultiFilter(t, d)
			if err := filter.StartFilter(0, 1); err != nil {
				t.Fatal(err)
			}
			restored := func() bool { return d.mode(A.Handle{'1'}) == 0 && d.event(A.Handle{'1'}) == 0 }

			d.fail(code, A.Handle{'1'})
			if filter.UnfilterNetworkAdapter("adapter1") == nil || retry(filter) == nil || restored() {
				t.Errorf("%s, %#x: failure was not reported", name, code)
			}
			if d.event(A.Handle{'1'}) == 0 {
				t.Errorf("%s, %#x: the adapter has lost its packet event", name, code)
			}
			if name == "close" {
				d.expectModes(t, 0)
			} else {
				d.expectModes(t, tunnelMode)
			}
			d.fail(0, A.Handle{})
			if err := retry(filter); err != nil || !restored() {
				t.Errorf("%s, %#x: adapter was not restored: %v", name, code, err)
			}
			_ = filter.Close()
			d.expectModes(t, 0, 0)
			if filter.Close() != errNotRunning {
				t.Errorf("%s, %#x: stopped filter was closed", name, code)
			}
		}
	}
}

// An adapter in the filter list that is not filtered must be reported and tried again, whatever has failed.
func TestMultiFilterReportsAdapterThatIsNotFiltered(t *testing.T) {
	added := A.Handle{'1'}
	for _, code := range []uint32{A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.IOCTL_NDISRD_SET_EVENT, A.IOCTL_NDISRD_GET_TCPIP_INTERFACES} {
		for name, retry := range map[string]func(*QueuedMultiInterfacePacketFilter) error{
			"filter": func(f *QueuedMultiInterfacePacketFilter) error { return f.FilterNetworkAdapter("adapter1") },
			"update": func(f *QueuedMultiInterfacePacketFilter) error { return f.UpdateAdaptersFilterState() },
			"start": func(f *QueuedMultiInterfacePacketFilter) error {
				if f.GetFilterState() == FilterStateRunning {
					if err := f.Close(); err != nil {
						return err
					}
				}
				return f.StartFilter(0)
			},
			"monitor": nil,
		} {
			for _, missed := range []bool{false, true} { // whether the change was not handled at all yet
				d := newFakeDriver(t, "adapter0")
				filter := newMultiFilter(t, d)
				if err := filter.StartFilter(0); err != nil {
					t.Fatal(err)
				}
				if err := filter.FilterNetworkAdapter("adapter1"); err != nil {
					t.Fatal(err)
				}
				d.setAdapters("adapter0", "adapter1")
				failAdapter := added
				if code == A.IOCTL_NDISRD_GET_TCPIP_INTERFACES {
					failAdapter = A.Handle{}
				}
				d.fail(code, failAdapter)
				if retry == nil {
					if err := filter.adapterEvent.Signal(); err != nil {
						t.Fatal(err)
					}
					time.Sleep(20 * time.Millisecond)
				} else {
					if !missed && filter.onNetworkAdapterChange() == nil {
						t.Errorf("%s, %#x: failed change was not reported", name, code)
					}
					if retry(filter) == nil {
						t.Errorf("%s, %#x: failure was not reported", name, code)
					}
				}
				if d.mode(added) != 0 {
					t.Fatalf("%s, %#x: the adapter is filtered", name, code)
				}
				d.fail(0, A.Handle{})
				if retry == nil {
					eventually(t, "the adapter is filtered", func() bool { return d.mode(added) == tunnelMode })
				} else if err := retry(filter); err != nil {
					t.Errorf("%s, %#x: %v", name, code, err)
				}
				d.expectModes(t, tunnelMode, tunnelMode)
				if got := filter.GetFilteredAdapters(); len(got) != 2 {
					t.Errorf("%s, %#x: filtered adapters = %v", name, code, got)
				}
				closeInTime(t, filter)
				d.expectModes(t, 0, 0)
			}
		}
	}
}

func TestMultiFilterStartFailsWithoutBlockingTraffic(t *testing.T) {
	d := newFakeDriver(t, "adapter0", "adapter1")
	filter := newMultiFilter(t, d)
	// Adapter 0 can be filtered, adapter 1 cannot, and then adapter 0 cannot be restored.
	d.onSetMode = func(mode A.AdapterMode) error {
		if mode.AdapterHandle != testAdapter || mode.Flags == 0 {
			return windows.ERROR_GEN_FAILURE
		}
		return nil
	}
	if filter.StartFilter(0, 1) == nil {
		t.Fatal("start succeeded")
	}
	d.expectModes(t, tunnelMode, 0)
	if filter.GetFilterState() != FilterStateRunning {
		t.Error("nobody reads the packets of the adapter in the tunnel mode")
	}
	d.Lock()
	d.onSetMode = nil
	d.Unlock()
	closeInTime(t, filter)
	d.expectModes(t, 0, 0)
}

func TestMultiFilterLeavesOtherAdaptersAlone(t *testing.T) {
	d := newFakeDriver(t, "adapter0", "adapter1")
	pass := func(A.Handle, *A.IntermediateBuffer) A.FilterAction { return A.FilterActionPass }
	other, err := NewSimplePacketFilter(context.Background(), &A.NdisApi{}, d.adapterList(), pass, pass)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.StartFilter(1); err != nil {
		t.Fatal(err)
	}
	defer closeInTime(t, other)
	otherEvent := d.event(A.Handle{'1'})
	expectOther := func(step string) {
		t.Helper()
		if d.mode(A.Handle{'1'}) != tunnelMode || d.event(A.Handle{'1'}) != otherEvent {
			t.Fatalf("%s: the other filter was turned off", step)
		}
	}

	filter := newMultiFilter(t, d)
	d.setAdapters("adapter0", "adapter1", "adapter2")
	if err := filter.adapterEvent.Signal(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the adapter list is updated", func() bool { return len(filter.GetInterfaceList()) == 3 })
	expectOther("adapter change before the start")

	if err := filter.FilterNetworkAdapter("adapter2"); err != nil {
		t.Fatal(err)
	}
	if err := filter.StartFilter(0); err != nil {
		t.Fatal(err)
	}
	expectOther("start")
	d.setAdapters("adapter0", "adapter1")
	if err := filter.adapterEvent.Signal(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the removed adapter is released", func() bool { return d.mode(A.Handle{'2'}) == 0 })
	if d.mode(testAdapter) != tunnelMode {
		t.Error("remaining adapter is not filtered any more")
	}
	expectOther("adapter change")
	closeInTime(t, filter)
	expectOther("close")
}

func TestReadFastIOSection(t *testing.T) {
	memory := make([]uint64, fastIOSize/8)
	section := unsafe.Pointer(&memory[0])
	header := (*A.FastIOSectionHeader)(section)
	packets := make([]A.IntermediateBuffer, fastIOPacketsNum)
	source := testPackets(testAdapter, fastIOPacketsNum)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if n := readFastIOSection(ctx, section, packets); n != 0 {
		t.Fatalf("empty section returned %d packets", n)
	}

	writeSection(section, 0, source)
	if n := readFastIOSection(ctx, section, packets); n != len(source) {
		t.Fatalf("read %d packets, want %d", n, len(source))
	}
	for i := range source {
		if packets[i] != source[i] {
			t.Fatalf("packet %d differs", i)
		}
	}
	if *header.FastIOWriteUnion.GetJoin() != 0 || header.ReadInProgressFlag != 0 {
		t.Error("section was not reset")
	}

	// More packets than there is room for must be neither read out of bounds nor dropped.
	writeSection(section, 0, source[:3])
	if n := readFastIOSection(ctx, section, packets[:2]); n != 0 || header.FastIOWriteUnion.GetNumberOfPackets() != 3 {
		t.Errorf("read %d packets, %d left", n, header.FastIOWriteUnion.GetNumberOfPackets())
	}

	// A write that never completes must not block the shutdown.
	header.FastIOWriteUnion.SetJoin(1 << 16)
	cancel()
	if n := readFastIOSection(ctx, section, packets); n != 0 {
		t.Errorf("canceled read returned %d packets", n)
	}
}

// Whatever fails, an adapter must not be in the tunnel mode without a filter that reads its packets.
func TestMultiFilterUnderRandomFailures(t *testing.T) {
	names := []string{"adapter0", "adapter1", "adapter2"}
	for seed := int64(0); seed < 100; seed++ {
		random := rand.New(rand.NewSource(seed))
		d := newFakeDriver(t, names...)
		filter := newMultiFilter(t, d)
		for step := 0; step < 40; step++ {
			d.Lock()
			d.failCode, d.failAdapter = 0, A.Handle{}
			if random.Intn(2) == 0 {
				d.failCode = []uint32{A.IOCTL_NDISRD_SET_ADAPTER_MODE, A.IOCTL_NDISRD_SET_EVENT, A.IOCTL_NDISRD_GET_TCPIP_INTERFACES}[random.Intn(3)]
				if d.failCode != A.IOCTL_NDISRD_GET_TCPIP_INTERFACES {
					d.failAdapter = A.Handle{'0' + byte(random.Intn(3))}
				}
			}
			d.Unlock()
			var listed []string
			for _, name := range names {
				if random.Intn(8) != 0 {
					listed = append(listed, name)
				}
			}
			d.setAdapters(listed...)
			name := names[random.Intn(3)]
			operation := random.Intn(6)
			var err error
			switch operation {
			case 0:
				err = filter.StartFilter()
			case 1:
				err = filter.StartFilter(uint32(random.Intn(3)))
			case 2:
				err = filter.FilterNetworkAdapter(name)
			case 3:
				err = filter.UnfilterNetworkAdapter(name)
			case 4:
				err = filter.UpdateAdaptersFilterState()
			case 5:
				err = filter.Close()
			}

			running := filter.GetFilterState() == FilterStateRunning
			for i := range names {
				handle := A.Handle{'0' + byte(i)}
				if d.mode(handle) != 0 && (!running || d.event(handle) == 0) {
					t.Fatalf("seed %d, step %d, operation %d: %s is blocked", seed, step, operation, names[i])
				}
				if err == nil && running && (operation <= 1 || operation == 4 || operation == 2 && names[i] == name) && containsName(listed, names[i]) &&
					containsName(filter.GetFilteredAdapters(), names[i]) && d.mode(handle) == 0 {
					t.Fatalf("seed %d, step %d, operation %d: %s is not filtered", seed, step, operation, names[i])
				}
				if err == nil && (operation == 3 || operation == 4) && names[i] == name &&
					d.mode(handle) != 0 && !containsName(filter.GetFilteredAdapters(), name) {
					t.Fatalf("seed %d, step %d, operation %d: %s was not restored", seed, step, operation, names[i])
				}
			}
			if operation == 5 && err == nil && running {
				t.Fatalf("seed %d, step %d: filter is still running", seed, step)
			}
		}
		d.fail(0, A.Handle{})
		d.setAdapters(names...)
		if err := filter.Close(); err != nil && err != errNotRunning {
			t.Fatal(err)
		}
		d.expectModes(t, 0, 0, 0)
	}
}
