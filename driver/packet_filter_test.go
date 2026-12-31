//go:build windows

package driver

import (
	"context"
	"sync/atomic"
	"testing"
	"unsafe"

	A "github.com/wiresock/ndisapi-go"
)

const tunnelMode = A.MSTCP_FLAG_SENT_TUNNEL | A.MSTCP_FLAG_RECV_TUNNEL

var testAdapter = A.Handle{'0'}

type testFilter struct {
	PacketFilter
	start func() error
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
				filter = testFilter{f, func() error { return f.StartFilter(0) }}
			case "queued":
				var f *QueuedPacketFilter
				f, err = NewQueuedPacketFilter(ctx, api, d.adapterList(), callback, callback)
				filter = testFilter{f, func() error { return f.StartFilter(0) }}
			case "multi":
				multi := func(h A.Handle, b *A.IntermediateBuffer) (A.FilterAction, *A.Handle) {
					return callback(h, b), nil
				}
				var f *QueuedMultiInterfacePacketFilter
				f, err = NewQueuedMultiInterfacePacketFilter(ctx, api, d.adapterList(), multi, multi)
				filter = testFilter{f, func() error { return f.StartFilter(0) }}
			default:
				var f *FastIOPacketFilter
				f, err = NewFastIOPacketFilter(ctx, api, d.adapterList(), callback, callback, name == "fastio")
				filter = testFilter{f, func() error { return f.StartFilter(0) }}
			}
			if err != nil {
				t.Fatal(err)
			}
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
