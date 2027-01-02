//go:build windows

package driver

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	A "github.com/wiresock/ndisapi-go/v2"
	N "github.com/wiresock/ndisapi-go/v2/netlib"

	"golang.org/x/sys/windows"
)

var _ PacketFilter = (*FastIOPacketFilter)(nil)
var _ SingleInterfacePacketFilter = (*FastIOPacketFilter)(nil)

const (
	fastIOSize         = 0x300000
	fastIOSectionCount = 4
	fastIOHeaderSize   = unsafe.Sizeof(A.FastIOSectionHeader{})

	// fastIOPacketsNum is the number of packets that fit in one section.
	fastIOPacketsNum = int((fastIOSize - fastIOHeaderSize) / A.IntermediateBufferSize)

	// fastIOPacketBlock is the number of packets that can be collected from all sections in one pass.
	fastIOPacketBlock = fastIOSectionCount * fastIOPacketsNum
)

// FastIOPacketFilter filters the packets of a single network interface using memory sections shared
// with the driver.
//
// The order of the packets is not guaranteed. In rare cases, a packet is filtered and passed on after the one that
// follows it (seen with driver 3.8.4). The memory has several sections, and nothing tells which of them has the
// older packets if the driver starts to use another one while the worker is reading. Use one of the other filters
// if the order matters.
type FastIOPacketFilter struct {
	*A.NdisApi
	ctx context.Context

	adapters *A.TcpAdapterList

	filterIncomingPacket func(handle A.Handle, buffer *A.IntermediateBuffer) A.FilterAction
	filterOutgoingPacket func(handle A.Handle, buffer *A.IntermediateBuffer) A.FilterAction
	filterState          FilterState
	networkInterfaces    []*N.NetworkAdapter
	active               *N.NetworkAdapter // the filtered adapter, or the last one if stopped

	packetBuffer []A.IntermediateBuffer

	waitOnPoll          bool
	writeAdapterRequest []*A.IntermediateBuffer
	writeMstcpRequest   []*A.IntermediateBuffer

	// The driver writes to the shared memory until the handle that registered it is closed, and there
	// is no other way to unregister it. So the memory is allocated outside of the Go heap, and it is
	// registered through a dedicated handle that is closed before the memory is released.
	registrationOwner *A.NdisApi
	fastIO            uintptr

	wg        sync.WaitGroup
	cancel    context.CancelFunc
	closeLock sync.Mutex // serializes starting, closing and reconfiguring
}

// NewFastIOPacketFilter constructs a FastIOPacketFilter. If waitOnPoll is false, the worker polls the
// shared memory continuously, which keeps one CPU core busy but gives the lowest latency.
func NewFastIOPacketFilter(ctx context.Context, api *A.NdisApi, adapters *A.TcpAdapterList, in, out func(handle A.Handle, buffer *A.IntermediateBuffer) A.FilterAction, waitOnPoll bool) (*FastIOPacketFilter, error) {
	filter := &FastIOPacketFilter{
		NdisApi: api,
		ctx:     ctx,

		adapters: adapters,

		waitOnPoll:           waitOnPoll,
		filterIncomingPacket: in,
		filterOutgoingPacket: out,
		filterState:          FilterStateStopped,
	}

	filter.networkInterfaces = newNetworkInterfaces(api, adapters, nil)

	return filter, nil
}

// initFilter registers the shared memory and switches the adapter to the tunnel mode. If it fails, the
// caller must call release.
func (f *FastIOPacketFilter) initFilter(active *N.NetworkAdapter) error {
	f.packetBuffer = make([]A.IntermediateBuffer, fastIOPacketBlock)
	f.writeAdapterRequest = make([]*A.IntermediateBuffer, 0, fastIOPacketBlock)
	f.writeMstcpRequest = make([]*A.IntermediateBuffer, 0, fastIOPacketBlock)

	var err error
	f.fastIO, err = windows.VirtualAlloc(0, fastIOSectionCount*fastIOSize, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return fmt.Errorf("failed to allocate fast IO memory: %w", err)
	}

	f.registrationOwner, err = openDriver()
	if err != nil {
		return fmt.Errorf("failed to open the driver for fast IO: %w", err)
	}

	if !f.registrationOwner.InitializeFastIo((*A.InitializeFastIOSection)(f.section(0)), fastIOSize) {
		return errors.New("failed to initialize fast IO")
	}

	for i := 1; i < fastIOSectionCount; i++ {
		if !f.registrationOwner.AddSecondaryFastIo((*A.InitializeFastIOSection)(f.section(i)), fastIOSize) {
			return errors.New("failed to add secondary fast IO")
		}
	}

	const mode = A.MSTCP_FLAG_SENT_TUNNEL | A.MSTCP_FLAG_RECV_TUNNEL
	if f.waitOnPoll {
		return activateAdapter(active, mode)
	}
	if _, err := checkHandle(active); err != nil {
		return err
	}
	return active.SetMode(mode)
}

// release frees the shared memory and the buffers. The worker must not be running.
func (f *FastIOPacketFilter) release() {
	// The memory can only be released after the handle that registered it is closed.
	if f.registrationOwner != nil {
		f.registrationOwner.Close()
		f.registrationOwner = nil
	}
	if f.fastIO != 0 {
		_ = windows.VirtualFree(f.fastIO, 0, windows.MEM_RELEASE)
		f.fastIO = 0
	}

	f.packetBuffer = nil
	f.writeAdapterRequest = nil
	f.writeMstcpRequest = nil
}

// section returns the address of a shared memory section.
func (f *FastIOPacketFilter) section(i int) unsafe.Pointer {
	address := f.fastIO + uintptr(i)*fastIOSize

	// The memory is not managed by Go, so this conversion is valid, but vet cannot know that.
	return *(*unsafe.Pointer)(unsafe.Pointer(&address))
}

// GetInterfaceList returns the adapters that the index given to StartFilter refers to, in the same order. They are
// those given to the constructor or found by the last Reconfigure call. An index from another list may belong to a
// different adapter. The result is a copy, so changing it does not affect the filter.
//
// GetInterfaceList must not be called from the packet callbacks.
func (f *FastIOPacketFilter) GetInterfaceList() []*N.NetworkAdapter {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()
	return withoutEvents(f.networkInterfaces)
}

// Reconfigure updates available network interfaces. Should be called when the filter is inactive.
func (f *FastIOPacketFilter) Reconfigure() error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	if f.filterState.load() != FilterStateStopped {
		return errNotStopped
	}

	adapters, err := f.GetTcpipBoundAdaptersInfo()
	if err != nil {
		return err
	}

	f.adapters = adapters
	f.networkInterfaces = newNetworkInterfaces(f.NdisApi, adapters, nil)

	return nil
}

// StartFilter starts packet filtering on the adapter with the given index.
func (f *FastIOPacketFilter) StartFilter(adapterIdx int) error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	if err := f.ctx.Err(); err != nil {
		return err
	}
	if adapterIdx < 0 || adapterIdx >= len(f.networkInterfaces) {
		return errInvalidAdapter
	}
	if !f.filterState.transition(FilterStateStopped, FilterStateStarting) {
		return errNotStopped
	}

	active, err := withEvent(f.networkInterfaces[adapterIdx])
	if err != nil {
		f.filterState.store(FilterStateStopped)
		return err
	}
	if err := f.initFilter(active); err != nil {
		f.release()
		_ = active.CloseEvent()
		f.filterState.store(FilterStateStopped)
		return err
	}
	f.active = active
	f.filterState.store(FilterStateRunning)

	// Not derived from f.ctx: the workers must run until the watcher has restored the adapter.
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel

	// Start the working thread
	f.wg.Add(1)
	go f.filterWorkingThread(ctx)
	startWatcher(f.ctx, ctx.Done(), f.Close)

	return nil
}

// Close stops packet filtering. It must not be called from the packet callbacks.
//
// If the adapter cannot be restored, Close returns an error and the filter keeps running, because the traffic
// of the adapter would be blocked otherwise. Close can be called again to retry. The adapter may not be filtered any
// more in the meantime, because the error may also come from a later step than resetting its mode.
//
// Close also returns an error if the filter is not running, for example because it was closed when its context was
// canceled. So only call it again while GetFilterState returns FilterStateRunning.
func (f *FastIOPacketFilter) Close() error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	if !f.filterState.transition(FilterStateRunning, FilterStateStopping) {
		return errNotRunning
	}

	if err := restoreAdapter(f.active); err != nil {
		f.filterState.store(FilterStateRunning)
		return err
	}

	// Cancel first: the event is signaled only once to wake the worker up.
	f.cancel()
	_ = f.active.SignalEvent()
	f.wg.Wait()
	_ = f.active.CloseEvent()
	f.release()
	f.filterState.store(FilterStateStopped)
	return nil
}

// readFastIOSection moves the packets of a shared section to the given buffer and returns their number.
// The section is only marked as empty after all its packets have been copied.
func readFastIOSection(ctx context.Context, section unsafe.Pointer, packets []A.IntermediateBuffer) int {
	header := (*A.FastIOSectionHeader)(section)
	join := header.FastIOWriteUnion.GetJoin()

	if atomic.LoadUint32(join) == 0 {
		return 0
	}

	atomic.StoreUint32(&header.ReadInProgressFlag, 1)
	defer atomic.StoreUint32(&header.ReadInProgressFlag, 0)

	copied := 0
	for ctx.Err() == nil {
		var snapshot A.FastIOWriteUnion
		snapshot.SetJoin(atomic.LoadUint32(join))

		count := int(snapshot.GetNumberOfPackets())
		if count > fastIOPacketsNum || count > len(packets) || count < copied {
			return 0
		}
		if snapshot.GetWriteInProgressFlag() != 0 {
			continue
		}

		for ; copied < count; copied++ {
			offset := fastIOHeaderSize + uintptr(copied)*A.IntermediateBufferSize
			(*A.PackedIntermediateBuffer)(unsafe.Pointer(uintptr(section) + offset)).CopyTo(&packets[copied])
		}

		// The driver may have started writing before it could see the read flag. If so, wait for it to
		// finish and copy what it has added.
		if atomic.CompareAndSwapUint32(join, *snapshot.GetJoin(), 0) {
			return copied
		}
	}

	return 0
}

func (f *FastIOPacketFilter) filterWorkingThread(ctx context.Context) {
	defer f.wg.Done()

	for ctx.Err() == nil {
		packetsNum := 0
		for i := 0; i < fastIOSectionCount; i++ {
			packetsNum += readFastIOSection(ctx, f.section(i), f.packetBuffer[packetsNum:])
		}

		if packetsNum == 0 {
			if !f.waitOnPoll {
				runtime.Gosched()
				continue
			}
			if _, err := f.active.WaitEvent(windows.INFINITE); err != nil {
				return
			}
			if err := f.active.ResetEvent(); err != nil {
				return
			}
			continue
		}

		writeAdapterRequest := f.writeAdapterRequest[:0]
		writeMstcpRequest := f.writeMstcpRequest[:0]

		for i := 0; i < packetsNum; i++ {
			packet := &f.packetBuffer[i]
			packetAction := A.FilterActionPass

			if packet.DeviceFlags == A.PACKET_FLAG_ON_SEND {
				if f.filterOutgoingPacket != nil {
					packetAction = f.filterOutgoingPacket(packet.HAdapterQLinkUnion.GetAdapter(), packet)
				}
			} else {
				if f.filterIncomingPacket != nil {
					packetAction = f.filterIncomingPacket(packet.HAdapterQLinkUnion.GetAdapter(), packet)
				}
			}

			// Place packet back into the flow if was allowed to
			if packetAction == A.FilterActionPass {
				if packet.DeviceFlags == A.PACKET_FLAG_ON_SEND {
					writeAdapterRequest = append(writeAdapterRequest, packet)
				} else {
					writeMstcpRequest = append(writeMstcpRequest, packet)
				}
			} else if packetAction == A.FilterActionRedirect {
				if packet.DeviceFlags == A.PACKET_FLAG_ON_RECEIVE {
					writeAdapterRequest = append(writeAdapterRequest, packet)
				} else {
					writeMstcpRequest = append(writeMstcpRequest, packet)
				}
			}
		}

		var sentSuccess uint32
		if len(writeAdapterRequest) > 0 {
			f.SendPacketsToAdaptersUnsorted(writeAdapterRequest, uint32(len(writeAdapterRequest)), &sentSuccess)
		}
		if len(writeMstcpRequest) > 0 {
			f.SendPacketsToMstcpUnsorted(writeMstcpRequest, uint32(len(writeMstcpRequest)), &sentSuccess)
		}
	}
}

func (f *FastIOPacketFilter) GetFilterState() FilterState {
	return f.filterState.load()
}
