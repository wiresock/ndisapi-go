//go:build windows

package driver

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	A "github.com/wiresock/ndisapi-go/v2"
	N "github.com/wiresock/ndisapi-go/v2/netlib"

	"golang.org/x/sys/windows"
)

var _ PacketFilter = (*QueuedPacketFilter)(nil)
var _ SingleInterfacePacketFilter = (*QueuedPacketFilter)(nil)

type QueuedPacketFilter struct {
	*A.NdisApi
	ctx context.Context

	adapters *A.TcpAdapterList

	filterIncomingPacket func(handle A.Handle, buffer *A.IntermediateBuffer) A.FilterAction
	filterOutgoingPacket func(handle A.Handle, buffer *A.IntermediateBuffer) A.FilterAction
	filterState          FilterState
	networkInterfaces    []*N.NetworkAdapter
	active               *N.NetworkAdapter // the filtered adapter, or the last one if stopped
	target               atomic.Value      // the same for the insertion methods, which are called without closeLock

	wg        sync.WaitGroup
	cancel    context.CancelFunc
	closeLock sync.Mutex // serializes starting, closing and reconfiguring

	packetReadChan         chan *PacketBlock
	packetProcessChan      chan *PacketBlock
	packetWriteMstcpChan   chan *PacketBlock
	packetWriteAdapterChan chan *PacketBlock
}

// NewQueuedPacketFilter constructs a QueuedPacketFilter.
func NewQueuedPacketFilter(ctx context.Context, api *A.NdisApi, adapters *A.TcpAdapterList, in, out func(handle A.Handle, buffer *A.IntermediateBuffer) A.FilterAction) (*QueuedPacketFilter, error) {
	filter := &QueuedPacketFilter{
		ctx:      ctx,
		NdisApi:  api,
		adapters: adapters,

		filterIncomingPacket: in,
		filterOutgoingPacket: out,
		filterState:          FilterStateStopped,

		packetReadChan:         make(chan *PacketBlock, A.MaximumPacketBlock),
		packetProcessChan:      make(chan *PacketBlock, A.MaximumPacketBlock),
		packetWriteMstcpChan:   make(chan *PacketBlock, A.MaximumPacketBlock),
		packetWriteAdapterChan: make(chan *PacketBlock, A.MaximumPacketBlock),
	}

	filter.networkInterfaces = newNetworkInterfaces(api, adapters, nil)

	return filter, nil
}

// initFilter initializes the filter and associated data structures required for packet filtering.
func (f *QueuedPacketFilter) initFilter(active *N.NetworkAdapter) error {
	for i := 0; i < A.MaximumBlockNum; i++ {
		packetBlock := NewPacketBlock(active.GetAdapter())
		f.packetReadChan <- packetBlock
	}

	mode := uint32(0)
	if f.filterOutgoingPacket != nil {
		mode |= A.MSTCP_FLAG_SENT_TUNNEL
	}
	if f.filterIncomingPacket != nil {
		mode |= A.MSTCP_FLAG_RECV_TUNNEL
	}
	if err := activateAdapter(active, mode); err != nil {
		f.drainQueues()
		return err
	}

	return nil
}

// drainQueues drops all packet blocks. It must not be called while the workers are running.
func (f *QueuedPacketFilter) drainQueues() {
	for _, queue := range []chan *PacketBlock{
		f.packetReadChan, f.packetProcessChan, f.packetWriteMstcpChan, f.packetWriteAdapterChan,
	} {
		for len(queue) > 0 {
			<-queue
		}
	}
}

// GetInterfaceList returns the adapters that the index given to StartFilter refers to, in the same order. They are
// those given to the constructor or found by the last Reconfigure call. An index from another list may belong to a
// different adapter. The result is a copy, so changing it does not affect the filter.
//
// GetInterfaceList must not be called from the packet callbacks.
func (f *QueuedPacketFilter) GetInterfaceList() []*N.NetworkAdapter {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()
	return withoutEvents(f.networkInterfaces)
}

// Reconfigure updates available network interfaces. Should be called when the filter is inactive.
func (f *QueuedPacketFilter) Reconfigure() error {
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

// StartFilter starts packet filtering.
func (f *QueuedPacketFilter) StartFilter(adapter int) error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	if err := f.ctx.Err(); err != nil {
		return err
	}
	if adapter < 0 || adapter >= len(f.networkInterfaces) {
		return errInvalidAdapter
	}
	if !f.filterState.transition(FilterStateStopped, FilterStateStarting) {
		return errNotStopped
	}

	active, err := withEvent(f.networkInterfaces[adapter])
	if err != nil {
		f.filterState.store(FilterStateStopped)
		return err
	}
	if err := f.initFilter(active); err != nil {
		_ = active.CloseEvent()
		f.filterState.store(FilterStateStopped)
		return err
	}
	f.active = active
	f.target.Store(active)
	f.filterState.store(FilterStateRunning)

	// Not derived from f.ctx: the workers must run until the watcher has restored the adapter.
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel

	f.wg.Add(4)
	go f.packetRead(ctx)
	go f.packetProcess(ctx)
	go f.packetWriteMstcp(ctx)
	go f.packetWriteAdapter(ctx)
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
func (f *QueuedPacketFilter) Close() error {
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
	f.drainQueues()
	f.filterState.store(FilterStateStopped)
	return nil
}

// insertionTarget returns the handle of the adapter that packets are inserted into. It must not take closeLock, which
// Close holds while it waits for the packet callbacks.
func (f *QueuedPacketFilter) insertionTarget() (A.Handle, error) {
	target, _ := f.target.Load().(*N.NetworkAdapter)
	if target == nil {
		return A.Handle{}, errNotStarted
	}
	// A running filter does not notice that its adapter is gone, and an adapter change event would come too late. So ask
	// the driver each time.
	if _, err := checkHandle(target); err != nil {
		return A.Handle{}, fmt.Errorf("failed to insert a packet into adapter %s: %w", target.InternalName, err)
	}
	return target.GetAdapter(), nil
}

// InsertPacketToMstcp inserts a packet into the inbound network flow of the adapter that the filter is running on, or
// was running on last. A failed StartFilter does not change this adapter. It is an error if the filter has never been
// running, or if the driver has given the handle of the adapter to another one.
//
// This is checked for each packet, which takes another driver request. To insert many packets, it is faster to check the
// adapter once with GetTcpipBoundAdaptersInfo and to use SendPacketsToMstcp.
func (f *QueuedPacketFilter) InsertPacketToMstcp(packetData *A.IntermediateBuffer) error {
	target, err := f.insertionTarget()
	if err != nil {
		return err
	}
	request := &A.EtherRequest{
		AdapterHandle: target,
		EthernetPacket: A.EthernetPacket{
			Buffer: packetData,
		},
	}

	return f.SendPacketToMstcp(request)
}

// InsertPacketToAdapter inserts a packet into the outbound network flow of an adapter. This is the same adapter as for
// InsertPacketToMstcp, with the same errors and the same check. SendPacketsToAdapter is faster for many packets.
func (f *QueuedPacketFilter) InsertPacketToAdapter(packetData *A.IntermediateBuffer) error {
	target, err := f.insertionTarget()
	if err != nil {
		return err
	}
	request := &A.EtherRequest{
		AdapterHandle: target,
		EthernetPacket: A.EthernetPacket{
			Buffer: packetData,
		},
	}

	return f.SendPacketToAdapter(request)
}

// packetRead reads packets from the network interface.
func (q *QueuedPacketFilter) packetRead(ctx context.Context) {
	defer q.wg.Done()
	for {
		var packetBlock *PacketBlock
		select {
		case <-ctx.Done():
			return
		case packetBlock = <-q.packetReadChan:
		}

		readRequest := packetBlock.GetReadRequest()

		// Read before waiting: the previous batch may have left packets in the driver queue.
		for q.ReadPackets(readRequest) != nil || readRequest.PacketsSuccess == 0 {
			if _, err := q.active.WaitEvent(windows.INFINITE); err != nil {
				return
			}

			if err := q.active.ResetEvent(); err != nil {
				return
			}

			if ctx.Err() != nil {
				return
			}
		}

		select {
		case <-ctx.Done():
			return
		case q.packetProcessChan <- packetBlock:
		}
	}
}

// packetProcess processes the read packets.
func (q *QueuedPacketFilter) packetProcess(ctx context.Context) {
	defer q.wg.Done()
	for {
		var packetBlock *PacketBlock
		select {
		case <-ctx.Done():
			return
		case packetBlock = <-q.packetProcessChan:
		}

		readRequest := packetBlock.GetReadRequest()
		writeAdapterRequest := packetBlock.GetWriteAdapterRequest()
		writeMstcpRequest := packetBlock.GetWriteMstcpRequest()

		for i := 0; i < int(readRequest.PacketsSuccess); i++ {
			packetAction := A.FilterActionPass

			if packetBlock.packetBuffer[i].DeviceFlags == A.PACKET_FLAG_ON_SEND {
				if q.filterOutgoingPacket != nil {
					packetAction = q.filterOutgoingPacket(readRequest.AdapterHandle, &packetBlock.packetBuffer[i])
				}
			} else {
				if q.filterIncomingPacket != nil {
					packetAction = q.filterIncomingPacket(readRequest.AdapterHandle, &packetBlock.packetBuffer[i])
				}
			}

			if packetAction == A.FilterActionPass {
				if packetBlock.packetBuffer[i].DeviceFlags == A.PACKET_FLAG_ON_SEND {
					writeAdapterRequest.EthernetPackets[writeAdapterRequest.PacketsNumber].Buffer = &packetBlock.packetBuffer[i]
					writeAdapterRequest.PacketsNumber++
				} else {
					writeMstcpRequest.EthernetPackets[writeMstcpRequest.PacketsNumber].Buffer = &packetBlock.packetBuffer[i]
					writeMstcpRequest.PacketsNumber++
				}
			} else if packetAction == A.FilterActionRedirect {
				if packetBlock.packetBuffer[i].DeviceFlags == A.PACKET_FLAG_ON_RECEIVE {
					writeAdapterRequest.EthernetPackets[writeAdapterRequest.PacketsNumber].Buffer = &packetBlock.packetBuffer[i]
					writeAdapterRequest.PacketsNumber++
				} else {
					writeMstcpRequest.EthernetPackets[writeMstcpRequest.PacketsNumber].Buffer = &packetBlock.packetBuffer[i]
					writeMstcpRequest.PacketsNumber++
				}
			}
		}

		readRequest.PacketsSuccess = 0

		select {
		case <-ctx.Done():
			return
		case q.packetWriteMstcpChan <- packetBlock:
		}
	}
}

// packetWriteMstcp writes packets to the MSTCP.
func (q *QueuedPacketFilter) packetWriteMstcp(ctx context.Context) {
	defer q.wg.Done()
	for {
		var packetBlock *PacketBlock
		select {
		case <-ctx.Done():
			return
		case packetBlock = <-q.packetWriteMstcpChan:
		}

		writeMstcpRequest := packetBlock.GetWriteMstcpRequest()
		if writeMstcpRequest.PacketsNumber > 0 {
			q.SendPacketsToMstcp(writeMstcpRequest)
			writeMstcpRequest.PacketsNumber = 0
		}

		select {
		case <-ctx.Done():
			return
		case q.packetWriteAdapterChan <- packetBlock:
		}
	}
}

// packetWriteAdapter writes packets to the adapter.
func (q *QueuedPacketFilter) packetWriteAdapter(ctx context.Context) {
	defer q.wg.Done()
	for {
		var packetBlock *PacketBlock
		select {
		case <-ctx.Done():
			return
		case packetBlock = <-q.packetWriteAdapterChan:
		}

		writeAdapterRequest := packetBlock.GetWriteAdapterRequest()
		if writeAdapterRequest.PacketsNumber > 0 {
			q.SendPacketsToAdapter(writeAdapterRequest)
			writeAdapterRequest.PacketsNumber = 0
		}

		select {
		case <-ctx.Done():
			return
		case q.packetReadChan <- packetBlock:
		}
	}
}

// GetFilterState returns the current filter state.
func (f *QueuedPacketFilter) GetFilterState() FilterState {
	return f.filterState.load()
}
