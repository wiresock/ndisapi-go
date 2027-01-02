//go:build windows

package driver

import (
	"context"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	A "github.com/wiresock/ndisapi-go/v2"
	N "github.com/wiresock/ndisapi-go/v2/netlib"
)

type MultiRequestBuffer [unsafe.Sizeof(A.EtherMultiRequest{}) + unsafe.Sizeof(A.EthernetPacket{})*(A.MaximumPacketBlock-1)]byte

var _ PacketFilter = (*SimplePacketFilter)(nil)
var _ SingleInterfacePacketFilter = (*SimplePacketFilter)(nil)

type SimplePacketFilter struct {
	*A.NdisApi
	ctx context.Context

	adapters *A.TcpAdapterList

	filterIncomingPacket func(handle A.Handle, buffer *A.IntermediateBuffer) A.FilterAction
	filterOutgoingPacket func(handle A.Handle, buffer *A.IntermediateBuffer) A.FilterAction
	filterState          FilterState
	networkInterfaces    []*N.NetworkAdapter
	active               *N.NetworkAdapter // the filtered adapter, or the last one if stopped

	wg        sync.WaitGroup
	cancel    context.CancelFunc
	closeLock sync.Mutex // serializes starting, closing and reconfiguring

	packetBuffer []A.IntermediateBuffer

	readRequest         *MultiRequestBuffer
	writeAdapterRequest *MultiRequestBuffer
	writeMstcpRequest   *MultiRequestBuffer
}

func NewSimplePacketFilter(ctx context.Context, api *A.NdisApi, adapters *A.TcpAdapterList, in, out func(handle A.Handle, buffer *A.IntermediateBuffer) A.FilterAction) (*SimplePacketFilter, error) {
	filter := &SimplePacketFilter{
		ctx:      ctx,
		NdisApi:  api,
		adapters: adapters,

		filterIncomingPacket: in,
		filterOutgoingPacket: out,
		filterState:          FilterStateStopped,
	}

	filter.networkInterfaces = newNetworkInterfaces(api, adapters, nil)

	return filter, nil
}

func (f *SimplePacketFilter) initFilter(active *N.NetworkAdapter) error {
	f.packetBuffer = make([]A.IntermediateBuffer, A.MaximumPacketBlock)

	f.readRequest = &MultiRequestBuffer{}
	f.writeAdapterRequest = &MultiRequestBuffer{}
	f.writeMstcpRequest = &MultiRequestBuffer{}

	readRequest := (*A.EtherMultiRequest)(unsafe.Pointer(f.readRequest))
	writeAdapterRequest := (*A.EtherMultiRequest)(unsafe.Pointer(f.writeAdapterRequest))
	writeMstcpRequest := (*A.EtherMultiRequest)(unsafe.Pointer(f.writeMstcpRequest))

	adapterHandle := active.GetAdapter()
	readRequest.AdapterHandle = adapterHandle
	writeAdapterRequest.AdapterHandle = adapterHandle
	writeMstcpRequest.AdapterHandle = adapterHandle

	readRequest.PacketsNumber = A.MaximumPacketBlock

	readRequest.EthernetPackets = [A.MaximumPacketBlock]A.EthernetPacket{}

	for i := 0; i < A.MaximumPacketBlock; i++ {
		readRequest.EthernetPackets[i].Buffer = &f.packetBuffer[i]
	}

	return activateAdapter(active, A.MSTCP_FLAG_SENT_TUNNEL|A.MSTCP_FLAG_RECV_TUNNEL)
}

// GetInterfaceList returns the adapters that the index given to StartFilter refers to, in the same order. They are
// those given to the constructor or found by the last Reconfigure call. An index from another list may belong to a
// different adapter. The result is a copy, so changing it does not affect the filter.
//
// GetInterfaceList must not be called from the packet callbacks.
func (f *SimplePacketFilter) GetInterfaceList() []*N.NetworkAdapter {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()
	return withoutEvents(f.networkInterfaces)
}

// Reconfigure updates available network interfaces. Should be called when the filter is inactive.
func (f *SimplePacketFilter) Reconfigure() error {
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
func (f *SimplePacketFilter) StartFilter(adapterIdx int) error {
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
func (f *SimplePacketFilter) Close() error {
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
	f.filterState.store(FilterStateStopped)
	return nil
}

func (f *SimplePacketFilter) filterWorkingThread(ctx context.Context) {
	defer f.wg.Done()

	readRequest := (*A.EtherMultiRequest)(unsafe.Pointer(f.readRequest))
	writeAdapterRequest := (*A.EtherMultiRequest)(unsafe.Pointer(f.writeAdapterRequest))
	writeMstcpRequest := (*A.EtherMultiRequest)(unsafe.Pointer(f.writeMstcpRequest))

	for ctx.Err() == nil {
		if _, err := f.active.WaitEvent(windows.INFINITE); err != nil {
			return
		}

		if err := f.active.ResetEvent(); err != nil {
			return
		}

		for ctx.Err() == nil {
			if f.ReadPackets(readRequest) != nil {
				break
			}

			for i := uint32(0); i < readRequest.PacketsSuccess; i++ {
				packetAction := A.FilterActionPass

				if f.packetBuffer[i].DeviceFlags == A.PACKET_FLAG_ON_SEND {
					if f.filterOutgoingPacket != nil {
						packetAction = f.filterOutgoingPacket(readRequest.AdapterHandle, &f.packetBuffer[i])
					}
				} else {
					if f.filterIncomingPacket != nil {
						packetAction = f.filterIncomingPacket(readRequest.AdapterHandle, &f.packetBuffer[i])
					}
				}

				if packetAction == A.FilterActionPass {
					if f.packetBuffer[i].DeviceFlags == A.PACKET_FLAG_ON_SEND {
						writeAdapterRequest.EthernetPackets[writeAdapterRequest.PacketsNumber].Buffer = &f.packetBuffer[i]
						writeAdapterRequest.PacketsNumber++
					} else {
						writeMstcpRequest.EthernetPackets[writeMstcpRequest.PacketsNumber].Buffer = &f.packetBuffer[i]
						writeMstcpRequest.PacketsNumber++
					}
				} else if packetAction == A.FilterActionRedirect {
					if f.packetBuffer[i].DeviceFlags == A.PACKET_FLAG_ON_RECEIVE {
						writeAdapterRequest.EthernetPackets[writeAdapterRequest.PacketsNumber].Buffer = &f.packetBuffer[i]
						writeAdapterRequest.PacketsNumber++
					} else {
						writeMstcpRequest.EthernetPackets[writeMstcpRequest.PacketsNumber].Buffer = &f.packetBuffer[i]
						writeMstcpRequest.PacketsNumber++
					}
				}
			}

			if writeAdapterRequest.PacketsNumber > 0 {
				_ = f.SendPacketsToAdapter(writeAdapterRequest)
				writeAdapterRequest.PacketsNumber = 0
			}

			if writeMstcpRequest.PacketsNumber > 0 {
				_ = f.SendPacketsToMstcp(writeMstcpRequest)
				writeMstcpRequest.PacketsNumber = 0
			}

			readRequest.PacketsSuccess = 0
		}
	}
}

func (f *SimplePacketFilter) GetFilterState() FilterState {
	return f.filterState.load()
}
