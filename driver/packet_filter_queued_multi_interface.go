//go:build windows

package driver

import (
	"context"
	"fmt"
	"strings"
	"sync"

	A "github.com/wiresock/ndisapi-go"
	N "github.com/wiresock/ndisapi-go/netlib"

	"golang.org/x/sys/windows"
)

var _ PacketFilter = (*QueuedMultiInterfacePacketFilter)(nil)
var _ MultiInterfacePacketFilter = (*QueuedMultiInterfacePacketFilter)(nil)

// PacketFilterFunc defines the function signature for packet filtering.
type PacketFilterFunc func(handle A.Handle, buffer *A.IntermediateBuffer) (A.FilterAction, *A.Handle)

type QueuedMultiInterfacePacketFilter struct {
	*A.NdisApi
	sync.Mutex
	ctx context.Context

	adapters *A.TcpAdapterList

	filterIncomingPacket PacketFilterFunc
	filterOutgoingPacket PacketFilterFunc
	filterState          FilterState
	networkInterfaces    []*N.NetworkAdapter

	filterAdapterList  []string                       // adapters filtered by the current run
	configuredAdapters []string                       // adapters set by FilterNetworkAdapter, kept between runs
	activeAdapters     map[A.Handle]*N.NetworkAdapter // adapters this filter has switched to the tunnel mode

	wg        sync.WaitGroup
	cancel    context.CancelFunc
	closeLock sync.Mutex // serializes starting, closing and reconfiguring

	packetReadChan         chan *UnsortedPacketBlock
	packetProcessChan      chan *UnsortedPacketBlock
	packetWriteMstcpChan   chan *UnsortedPacketBlock
	packetWriteAdapterChan chan *UnsortedPacketBlock

	adapterEvent *A.SafeEvent
	packetEvent  *A.SafeEvent
}

// NewQueuedMultiInterfacePacketFilter constructs a QueuedMultiInterfacePacketFilter.
func NewQueuedMultiInterfacePacketFilter(ctx context.Context, api *A.NdisApi, adapters *A.TcpAdapterList, in, out PacketFilterFunc) (*QueuedMultiInterfacePacketFilter, error) {
	filter := &QueuedMultiInterfacePacketFilter{
		ctx:      ctx,
		NdisApi:  api,
		adapters: adapters,

		filterIncomingPacket: in,
		filterOutgoingPacket: out,
		filterState:          FilterStateStopped,
		activeAdapters:       make(map[A.Handle]*N.NetworkAdapter),

		packetReadChan:         make(chan *UnsortedPacketBlock, A.UnsortedMaximumPacketBlock),
		packetProcessChan:      make(chan *UnsortedPacketBlock, A.UnsortedMaximumPacketBlock),
		packetWriteMstcpChan:   make(chan *UnsortedPacketBlock, A.UnsortedMaximumPacketBlock),
		packetWriteAdapterChan: make(chan *UnsortedPacketBlock, A.UnsortedMaximumPacketBlock),
	}

	adapterEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("error creating event for adapter: %s", err.Error())
	}
	filter.adapterEvent = A.NewSafeEvent(adapterEvent)

	packetEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = filter.adapterEvent.Close()
		return nil, fmt.Errorf("error creating event for adapter: %s", err.Error())
	}
	filter.packetEvent = A.NewSafeEvent(packetEvent)

	filter.networkInterfaces = newNetworkInterfaces(api, adapters, filter.packetEvent.Get())

	if err := filter.SetAdapterListChangeEvent(adapterEvent); err != nil {
		_ = filter.adapterEvent.Close()
		_ = filter.packetEvent.Close()
		return nil, err
	}
	go filter.monitorAdapterChanges()
	if ctx.Done() != nil {
		// Wake the monitor up so that it can exit.
		go func() {
			<-ctx.Done()
			_ = filter.adapterEvent.Signal()
		}()
	}

	return filter, nil
}

// UpdateAdaptersFilterState applies the filter list to the network adapters. Adapters that this filter
// does not use are left alone, because another filter may be using them.
func (f *QueuedMultiInterfacePacketFilter) UpdateAdaptersFilterState() error {
	f.Lock()
	defer f.Unlock()
	return f.updateAdapters()
}

// updateAdapters requires the lock to be held. It goes through all adapters and returns the first error.
func (f *QueuedMultiInterfacePacketFilter) updateAdapters() error {
	state := f.filterState.load()
	filtering := state == FilterStateStarting || state == FilterStateRunning

	var firstErr error
	present := make(map[A.Handle]bool)
	for _, adapter := range f.networkInterfaces {
		handle := adapter.GetAdapter()
		present[handle] = true
		if filtering && containsName(f.filterAdapterList, adapter.InternalName) {
			if err := f.activateAdapter(adapter); err != nil && firstErr == nil {
				firstErr = fmt.Errorf("failed to filter adapter %s: %v", adapter.InternalName, err)
			}
		} else if active := f.activeAdapters[handle]; active != nil {
			f.releaseAdapter(active)
		}
	}
	for handle, adapter := range f.activeAdapters {
		if !present[handle] {
			f.releaseAdapter(adapter)
		}
	}
	return firstErr
}

// activateAdapter switches an adapter to the tunnel mode.
func (f *QueuedMultiInterfacePacketFilter) activateAdapter(adapter *N.NetworkAdapter) error {
	mode := uint32(0)
	if f.filterOutgoingPacket != nil {
		mode |= A.MSTCP_FLAG_SENT_TUNNEL
	}
	if f.filterIncomingPacket != nil {
		mode |= A.MSTCP_FLAG_RECV_TUNNEL
	}

	// The event goes first so that no packet can be queued unnoticed.
	err := adapter.SetPacketEvent()
	if err == nil {
		err = adapter.SetMode(mode)
	}
	if err != nil {
		if f.activeAdapters[adapter.GetAdapter()] == nil {
			_ = adapter.ResetPacketEvent()
		}
		return err
	}
	f.activeAdapters[adapter.GetAdapter()] = adapter
	return nil
}

// releaseAdapter restores the original mode of an adapter.
func (f *QueuedMultiInterfacePacketFilter) releaseAdapter(adapter *N.NetworkAdapter) {
	_ = adapter.ResetPacketEvent()
	_ = adapter.SetMode(0)
	delete(f.activeAdapters, adapter.GetAdapter())
}

// releaseAdapters restores all adapters used by this filter and drops the packets still queued for it.
func (f *QueuedMultiInterfacePacketFilter) releaseAdapters() {
	for _, adapter := range f.activeAdapters {
		f.releaseAdapter(adapter)
		_ = f.FlushAdapterPacketQueue(adapter.GetAdapter())
	}
	f.filterAdapterList = append([]string(nil), f.configuredAdapters...)
}

func containsName(names []string, name string) bool {
	for _, element := range names {
		if element == name {
			return true
		}
	}
	return false
}

func addName(names []string, name string) []string {
	if containsName(names, name) {
		return names
	}
	return append(names, name)
}

func removeName(names []string, name string) []string {
	var result []string
	for _, element := range names {
		if element != name {
			result = append(result, element)
		}
	}
	return result
}

// initFilter initializes the filter and associated data structures required for packet filtering.
func (f *QueuedMultiInterfacePacketFilter) initFilter() {
	for i := 0; i < A.UnsortedMaximumBlockNum; i++ {
		packetBlock := NewUnsortedPacketBlock()
		f.packetReadChan <- packetBlock
	}
}

// monitorAdapterChanges monitors network adapter changes.
func (f *QueuedMultiInterfacePacketFilter) monitorAdapterChanges() {
	for {
		if _, err := f.adapterEvent.Wait(windows.INFINITE); err != nil {
			return
		}
		if f.ctx.Err() != nil {
			return
		}
		if err := f.adapterEvent.Reset(); err != nil {
			return
		}
		f.onNetworkAdapterChange()
	}
}

// onNetworkAdapterChange handles network adapter changes.
func (f *QueuedMultiInterfacePacketFilter) onNetworkAdapterChange() {
	f.Lock()
	defer f.Unlock()

	if err := f.refreshNetworkInterfaces(); err != nil {
		fmt.Println("error initializing network interfaces:", err)
		return
	}

	if err := f.updateAdapters(); err != nil {
		fmt.Println("error updating network interfaces:", err)
	}
}

// FilterNetworkAdapter adds the specified network adapter to the filter list. The adapter stays in the list
// when the filter is closed. It does not have to exist yet: a running filter starts filtering it as soon as
// it appears. An error means that the driver has refused to filter the adapter.
func (f *QueuedMultiInterfacePacketFilter) FilterNetworkAdapter(name string) error {
	name = strings.TrimRight(name, "\x00") // may come as is from TcpAdapterList

	f.Lock()
	defer f.Unlock()
	f.configuredAdapters = addName(f.configuredAdapters, name)
	f.filterAdapterList = addName(f.filterAdapterList, name)
	return f.updateAdapters()
}

// UnfilterNetworkAdapter removes the specified network adapter from the filter list.
func (f *QueuedMultiInterfacePacketFilter) UnfilterNetworkAdapter(name string) {
	name = strings.TrimRight(name, "\x00") // may come as is from TcpAdapterList

	f.Lock()
	defer f.Unlock()
	f.configuredAdapters = removeName(f.configuredAdapters, name)
	f.filterAdapterList = removeName(f.filterAdapterList, name)
	if err := f.updateAdapters(); err != nil {
		fmt.Println("error updating network interfaces:", err)
	}
}

// GetFilteredAdapters retrieves a list of currently filtered network adapters.
func (f *QueuedMultiInterfacePacketFilter) GetFilteredAdapters() []string {
	f.Lock()
	defer f.Unlock()
	return append([]string(nil), f.filterAdapterList...)
}

// Reconfigure updates available network interfaces. Should be called when the filter is inactive.
func (f *QueuedMultiInterfacePacketFilter) Reconfigure() error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	if f.filterState.load() != FilterStateStopped {
		return errNotStopped
	}

	f.Lock()
	defer f.Unlock()

	return f.refreshNetworkInterfaces()
}

// refreshNetworkInterfaces queries the current adapter list from the driver.
func (f *QueuedMultiInterfacePacketFilter) refreshNetworkInterfaces() error {
	adapters, err := f.GetTcpipBoundAdaptersInfo()
	if err != nil {
		return err
	}

	f.adapters = adapters
	f.networkInterfaces = newNetworkInterfaces(f.NdisApi, adapters, f.packetEvent.Get())

	return nil
}

// StartFilter starts packet filtering on the adapters with the given indexes, in addition to those added by
// FilterNetworkAdapter. If there are neither, all available adapters are used. The indexes only apply until
// the filter is closed. If any of the adapters cannot be filtered, the filter is not started.
func (f *QueuedMultiInterfacePacketFilter) StartFilter(filterAdapterIdx ...uint32) error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	if err := f.ctx.Err(); err != nil {
		return err
	}

	f.Lock()
	defer f.Unlock()

	filterAdapterList := append([]string(nil), f.configuredAdapters...)
	for _, idx := range filterAdapterIdx {
		if uint64(idx) >= uint64(len(f.networkInterfaces)) {
			return errInvalidAdapter
		}
		filterAdapterList = addName(filterAdapterList, f.networkInterfaces[idx].InternalName)
	}
	if len(filterAdapterList) == 0 {
		for _, adapter := range f.networkInterfaces {
			filterAdapterList = addName(filterAdapterList, adapter.InternalName)
		}
	}
	if len(filterAdapterList) == 0 {
		return errNoAdapters
	}

	if !f.filterState.transition(FilterStateStopped, FilterStateStarting) {
		return errNotStopped
	}

	f.filterAdapterList = filterAdapterList
	if err := f.updateAdapters(); err != nil {
		f.releaseAdapters()
		f.filterState.store(FilterStateStopped)
		return err
	}

	f.initFilter()
	f.filterState.store(FilterStateRunning)

	ctx, cancel := context.WithCancel(f.ctx)
	f.cancel = cancel

	f.wg.Add(4)
	go f.packetRead(ctx)
	go f.packetProcess(ctx)
	go f.packetWriteMstcp(ctx)
	go f.packetWriteAdapter(ctx)
	startWatcher(f.ctx, ctx, f.Close)

	return nil
}

// Close stops packet filtering. It must not be called from the packet callbacks.
func (f *QueuedMultiInterfacePacketFilter) Close() error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	if !f.filterState.transition(FilterStateRunning, FilterStateStopping) {
		return errNotRunning
	}

	// Cancel first: the packet event is signaled only once to wake the reader up.
	f.cancel()
	f.Lock()
	f.releaseAdapters()
	f.Unlock()
	_ = f.packetEvent.Signal()
	f.wg.Wait()

	for _, queue := range []chan *UnsortedPacketBlock{
		f.packetReadChan, f.packetProcessChan, f.packetWriteMstcpChan, f.packetWriteAdapterChan,
	} {
		for len(queue) > 0 {
			<-queue
		}
	}
	f.filterState.store(FilterStateStopped)
	return nil
}

// packetRead reads packets from the network interface.
func (q *QueuedMultiInterfacePacketFilter) packetRead(ctx context.Context) {
	defer q.wg.Done()
	for {
		var packetBlock *UnsortedPacketBlock
		select {
		case <-ctx.Done():
			return
		case packetBlock = <-q.packetReadChan:
		}

		readRequest := packetBlock.ReadRequest

		// Read before waiting: the previous batch may have left packets in the driver queues.
		for !q.ReadPacketsUnsorted(readRequest, uint32(len(readRequest)), &packetBlock.PacketsSuccess) || packetBlock.PacketsSuccess == 0 {
			if _, err := q.packetEvent.Wait(windows.INFINITE); err != nil {
				return
			}

			if err := q.packetEvent.Reset(); err != nil {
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
func (q *QueuedMultiInterfacePacketFilter) packetProcess(ctx context.Context) {
	defer q.wg.Done()
	for {
		var packetBlock *UnsortedPacketBlock
		select {
		case <-ctx.Done():
			return
		case packetBlock = <-q.packetProcessChan:
		}

		for i := 0; i < int(packetBlock.PacketsSuccess); i++ {
			var adapterHandle *A.Handle
			packetAction := A.FilterActionPass

			if packetBlock.PacketBuffer[i].DeviceFlags == A.PACKET_FLAG_ON_SEND {
				if q.filterOutgoingPacket != nil {
					packetAction, adapterHandle = q.filterOutgoingPacket(packetBlock.PacketBuffer[i].HAdapterQLinkUnion.GetAdapter(), &packetBlock.PacketBuffer[i])
				}
			} else {
				if q.filterIncomingPacket != nil {
					packetAction, adapterHandle = q.filterIncomingPacket(packetBlock.PacketBuffer[i].HAdapterQLinkUnion.GetAdapter(), &packetBlock.PacketBuffer[i])
				}
			}

			if adapterHandle != nil {
				packetBlock.PacketBuffer[i].HAdapterQLinkUnion.SetAdapter(*adapterHandle)
			}

			if packetAction == A.FilterActionPass {
				if packetBlock.PacketBuffer[i].DeviceFlags == A.PACKET_FLAG_ON_SEND {
					packetBlock.WriteAdapterRequest = append(packetBlock.WriteAdapterRequest, &packetBlock.PacketBuffer[i])
				} else {
					packetBlock.WriteMstcpRequest = append(packetBlock.WriteMstcpRequest, &packetBlock.PacketBuffer[i])
				}
			} else if packetAction == A.FilterActionRedirect {
				if packetBlock.PacketBuffer[i].DeviceFlags == A.PACKET_FLAG_ON_RECEIVE {
					packetBlock.WriteAdapterRequest = append(packetBlock.WriteAdapterRequest, &packetBlock.PacketBuffer[i])
				} else {
					packetBlock.WriteMstcpRequest = append(packetBlock.WriteMstcpRequest, &packetBlock.PacketBuffer[i])
				}
			}
		}

		select {
		case <-ctx.Done():
			return
		case q.packetWriteMstcpChan <- packetBlock:
		}
	}
}

// packetWriteMstcp writes packets to the MSTCP.
func (q *QueuedMultiInterfacePacketFilter) packetWriteMstcp(ctx context.Context) {
	defer q.wg.Done()
	for {
		var packetBlock *UnsortedPacketBlock
		select {
		case <-ctx.Done():
			return
		case packetBlock = <-q.packetWriteMstcpChan:
		}

		if len(packetBlock.WriteMstcpRequest) > 0 {
			var packetsSent uint32
			q.SendPacketsToMstcpUnsorted(packetBlock.WriteMstcpRequest, uint32(len(packetBlock.WriteMstcpRequest)), &packetsSent)
			packetBlock.WriteMstcpRequest = packetBlock.WriteMstcpRequest[:0]
		}

		select {
		case <-ctx.Done():
			return
		case q.packetWriteAdapterChan <- packetBlock:
		}
	}
}

// packetWriteAdapter writes packets to the adapter.
func (q *QueuedMultiInterfacePacketFilter) packetWriteAdapter(ctx context.Context) {
	defer q.wg.Done()
	for {
		var packetBlock *UnsortedPacketBlock
		select {
		case <-ctx.Done():
			return
		case packetBlock = <-q.packetWriteAdapterChan:
		}

		if len(packetBlock.WriteAdapterRequest) > 0 {
			var packetsSent uint32
			q.SendPacketsToAdaptersUnsorted(packetBlock.WriteAdapterRequest, uint32(len(packetBlock.WriteAdapterRequest)), &packetsSent)
			packetBlock.WriteAdapterRequest = packetBlock.WriteAdapterRequest[:0]
		}

		select {
		case <-ctx.Done():
			return
		case q.packetReadChan <- packetBlock:
		}
	}
}

// GetFilterState returns the current filter state.
func (f *QueuedMultiInterfacePacketFilter) GetFilterState() FilterState {
	return f.filterState.load()
}

// GetInterfaceList retrieves the list of all network interfaces available for packet filtering.
func (f *QueuedMultiInterfacePacketFilter) GetInterfaceList() []*N.NetworkAdapter {
	f.Lock()
	defer f.Unlock()
	return f.networkInterfaces
}
