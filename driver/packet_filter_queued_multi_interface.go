//go:build windows

package driver

import (
	"context"
	"fmt"
	"strings"
	"sync"

	A "github.com/wiresock/ndisapi-go/v2"
	N "github.com/wiresock/ndisapi-go/v2/netlib"

	"golang.org/x/sys/windows"
)

var _ PacketFilter = (*QueuedMultiInterfacePacketFilter)(nil)
var _ MultiInterfacePacketFilter = (*QueuedMultiInterfacePacketFilter)(nil)

// PacketFilterFunc defines the function signature for packet filtering.
type PacketFilterFunc func(handle A.Handle, buffer *A.IntermediateBuffer) (A.FilterAction, *A.Handle)

// QueuedMultiInterfacePacketFilter filters the packets of several network interfaces.
//
// It must not run together with any other packet filter, including those of other applications, even if they use
// different adapters. It reads with ReadPacketsUnsorted, which fetches the packets of all filtered adapters. So its
// callbacks would also get packets of the other filter's adapters, which the other filter would not see.
type QueuedMultiInterfacePacketFilter struct {
	*A.NdisApi
	sync.Mutex
	ctx context.Context

	adapters *A.TcpAdapterList

	filterIncomingPacket PacketFilterFunc
	filterOutgoingPacket PacketFilterFunc
	filterState          FilterState
	networkInterfaces    []*N.NetworkAdapter
	indexedAdapters      []string // the adapters that the indexes given to StartFilter refer to

	filterAdapterList  []string                       // adapters to be filtered by the current run
	configuredAdapters []string                       // adapters set by FilterNetworkAdapter, kept between runs
	activeAdapters     map[A.Handle]*N.NetworkAdapter // adapters in the tunnel mode, always empty if stopped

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

// NewQueuedMultiInterfacePacketFilter constructs a QueuedMultiInterfacePacketFilter. The adapters are those
// that the indexes given to StartFilter refer to, until Reconfigure is called.
func NewQueuedMultiInterfacePacketFilter(ctx context.Context, api *A.NdisApi, adapters *A.TcpAdapterList, in, out PacketFilterFunc) (*QueuedMultiInterfacePacketFilter, error) {
	filter := &QueuedMultiInterfacePacketFilter{
		ctx:      ctx,
		NdisApi:  api,
		adapters: adapters,

		indexedAdapters: adapterNames(adapters),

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
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		filter.monitorAdapterChanges()
	}()
	if ctx.Done() != nil {
		// Wake the monitor up so that it can exit, and release the events. The filter cannot be started any more.
		go func() {
			<-ctx.Done()
			_ = filter.adapterEvent.Signal()
			<-monitorDone
			_ = filter.adapterEvent.Close()

			filter.closeLock.Lock()
			defer filter.closeLock.Unlock()
			filter.Lock()
			defer filter.Unlock()
			if filter.filterState.load() == FilterStateStopped { // otherwise stop does this
				_ = filter.packetEvent.Close()
			}
		}()
	}

	return filter, nil
}

// UpdateAdaptersFilterState applies the filter list to the network adapters that are available now. Adapters that
// this filter does not use are left alone, because another filter may be using them. It also retries to restore
// the adapters for which this has failed before.
//
// It returns nil only if all available adapters in the list of a running filter are filtered.
func (f *QueuedMultiInterfacePacketFilter) UpdateAdaptersFilterState() error {
	f.Lock()
	defer f.Unlock()
	return f.updateAdapters()
}

// updateAdapters queries the adapters and applies the filter list to them. It requires the lock to be held.
//
// It always queries the adapters, because the known ones may be outdated: an adapter change is handled in the
// background, and this may not have happened yet or may have failed. Without the query, an adapter that should be
// filtered could be missing without an error.
func (f *QueuedMultiInterfacePacketFilter) updateAdapters() error {
	err := f.refreshNetworkInterfaces()
	if applyErr := f.applyFilterList(); err == nil {
		err = applyErr
	}
	return err
}

// applyFilterList requires the lock to be held. It goes through all known adapters and returns the first error.
func (f *QueuedMultiInterfacePacketFilter) applyFilterList() error {
	var firstErr error
	available := make(map[A.Handle]string)
	for _, adapter := range f.networkInterfaces {
		available[adapter.GetAdapter()] = adapter.InternalName
		if !containsName(f.filterAdapterList, adapter.InternalName) {
			continue
		}
		if err := f.activateAdapter(adapter); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	err := f.restoreAdapters(func(adapter *N.NetworkAdapter) bool {
		return !containsName(f.filterAdapterList, adapter.InternalName) || available[adapter.GetAdapter()] != adapter.InternalName
	})
	if firstErr == nil {
		firstErr = err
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

	// The list of interfaces is recreated on adapter changes, but the mode is still set.
	if active := f.activeAdapters[adapter.GetAdapter()]; active != nil && active.InternalName == adapter.InternalName {
		adapter = active
	}
	if err := activateAdapter(adapter, mode); err != nil {
		return err
	}
	f.activeAdapters[adapter.GetAdapter()] = adapter
	return nil
}

// restoreAdapters restores the matching adapters used by this filter and returns the first error. The others
// are still tracked, so that they are tried again later.
func (f *QueuedMultiInterfacePacketFilter) restoreAdapters(matches func(*N.NetworkAdapter) bool) error {
	var firstErr error
	for handle, adapter := range f.activeAdapters {
		if !matches(adapter) {
			continue
		}
		if err := restoreAdapter(adapter); err == nil {
			delete(f.activeAdapters, handle)
		} else if firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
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

// monitorAdapterChanges monitors network adapter changes. If a change cannot be handled, it tries again for about a
// minute, because nobody else would notice that an adapter is not filtered.
func (f *QueuedMultiInterfacePacketFilter) monitorAdapterChanges() {
	const firstDelay = 50 // in milliseconds
	timeout, delay := uint32(windows.INFINITE), uint32(firstDelay)
	for {
		event, err := f.adapterEvent.Wait(timeout)
		if err != nil {
			return
		}
		if event == windows.WAIT_OBJECT_0 {
			delay = firstDelay
			if err := f.adapterEvent.Reset(); err != nil {
				return
			}
		}
		// Checked after the reset, which may have cleared the signal sent when the context was done.
		if f.ctx.Err() != nil {
			return
		}
		timeout = windows.INFINITE
		if f.onNetworkAdapterChange() != nil && delay < 30000 {
			timeout = delay
			delay *= 2
		}
	}
}

// onNetworkAdapterChange handles network adapter changes.
func (f *QueuedMultiInterfacePacketFilter) onNetworkAdapterChange() error {
	f.Lock()
	defer f.Unlock()

	err := f.updateAdapters()
	if err != nil {
		fmt.Println("error updating network interfaces:", err)
	}
	return err
}

// FilterNetworkAdapter adds the specified network adapter to the filter list. The adapter stays in the list
// when the filter is closed. It does not have to exist yet: a running filter starts filtering it as soon as
// it appears. An error means that the driver has refused to filter the adapter or to list the adapters. The adapter
// is not added then, but it stays in the list if it was there before. Call FilterNetworkAdapter again to retry.
func (f *QueuedMultiInterfacePacketFilter) FilterNetworkAdapter(name string) error {
	name = strings.TrimRight(name, "\x00") // may come as is from TcpAdapterList

	f.Lock()
	defer f.Unlock()
	if f.filterState.load() == FilterStateRunning {
		// Being in the list does not mean that the adapter is filtered, so this is done for a listed one as well.
		if err := f.refreshNetworkInterfaces(); err != nil {
			return fmt.Errorf("failed to filter adapter %s: %v", name, err)
		}
		for _, adapter := range f.networkInterfaces {
			if adapter.InternalName != name {
				continue
			}
			if err := f.activateAdapter(adapter); err != nil {
				return err
			}
		}
		f.filterAdapterList = addName(f.filterAdapterList, name)
	}
	f.configuredAdapters = addName(f.configuredAdapters, name)
	return nil
}

// UnfilterNetworkAdapter removes the specified network adapter from the filter list. An error means that the
// adapter could not be restored. Its packets may still be filtered then. It is tried again on adapter changes
// and by UnfilterNetworkAdapter, UpdateAdaptersFilterState and Close.
func (f *QueuedMultiInterfacePacketFilter) UnfilterNetworkAdapter(name string) error {
	name = strings.TrimRight(name, "\x00") // may come as is from TcpAdapterList

	f.Lock()
	defer f.Unlock()
	f.configuredAdapters = removeName(f.configuredAdapters, name)
	f.filterAdapterList = removeName(f.filterAdapterList, name)
	return f.restoreAdapters(func(adapter *N.NetworkAdapter) bool { return adapter.InternalName == name })
}

// GetFilteredAdapters returns the names in the filter list. This includes adapters that do not exist at the moment,
// and those that could not be filtered when they appeared. UpdateAdaptersFilterState tells if there are any of the
// latter and tries them again.
func (f *QueuedMultiInterfacePacketFilter) GetFilteredAdapters() []string {
	f.Lock()
	defer f.Unlock()
	if f.filterState.load() == FilterStateStopped {
		return append([]string(nil), f.configuredAdapters...)
	}
	return append([]string(nil), f.filterAdapterList...)
}

// Reconfigure updates available network interfaces. Should be called when the filter is inactive.
// After that, the indexes given to StartFilter refer to the adapters that are available now, which are those
// returned by GetTcpipBoundAdaptersInfo and GetInterfaceList.
func (f *QueuedMultiInterfacePacketFilter) Reconfigure() error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	if f.filterState.load() != FilterStateStopped {
		return errNotStopped
	}

	f.Lock()
	defer f.Unlock()

	if err := f.refreshNetworkInterfaces(); err != nil {
		return err
	}
	f.indexedAdapters = adapterNames(f.adapters)
	return nil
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
// the filter is closed. If any of the adapters cannot be filtered, the filter is not started. In the rare
// case that one of the others cannot be restored then, the filter keeps running until Close succeeds.
//
// The indexes refer to the list given to the constructor, or to the one of the last Reconfigure call. They
// are not affected by adapters that are added or removed since, and an adapter that is gone is an error.
func (f *QueuedMultiInterfacePacketFilter) StartFilter(filterAdapterIdx ...uint32) error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	if err := f.ctx.Err(); err != nil {
		return err
	}

	f.Lock()
	defer f.Unlock()

	// As in updateAdapters, an adapter that is not known must not be left out without an error.
	if err := f.refreshNetworkInterfaces(); err != nil {
		return err
	}
	filterAdapterList := append([]string(nil), f.configuredAdapters...)
	for _, idx := range filterAdapterIdx {
		if uint64(idx) >= uint64(len(f.indexedAdapters)) {
			return errInvalidAdapter
		}
		name := f.indexedAdapters[idx]
		available := false
		for _, adapter := range f.networkInterfaces {
			available = available || adapter.InternalName == name
		}
		if !available {
			return fmt.Errorf("adapter %s is not available", name)
		}
		filterAdapterList = addName(filterAdapterList, name)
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
	f.initFilter()

	// Not derived from f.ctx: the workers must run until the watcher has restored the adapters.
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel

	f.wg.Add(4)
	go f.packetRead(ctx)
	go f.packetProcess(ctx)
	go f.packetWriteMstcp(ctx)
	go f.packetWriteAdapter(ctx)
	startWatcher(f.ctx, ctx.Done(), f.Close)

	f.filterAdapterList = filterAdapterList
	if err := f.applyFilterList(); err != nil {
		if stopErr := f.stop(); stopErr != nil {
			return fmt.Errorf("%v; the filter is still running: %v", err, stopErr)
		}
		return err
	}
	f.filterState.store(FilterStateRunning)

	return nil
}

// Close stops packet filtering. It must not be called from the packet callbacks.
//
// If an adapter cannot be restored, Close returns an error and the filter keeps running on this adapter,
// because its traffic would be blocked otherwise. Close can be called again to retry. The adapter may not be filtered
// any more in the meantime, because the error may also come from a later step than resetting its mode.
//
// Close also returns an error if the filter is not running, for example because it was closed when its context was
// canceled. So only call it again while GetFilterState returns FilterStateRunning.
func (f *QueuedMultiInterfacePacketFilter) Close() error {
	f.closeLock.Lock()
	defer f.closeLock.Unlock()

	f.Lock()
	defer f.Unlock()

	if f.filterState.load() != FilterStateRunning {
		return errNotRunning
	}
	return f.stop()
}

// stop restores all adapters and then stops the workers. It requires both locks to be held, and releases the
// second one while it waits for the workers, because the packet callbacks may use it.
func (f *QueuedMultiInterfacePacketFilter) stop() error {
	f.filterAdapterList = nil
	if err := f.applyFilterList(); err != nil {
		f.filterState.store(FilterStateRunning)
		return err
	}
	f.filterState.store(FilterStateStopping)

	// Cancel first: the packet event is signaled only once to wake the reader up.
	f.cancel()
	_ = f.packetEvent.Signal()
	f.Unlock()
	f.wg.Wait()
	f.Lock()

	for _, queue := range []chan *UnsortedPacketBlock{
		f.packetReadChan, f.packetProcessChan, f.packetWriteMstcpChan, f.packetWriteAdapterChan,
	} {
		for len(queue) > 0 {
			<-queue
		}
	}
	f.filterState.store(FilterStateStopped)
	if f.ctx.Err() != nil {
		_ = f.packetEvent.Close()
	}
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

// GetInterfaceList retrieves the list of all network interfaces available for packet filtering. It follows
// adapter changes, so call Reconfigure first to use its indexes for StartFilter. The result is a copy, so changing
// it does not affect the filter.
func (f *QueuedMultiInterfacePacketFilter) GetInterfaceList() []*N.NetworkAdapter {
	f.Lock()
	defer f.Unlock()
	return withoutEvents(f.networkInterfaces)
}
