//go:build windows

package driver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	A "github.com/wiresock/ndisapi-go/v2"
	N "github.com/wiresock/ndisapi-go/v2/netlib"
)

var (
	errNotStopped     = errors.New("filter is not stopped")
	errNotStarted     = errors.New("filter has never been running")
	errNotRunning     = errors.New("filter is not running")
	errInvalidAdapter = errors.New("adapter index is out of range")
	errNoAdapters     = errors.New("no network adapters to filter")
	errReassigned     = errors.New("the adapter is gone and its handle belongs to another one")
)

// The filter state is shared by the caller and the worker goroutines, so it must only be accessed
// through the methods below.

func (s *FilterState) load() FilterState {
	return FilterState(atomic.LoadUint32((*uint32)(s)))
}

func (s *FilterState) store(state FilterState) {
	atomic.StoreUint32((*uint32)(s), uint32(state))
}

// transition changes the state from one value to another and reports whether it had the first one.
func (s *FilterState) transition(from, to FilterState) bool {
	return atomic.CompareAndSwapUint32((*uint32)(s), uint32(from), uint32(to))
}

// newNetworkInterfaces wraps every listed adapter. All of them share packetEvent, or have no event if it is nil.
func newNetworkInterfaces(api *A.NdisApi, adapters *A.TcpAdapterList, packetEvent *windows.Handle) []*N.NetworkAdapter {
	if packetEvent == nil {
		packetEvent = new(windows.Handle)
	}
	var networkInterfaces []*N.NetworkAdapter
	for i := 0; i < int(adapters.AdapterCount); i++ {
		name := string(adapters.AdapterNameList[i][:])

		networkAdapter, err := N.NewNetworkAdapter(
			api,
			adapters.AdapterHandle[i],
			adapters.CurrentAddress[i],
			name,
			api.ConvertWindows2000AdapterName(name),
			adapters.AdapterMediumList[i],
			adapters.MTU[i],
			packetEvent,
		)
		if err != nil {
			fmt.Println("error creating network adapter", err.Error())
			continue
		}
		networkInterfaces = append(networkInterfaces, networkAdapter)
	}

	return networkInterfaces
}

// withoutEvents returns copies of the adapters for the caller of GetInterfaceList. Changing them must not affect the
// filter: it would restore the wrong adapter, for example.
func withoutEvents(adapters []*N.NetworkAdapter) []*N.NetworkAdapter {
	var result []*N.NetworkAdapter
	for _, adapter := range adapters {
		result = append(result, adapter.WithoutEvent())
	}
	return result
}

// withEvent returns a copy of an adapter that has a packet event of its own, which must be released with CloseEvent.
func withEvent(adapter *N.NetworkAdapter) (*N.NetworkAdapter, error) {
	return N.NewNetworkAdapter(adapter.API, adapter.GetAdapter(), adapter.HardwareAddr, adapter.InternalName,
		adapter.FriendlyName, adapter.Medium, adapter.MTU, nil)
}

// An adapter in the tunnel mode blocks its traffic unless somebody reads its packets. All packet filters
// therefore keep this order: they set the packet event before the mode, and only stop reading after
// restoreAdapter has succeeded. If it fails, the filter keeps running, so there is nothing else to clean up
// and Close can simply be called again.

// openDriver opens another handle of the driver. Tests replace it.
var openDriver = A.NewNdisApi

// checkHandle reports whether the driver still lists an adapter. It returns errReassigned if the driver has
// given the handle to another adapter since, which must not be changed.
func checkHandle(adapter *N.NetworkAdapter) (listed bool, err error) {
	adapters, err := adapter.API.GetTcpipBoundAdaptersInfo()
	if err != nil {
		return false, err
	}
	for i, name := range adapterNames(adapters) {
		if adapters.AdapterHandle[i] == adapter.GetAdapter() {
			if name != adapter.InternalName {
				return false, errReassigned
			}
			listed = true
		}
	}
	return listed, nil
}

// activateAdapter switches an adapter to the tunnel mode. If it fails, the packet event is only reset if it was
// set here, because another filter may be using the adapter.
func activateAdapter(adapter *N.NetworkAdapter, mode uint32) error {
	_, err := checkHandle(adapter)
	if err == nil {
		err = adapter.SetPacketEvent()
	}
	if err == nil {
		if err = adapter.SetMode(mode); err != nil && adapter.CurrentMode.Flags == 0 {
			_ = adapter.ResetPacketEvent() // harmless if this fails, as no packets are queued without the mode
		}
	}
	if err != nil {
		return fmt.Errorf("failed to filter adapter %s: %v", adapter.InternalName, err)
	}
	return nil
}

// restoreAdapter switches an adapter back to its original mode and drops the packets still queued for it.
// It returns nil if the adapter does not exist any more, as there is nothing left to restore then.
func restoreAdapter(adapter *N.NetworkAdapter) error {
	_, err := checkHandle(adapter)
	if err == windows.ERROR_INVALID_HANDLE {
		// The NdisApi was closed before the filter, so nobody can read the packets any more. Use another handle.
		api, openErr := openDriver()
		if openErr == windows.ERROR_FILE_NOT_FOUND {
			return nil // the driver was removed
		}
		if openErr != nil {
			return fmt.Errorf("failed to restore adapter %s: %v", adapter.InternalName, openErr)
		}
		defer api.Close()
		reopened := *adapter
		reopened.API = api
		adapter = &reopened
		_, err = checkHandle(adapter)
	}
	if err == errReassigned {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to restore adapter %s: %v", adapter.InternalName, err)
	}

	if err := adapter.Close(); err != nil {
		// The adapter may have been removed since. One that is not listed may also just have lost its TCP/IP
		// binding and come back later.
		listed, listErr := checkHandle(adapter)
		if listErr != errReassigned && (listed || listErr != nil || mayBeTunneled(adapter)) {
			return fmt.Errorf("failed to restore adapter %s: %v", adapter.InternalName, err)
		}
	}
	return nil
}

// mayBeTunneled reports whether an adapter still needs a reader. This is also the case if its mode is unknown,
// unless the driver does not know the adapter any more.
func mayBeTunneled(adapter *N.NetworkAdapter) bool {
	mode := A.AdapterMode{AdapterHandle: adapter.GetAdapter()}
	switch err := adapter.API.GetAdapterMode(&mode); err {
	case nil:
		return mode.Flags != 0
	case windows.ERROR_INVALID_HANDLE:
		// Driver 3.8.4 returns this for an adapter that was removed. It is also the error if the NdisApi has just
		// been closed, but then the list of adapters is not available either.
		listed, err := checkHandle(adapter)
		return err != errReassigned && (listed || err != nil)
	default:
		return true
	}
}

// adapterNames returns the names of the listed adapters without the NUL padding.
func adapterNames(adapters *A.TcpAdapterList) []string {
	var names []string
	for i := 0; i < int(adapters.AdapterCount) && i < len(adapters.AdapterNameList); i++ {
		names = append(names, strings.TrimRight(string(adapters.AdapterNameList[i][:]), "\x00"))
	}
	return names
}

// startWatcher closes a running filter when the context given to its constructor is done. The stopped
// channel is closed when the run ends. If an adapter cannot be restored, it tries again for about a minute.
func startWatcher(parent context.Context, stopped <-chan struct{}, closeFilter func() error) {
	go func() {
		select {
		case <-stopped:
			return
		case <-parent.Done():
		}
		for delay := 10 * time.Millisecond; delay < time.Minute; delay *= 2 {
			if err := closeFilter(); err == nil || err == errNotRunning {
				return
			}
			select {
			case <-stopped:
				return
			case <-time.After(delay):
			}
		}
	}()
}
