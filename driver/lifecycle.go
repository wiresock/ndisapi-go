//go:build windows

package driver

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"golang.org/x/sys/windows"

	A "github.com/wiresock/ndisapi-go"
	N "github.com/wiresock/ndisapi-go/netlib"
)

var (
	errNotStopped     = errors.New("filter is not stopped")
	errNotRunning     = errors.New("filter is not running")
	errInvalidAdapter = errors.New("adapter index is out of range")
	errNoAdapters     = errors.New("no network adapters to filter")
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

// newNetworkInterfaces wraps every listed adapter. All of them share packetEvent unless it is nil.
func newNetworkInterfaces(api *A.NdisApi, adapters *A.TcpAdapterList, packetEvent *windows.Handle) []*N.NetworkAdapter {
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

// startWatcher closes a running filter when the context given to its constructor is done. Otherwise
// the adapter would stay in tunnel mode with nobody reading its packets, which blocks its traffic.
// The run context is a child of parent and also ends when the filter is closed normally.
func startWatcher(parent, run context.Context, closeFilter func() error) {
	go func() {
		<-run.Done()
		if parent.Err() != nil {
			_ = closeFilter()
		}
	}()
}
