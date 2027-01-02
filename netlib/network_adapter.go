//go:build windows

package netlib

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows"

	A "github.com/wiresock/ndisapi-go/v2"
)

type NdisWanType int
type MacAddress [6]byte

const (
	NdisWanNone NdisWanType = iota
	NdisWanIP
	NdisWanIPv6
	NdisWanBH
)

type NetworkAdapter struct {
	API          *A.NdisApi
	HardwareAddr MacAddress
	InternalName string
	FriendlyName string
	Medium       uint32
	MTU          uint16
	CurrentMode  A.AdapterMode
	NdisWanType  NdisWanType

	packetEvent *A.SafeEvent
	ownsEvent   bool // the event was created by NewNetworkAdapter
}

// NewNetworkAdapter constructs a NetworkAdapter instance using the provided parameters. If packetEventHandle is nil,
// it creates a packet event, which has to be released with CloseEvent. Otherwise the event belongs to the caller. A
// zero handle means that the adapter has no event.
func NewNetworkAdapter(api *A.NdisApi, adapterHandle A.Handle, macAddr MacAddress, internalName, friendlyName string, medium uint32, mtu uint16, packetEventHandle *windows.Handle) (*NetworkAdapter, error) {
	// The name may come as is from the NUL-padded TcpAdapterList.
	internalName = strings.TrimRight(internalName, "\x00")

	adapter := &NetworkAdapter{
		API:          api,
		HardwareAddr: macAddr,
		InternalName: internalName,
		FriendlyName: friendlyName,
		Medium:       medium,
		MTU:          mtu,
		CurrentMode: A.AdapterMode{
			AdapterHandle: adapterHandle,
			Flags:         0,
		},
	}

	if packetEventHandle == nil {
		eventHandle, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			return nil, fmt.Errorf("error creating event for adapter: %s", err.Error())
		}
		adapter.packetEvent, adapter.ownsEvent = A.NewSafeEvent(eventHandle), true
	} else {
		adapter.packetEvent = A.NewSafeEvent(*packetEventHandle)
	}

	// Initialize NDISWAN type
	if api.IsNdiswanIP(internalName) {
		adapter.NdisWanType = NdisWanIP
	} else if api.IsNdiswanIPv6(internalName) {
		adapter.NdisWanType = NdisWanIPv6
	} else if api.IsNdiswanBh(internalName) {
		adapter.NdisWanType = NdisWanBH
	} else {
		adapter.NdisWanType = NdisWanNone
	}

	return adapter, nil
}

// WithoutEvent returns a copy for information. It has no packet event, and changing it does not affect the original.
func (na *NetworkAdapter) WithoutEvent() *NetworkAdapter {
	result := *na
	result.packetEvent, result.ownsEvent = A.NewSafeEvent(0), false
	return &result
}

// CloseEvent releases the packet event if NewNetworkAdapter has created it. It does not change anything in the
// driver, so call Close before if the adapter is filtered. The event must not be in use.
func (na *NetworkAdapter) CloseEvent() error {
	if !na.ownsEvent {
		return nil
	}
	return na.packetEvent.Close()
}

// WaitEvent waits for the network interface event to be signaled.
func (na *NetworkAdapter) WaitEvent(timeout uint32) (uint32, error) {
	if na.packetEvent == nil {
		return 0, fmt.Errorf("event is not initialized")
	}
	return na.packetEvent.Wait(timeout)
}

// SignalEvent signals the packet event.
func (na *NetworkAdapter) SignalEvent() error {
	return na.packetEvent.Signal()
}

// ResetEvent resets the packet event.
func (na *NetworkAdapter) ResetEvent() error {
	return na.packetEvent.Reset()
}

// SetPacketEvent submits the packet event into the driver.
func (na *NetworkAdapter) SetPacketEvent() error {
	if !na.packetEvent.IsValid() {
		return errors.New("the adapter has no packet event") // the driver would remove the one that is set
	}
	return na.API.SetPacketEvent(na.CurrentMode.AdapterHandle, *na.packetEvent.Get())
}

// ResetPacketEvent removes the packet event from the driver.
func (na *NetworkAdapter) ResetPacketEvent() error {
	return na.API.SetPacketEvent(na.CurrentMode.AdapterHandle, 0)
}

// Close stops filtering the network interface and restores its original state. If the driver refuses to reset
// the mode, the packet event stays set, so that the packets of the interface can still be read.
func (na *NetworkAdapter) Close() error {
	_ = na.SignalEvent()

	if err := na.SetMode(0); err != nil {
		return fmt.Errorf("failed to reset the adapter mode: %v", err)
	}
	_ = na.API.FlushAdapterPacketQueue(na.CurrentMode.AdapterHandle)
	if err := na.ResetPacketEvent(); err != nil {
		return fmt.Errorf("failed to reset the packet event: %v", err)
	}
	return nil
}

// SetMode sets the filtering mode for the network interface.
func (na *NetworkAdapter) SetMode(flags uint32) error {
	mode := A.AdapterMode{AdapterHandle: na.CurrentMode.AdapterHandle, Flags: flags}
	if err := na.API.SetAdapterMode(&mode); err != nil {
		return err
	}
	na.CurrentMode.Flags = flags
	return nil
}

// GetMode returns the current adapter mode.
func (na *NetworkAdapter) GetMode() A.AdapterMode {
	adapterMode := &A.AdapterMode{AdapterHandle: na.CurrentMode.AdapterHandle}
	err := na.API.GetAdapterMode(adapterMode)
	if err != nil {
		fmt.Println(err)
	}

	return *adapterMode
}

// GetAdapter returns the network interface handle value.
func (na *NetworkAdapter) GetAdapter() A.Handle {
	return na.CurrentMode.AdapterHandle
}
