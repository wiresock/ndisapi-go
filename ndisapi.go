//go:build windows

package ndisapi

import (
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/wiresock/ndisapi-go/v2/internal/winio"
)

const (
	DEVICE_NDISWANIP               = `\DEVICE\NDISWANIP`
	USER_NDISWANIP                 = `WAN Network Interface (IP)`
	DEVICE_NDISWANBH               = `\DEVICE\NDISWANBH`
	USER_NDISWANBH                 = `WAN Network Interface (BH)`
	DEVICE_NDISWANIPV6             = `\DEVICE\NDISWANIPV6`
	USER_NDISWANIPV6               = `WAN Network Interface (IPv6)`
	REGSTR_COMPONENTID_NDISWANIP   = `ms_ndiswanip`
	REGSTR_COMPONENTID_NDISWANIPV6 = `ms_ndiswanipv6`
	REGSTR_COMPONENTID_NDISWANBH   = `ms_ndiswanbh`
	REGSTR_VAL_CONNECTION          = `\Connection`
	REGSTR_VAL_NAME                = `Name`
	REGSTR_VAL_SERVICE_NAME        = `ServiceName`
	REGSTR_VAL_DRIVER_DESC         = `DriverDesc`
	REGSTR_VAL_TITLE               = `Title`

	REGSTR_NETWORK_CONTROL_KEY   = `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\`
	REGSTR_NETWORK_CARDS         = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkCards`
	REGSTR_MSTCP_CLASS_NET       = `SYSTEM\CurrentControlSet\Services\Class\Net\`
	REGSTR_NETWORK_CONTROL_CLASS = `SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}`

	OID_GEN_CURRENT_PACKET_FILTER = 0x0001010E
)

var _ NdisApiInterface = (*NdisApi)(nil)

// NdisApi represents the NDISAPI driver interface.
type NdisApi struct {
	overlapped     windows.Overlapped
	fileHandle     windows.Handle // accessed atomically, InvalidHandle once closed
	isDriverLoaded bool
	bytesReturned  uint32
}

// NewNdisApi initializes a new instance of NdisApi.
func NewNdisApi() (*NdisApi, error) {
	devicePath, err := windows.UTF16PtrFromString("\\\\.\\NDISRD")
	if err != nil {
		return nil, err
	}

	overlapped := windows.Overlapped{}

	isLoadSuccessfully := false

	fileHandle, err := windows.CreateFile(
		devicePath, // Device path
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}

	if fileHandle == windows.InvalidHandle {
		isLoadSuccessfully = false
	} else {
		overlapped.HEvent, err = windows.CreateEvent(nil, 0, 0, nil)
		if err == nil {
			isLoadSuccessfully = true
		}
	}

	ndisApi := &NdisApi{
		overlapped:     overlapped,
		fileHandle:     fileHandle,
		isDriverLoaded: isLoadSuccessfully,
	}

	return ndisApi, nil
}

// Close closes the NDISAPI driver handle and event handle. Calling it again is a no-op.
func (a *NdisApi) Close() {
	closed := windows.InvalidHandle // a constant would overflow
	if handle := windows.Handle(atomic.SwapUintptr((*uintptr)(&a.fileHandle), uintptr(closed))); handle != closed {
		windows.CloseHandle(handle)
	}

	if a.overlapped.HEvent != 0 {
		windows.CloseHandle(a.overlapped.HEvent)
		a.overlapped.HEvent = 0
	}
}

// IsDriverLoaded checks if the NDISAPI driver is loaded successfully.
func (a *NdisApi) IsDriverLoaded() bool {
	return a.isDriverLoaded
}

// GetBytesReturned retrieves the number of bytes returned by the last DeviceIoControl call.
// The value is shared by all users of the instance, so it is only meaningful when no other
// goroutine is issuing requests at the same time.
func (a *NdisApi) GetBytesReturned() uint32 {
	return atomic.LoadUint32(&a.bytesReturned)
}

// DeviceIoControl sends a control code directly to the NDISAPI driver. It returns windows.ERROR_INVALID_HANDLE
// after Close was called.
func (a *NdisApi) DeviceIoControl(service uint32, in unsafe.Pointer, sizeIn uint32, out unsafe.Pointer, sizeOut uint32, SizeRet *uint32, overlapped *windows.Overlapped) error {
	handle := windows.Handle(atomic.LoadUintptr((*uintptr)(&a.fileHandle)))
	if handle == windows.InvalidHandle {
		return windows.ERROR_INVALID_HANDLE
	}

	// Requests can be issued concurrently, so each call gets its own byte count.
	var returnedBytes uint32
	if SizeRet == nil {
		SizeRet = &returnedBytes
	}

	err := winio.DeviceIoControl(
		handle,
		service,
		(*byte)(in),
		sizeIn,
		(*byte)(out),
		sizeOut,
		SizeRet,
		overlapped)
	atomic.StoreUint32(&a.bytesReturned, *SizeRet)

	return err
}

// GetVersion retrieves the NDISAPI driver version.
func (a *NdisApi) GetVersion() (uint32, error) {
	var nDriverAPIVersion uint32 = 0xFFFFFFFF

	err := a.DeviceIoControl(
		IOCTL_NDISRD_GET_VERSION,
		unsafe.Pointer(&nDriverAPIVersion),
		uint32(unsafe.Sizeof(nDriverAPIVersion)),
		unsafe.Pointer(&nDriverAPIVersion),
		uint32(unsafe.Sizeof(nDriverAPIVersion)),
		nil,
		nil,
	)

	if err != nil {
		return nDriverAPIVersion, err
	}

	return nDriverAPIVersion, nil
}

// GetIntermediateBufferPoolSize retrieves the effective size of the Windows Packet Filter internal intermediate buffer pool.
func (a *NdisApi) GetIntermediateBufferPoolSize() (uint32, error) {
	var size uint32

	err := a.DeviceIoControl(
		IOCTL_NDISRD_QUERY_IB_POOL_SIZE,
		unsafe.Pointer(&size),
		uint32(unsafe.Sizeof(size)),
		unsafe.Pointer(&size),
		uint32(unsafe.Sizeof(size)),
		nil,
		nil,
	)
	if err != nil {
		return 0, err
	}

	return size, nil
}
