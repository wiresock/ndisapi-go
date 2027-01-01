//go:build windows

package ndisapi

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const MaximumBlockNum = 10
const MaximumPacketBlock = 510

// EthernetPacket is a container for IntermediateBuffer pointer
// This structure can be extended in the future versions
type EthernetPacket struct {
	Buffer *IntermediateBuffer
}

// EtherRequest used for passing the "read packet" request to driver
type EtherRequest struct {
	AdapterHandle  Handle
	EthernetPacket EthernetPacket
}

// EtherMultiRequest used for passing the "read packet" request to driver
type EtherMultiRequest struct {
	AdapterHandle   Handle
	PacketsNumber   uint32
	PacketsSuccess  uint32
	EthernetPackets [MaximumPacketBlock]EthernetPacket
}

// multiRequestSize returns the number of bytes the driver expects for a multi-packet request: the
// header followed by exactly PacketsNumber packet pointers. The native ETH_M_REQUEST declares a
// one-element array, whereas EtherMultiRequest already holds MaximumPacketBlock pointers, so its
// size cannot be used as the base.
func multiRequestSize(packet *EtherMultiRequest) (uint32, error) {
	if packet == nil || packet.PacketsNumber == 0 || packet.PacketsNumber > MaximumPacketBlock {
		return 0, windows.ERROR_INVALID_PARAMETER
	}

	return uint32(unsafe.Offsetof(packet.EthernetPackets)) +
		packet.PacketsNumber*uint32(unsafe.Sizeof(EthernetPacket{})), nil
}

// SendPacketToMstcp sends a packet to the MSTCP.
func (a *NdisApi) SendPacketToMstcp(packet *EtherRequest) error {
	return a.DeviceIoControl(
		IOCTL_NDISRD_SEND_PACKET_TO_MSTCP,
		unsafe.Pointer(packet),
		uint32(unsafe.Sizeof(EtherRequest{})),
		nil,
		0,
		nil,
		nil,
	)
}

// SendPacketToAdapter sends a packet to the network adapter.
func (a *NdisApi) SendPacketToAdapter(packet *EtherRequest) error {
	return a.DeviceIoControl(
		IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER,
		unsafe.Pointer(packet),
		uint32(unsafe.Sizeof(EtherRequest{})),
		nil,
		0,
		nil,
		nil,
	)
}

// ReadPacket reads a packet from the Windows Packet Filter driver.
//
// Note that the result is inverted compared to the native API and to ReadPacketsUnsorted: it is
// false when a packet was read, and true when the request failed or no packet was available.
func (a *NdisApi) ReadPacket(packet *EtherRequest) bool {
	size := uint32(unsafe.Sizeof(EtherRequest{}))
	err := a.DeviceIoControl(
		IOCTL_NDISRD_READ_PACKET,
		unsafe.Pointer(packet),
		size,
		unsafe.Pointer(packet),
		size,
		nil,
		nil,
	)

	return err != nil
}

// SendPacketsToMstcp sends multiple packets to the Microsoft TCP/IP stack.
func (a *NdisApi) SendPacketsToMstcp(packet *EtherMultiRequest) error {
	size, err := multiRequestSize(packet)
	if err != nil {
		return err
	}

	return a.DeviceIoControl(
		IOCTL_NDISRD_SEND_PACKETS_TO_MSTCP,
		unsafe.Pointer(packet),
		size,
		nil,
		0,
		nil,
		nil,
	)
}

// SendPacketsToAdapter sends multiple packets to the network adapter.
func (a *NdisApi) SendPacketsToAdapter(packet *EtherMultiRequest) error {
	size, err := multiRequestSize(packet)
	if err != nil {
		return err
	}

	return a.DeviceIoControl(
		IOCTL_NDISRD_SEND_PACKETS_TO_ADAPTER,
		unsafe.Pointer(packet),
		size,
		nil,
		0,
		nil,
		nil,
	)
}

// ReadPackets reads up to PacketsNumber packets from the network adapter and stores the number of
// packets read in PacketsSuccess.
//
// Note that the result is inverted compared to the native API and to ReadPacketsUnsorted: it is
// false when packets were read, and true when the request failed or no packet was available.
func (a *NdisApi) ReadPackets(packet *EtherMultiRequest) bool {
	size, err := multiRequestSize(packet)
	if err != nil {
		return true
	}

	packet.PacketsSuccess = 0
	err = a.DeviceIoControl(
		IOCTL_NDISRD_READ_PACKETS,
		unsafe.Pointer(packet),
		size,
		unsafe.Pointer(packet),
		size,
		nil,
		nil,
	)

	if err != nil || packet.PacketsSuccess > packet.PacketsNumber {
		packet.PacketsSuccess = 0
		return true
	}

	return false
}
