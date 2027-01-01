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
// It returns nil when a packet was read. The driver also fails the request if no packet is available.
func (a *NdisApi) ReadPacket(packet *EtherRequest) error {
	size := uint32(unsafe.Sizeof(EtherRequest{}))
	return a.DeviceIoControl(
		IOCTL_NDISRD_READ_PACKET,
		unsafe.Pointer(packet),
		size,
		unsafe.Pointer(packet),
		size,
		nil,
		nil,
	)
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
// It returns nil when packets were read. The driver also fails the request if no packet is available.
func (a *NdisApi) ReadPackets(packet *EtherMultiRequest) error {
	size, err := multiRequestSize(packet)
	if err != nil {
		return err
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

	if err == nil && packet.PacketsSuccess > packet.PacketsNumber {
		err = windows.ERROR_INVALID_DATA
	}
	if err != nil {
		packet.PacketsSuccess = 0
	}

	return err
}
