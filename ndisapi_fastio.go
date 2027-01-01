//go:build windows

package ndisapi

import (
	"unsafe"
)

const UnsortedMaximumBlockNum = 16
const UnsortedMaximumPacketBlock = 512
const FastIOMaximumPacketBlock = 2048 * 3

// FastIOWriteUnion defines the union type for fast I/O write.
type FastIOWriteUnion struct {
	union uint32
}

// Split returns the split field of a union type containing respectively NumberOfPackets and WriteInProgressFlag.
func (h *FastIOWriteUnion) GetNumberOfPackets() uint16 {
	return uint16(h.union & 0xFFFF)
}

func (h *FastIOWriteUnion) GetWriteInProgressFlag() uint16 {
	return uint16((h.union >> 16) & 0xFFFF)
}

func (h *FastIOWriteUnion) SetNumberOfPackets(value uint16) {
	h.union = (h.union & 0xFFFF0000) | uint32(value)
}

func (h *FastIOWriteUnion) SetWriteInProgressFlag(value uint16) {
	h.union = (h.union & 0x0000FFFF) | (uint32(value) << 16)
}

// Join combines the NumberOfPackets and WriteInProgressFlag into a single uint32 value.
func (h *FastIOWriteUnion) GetJoin() *uint32 {
	return &h.union
}

// SetJoin sets the FastIOWriteUnion fields from a single uint32 value.
func (h *FastIOWriteUnion) SetJoin(join uint32) {
	h.union = join
}

// FastIOSectionHeader defines the header for a fast I/O section.
type FastIOSectionHeader struct {
	FastIOWriteUnion   FastIOWriteUnion
	ReadInProgressFlag uint32
}

// FastIOSection represents a section containing intermediate buffers for fast I/O.
type InitializeFastIOSection struct {
	FastIOHeader  FastIOSectionHeader
	FastIOPackets [AnySize]IntermediateBuffer // Only the first packet; see PackedIntermediateBuffer for the rest
}

// FastIOSection gives access to all packets of a Fast I/O section. Only as many packets as fit in the
// memory registered with the driver may be accessed.
type FastIOSection struct {
	FastIOHeader  FastIOSectionHeader
	FastIOPackets [FastIOMaximumPacketBlock]PackedIntermediateBuffer
}

// PackedIntermediateBuffer is a packet as the driver stores it in a Fast I/O section. The native
// INTERMEDIATE_BUFFER is packed to 1566 bytes, while Go pads IntermediateBuffer to 1568, so arrays
// shared with the driver cannot be declared as []IntermediateBuffer.
type PackedIntermediateBuffer [IntermediateBufferSize]byte

// IntermediateBufferSize is the size of the native packed INTERMEDIATE_BUFFER structure.
const IntermediateBufferSize = unsafe.Offsetof(IntermediateBuffer{}.Buffer) + MAX_ETHER_FRAME

// CopyTo copies the packet to a regular IntermediateBuffer. Both share the same field offsets.
func (p *PackedIntermediateBuffer) CopyTo(buffer *IntermediateBuffer) {
	copy((*PackedIntermediateBuffer)(unsafe.Pointer(buffer))[:], p[:])
}

// InitializeFastIOParams defines parameters for initializing a fast I/O section.
type InitializeFastIOParams struct {
	Header   *InitializeFastIOSection
	DataSize uint32
}

// unsortedReadSendRequest is the internal ABI struct sent to the driver for
// unsorted read/send operations. Its binary layout must match the driver's
// UNSORTED_READ_SEND_REQUEST structure
// (see https://github.com/wiresock/ndisapi/blob/master/include/Common.h):
//
//	typedef struct _UNSORTED_READ_SEND_REQUEST {
//	    PINTERMEDIATE_BUFFER* packets;
//	    DWORD                 packets_num;
//	} UNSORTED_READ_SEND_REQUEST;
type unsortedReadSendRequest struct {
	Packets    **IntermediateBuffer
	PacketsNum uint32
}

// unsortedReadSendRequestSize is the size of the native packed structure. unsafe.Sizeof cannot be
// used because Go adds trailing padding on 64-bit targets.
const unsortedReadSendRequestSize = uint32(unsafe.Offsetof(unsortedReadSendRequest{}.PacketsNum) + 4)

// initializeFastIOParamsSize is the size of the native packed structure, as above.
const initializeFastIOParamsSize = uint32(unsafe.Offsetof(InitializeFastIOParams{}.DataSize) + 4)

// InitializeFastIo initializes the Fast I/O shared memory section.
//
// All sections must be registered through the same NdisApi instance, and their memory must stay valid
// until that instance is closed: the driver keeps writing to it and there is no request to unregister
// it. Do not use memory managed by the Go garbage collector. Not available to 32-bit processes on
// 64-bit Windows.
func (a *NdisApi) InitializeFastIo(fastIo *InitializeFastIOSection, size uint32) bool {
	if size < uint32(unsafe.Sizeof(InitializeFastIOSection{})) {
		return false
	}

	params := InitializeFastIOParams{Header: fastIo, DataSize: size}

	err := a.DeviceIoControl(
		IOCTL_NDISRD_INITIALIZE_FAST_IO,
		unsafe.Pointer(&params),
		initializeFastIOParamsSize,
		nil,
		0,
		nil,
		nil,
	)

	return err == nil
}

// AddSecondaryFastIo adds a secondary Fast I/O shared memory section. See InitializeFastIo for the
// requirements on the memory.
func (a *NdisApi) AddSecondaryFastIo(fastIo *InitializeFastIOSection, size uint32) bool {
	if size < uint32(unsafe.Sizeof(InitializeFastIOSection{})) {
		return false
	}

	params := InitializeFastIOParams{Header: fastIo, DataSize: size}

	err := a.DeviceIoControl(
		IOCTL_NDISRD_ADD_SECOND_FAST_IO_SECTION,
		unsafe.Pointer(&params),
		initializeFastIOParamsSize,
		nil,
		0,
		nil,
		nil,
	)

	return err == nil
}

// ReadPacketsUnsorted reads a bunch of packets from the driver packet queues without sorting by network adapter.
// It fetches the packets of all filtered adapters, including those that are filtered by somebody else. The adapter
// of each packet is stored in its HAdapterQLinkUnion.
//
// It returns true on success and stores the number of packets read in packetsSuccess.
func (a *NdisApi) ReadPacketsUnsorted(packets []*IntermediateBuffer, packetsNum uint32, packetsSuccess *uint32) bool {
	return a.unsortedRequest(IOCTL_NDISRD_READ_PACKETS_UNSORTED, packets, packetsNum, packetsSuccess)
}

// SendPacketsToAdaptersUnsorted sends a bunch of packets to the network adapters.
//
// A successful call may accept only part of the packets. packetSuccess receives how many were accepted,
// but not which ones: it must not be used as an offset to retry from.
func (a *NdisApi) SendPacketsToAdaptersUnsorted(packets []*IntermediateBuffer, packetsNum uint32, packetSuccess *uint32) bool {
	return a.unsortedRequest(IOCTL_NDISRD_SEND_PACKET_TO_ADAPTER_UNSORTED, packets, packetsNum, packetSuccess)
}

// SendPacketsToMstcpUnsorted indicates a bunch of packets to the MSTCP (and other upper layer network protocols).
//
// See SendPacketsToAdaptersUnsorted for the meaning of packetSuccess.
func (a *NdisApi) SendPacketsToMstcpUnsorted(packets []*IntermediateBuffer, packetsNum uint32, packetSuccess *uint32) bool {
	return a.unsortedRequest(IOCTL_NDISRD_SEND_PACKET_TO_MSTCP_UNSORTED, packets, packetsNum, packetSuccess)
}

// unsortedRequest issues one of the unsorted read/send requests.
func (a *NdisApi) unsortedRequest(controlCode uint32, packets []*IntermediateBuffer, packetsNum uint32, packetsSuccess *uint32) bool {
	*packetsSuccess = 0

	if packetsNum == 0 {
		return true
	}
	if uint64(len(packets)) < uint64(packetsNum) {
		return false
	}

	request := unsortedReadSendRequest{
		Packets:    &packets[0],
		PacketsNum: packetsNum,
	}

	err := a.DeviceIoControl(
		controlCode,
		unsafe.Pointer(&request),
		unsortedReadSendRequestSize,
		unsafe.Pointer(&request),
		unsortedReadSendRequestSize,
		nil,
		nil,
	)
	if err != nil {
		return false
	}

	// Clamp the driver-reported count to the requested size so callers
	// never see a value larger than the slice they passed in.
	if request.PacketsNum > packetsNum {
		request.PacketsNum = packetsNum
	}
	*packetsSuccess = request.PacketsNum

	return true
}
