//go:build windows

package netlib

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"syscall"

	A "github.com/wiresock/ndisapi-go/v2"
)

// ErrAdapterNotListed means that the best interface of Windows is not in the given adapter list. The list of the
// driver may be incomplete for a moment after a network change.
var ErrAdapterNotListed = errors.New("the best network interface is not in the adapter list")

type NetworkAdapterInfo struct {
	*net.Interface

	AdapterIndex  int
	AdapterHandle A.Handle
	AdapterMedium uint32
}

// GetNetworkAdapterInfo retrieves the combined network adapter information.
func GetNetworkAdapterInfo(api *A.NdisApi) ([]*NetworkAdapterInfo, *A.TcpAdapterList, error) {
	// Get TCPIP-bound adapters information
	tcpAdapters, err := api.GetTcpipBoundAdaptersInfo()
	if err != nil {
		return nil, nil, err
	}

	var adapterInfo []*NetworkAdapterInfo
	for i := 0; i < int(tcpAdapters.AdapterCount); i++ {
		adapterName := api.ConvertWindows2000AdapterName(string(tcpAdapters.AdapterNameList[i][:]))

		iface, _ := net.InterfaceByName(adapterName)
		if iface == nil {
			continue
		}

		// Skip down interfaces
		if iface.Flags&net.FlagUp == 0 {
			continue
		}

		// Skip loopback interfaces
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		// Check if the interface has an IP address
		_, err = iface.Addrs()
		if err != nil {
			continue
		}

		adapterInfo = append(adapterInfo, &NetworkAdapterInfo{
			Interface: iface,

			AdapterIndex:  i,
			AdapterHandle: tcpAdapters.AdapterHandle[i],
			AdapterMedium: tcpAdapters.AdapterMediumList[i],
		})
	}

	// sort by default net.Interfaces order
	// usually it's sorted the best interfaces at top
	sort.Slice(adapterInfo, func(i, j int) bool {
		return adapterInfo[i].Index < adapterInfo[j].Index
	})

	return adapterInfo, tcpAdapters, nil
}

// GetBestInterface determines the best network interface for a given IP address.
// It uses a list of network adapter information to find the matching adapter. The error is ErrAdapterNotListed (see
// errors.Is) if there is a route, but the list does not have its interface.
func GetBestInterface(adapters []*NetworkAdapterInfo, ipStr string) (*NetworkAdapterInfo, error) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP address: %s", ipStr)
	}

	sockAddr, err := getAddrFromIPPort(ip, 0)
	if err != nil {
		return nil, err
	}

	var bestIfIndex uint32
	err = getBestInterfaceEx(sockAddr, &bestIfIndex)
	if err != nil {
		return nil, err
	}

	for _, adapterInfo := range adapters {
		if adapterInfo.Index == int(bestIfIndex) {
			return adapterInfo, nil
		}
	}

	return nil, fmt.Errorf("%w: interface %d", ErrAdapterNotListed, bestIfIndex)
}

// getAddrFromIPPort builds a sockaddr_in or sockaddr_in6 structure.
func getAddrFromIPPort(ip net.IP, port int) ([]byte, error) {
	if port < 0 || port > 0xFFFF {
		return nil, fmt.Errorf("port out of range (0-65535)")
	}

	data := make([]byte, 64)
	binary.BigEndian.PutUint16(data[2:], uint16(port))

	if v4 := ip.To4(); v4 != nil {
		// family (2), port (2), address (4)
		binary.LittleEndian.PutUint16(data, syscall.AF_INET)
		copy(data[4:], v4)
	} else if v6 := ip.To16(); v6 != nil {
		// family (2), port (2), flow info (4), address (16), scope (4)
		binary.LittleEndian.PutUint16(data, syscall.AF_INET6)
		copy(data[8:], v6)
	} else {
		return nil, fmt.Errorf("invalid IP")
	}

	return data, nil
}
