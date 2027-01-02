# NDISAPI-Go

A Go library providing a comprehensive user-mode interface to the Windows Packet Filter driver for high-performance network packet interception and manipulation at the NDIS level.

## Overview

**NDISAPI-Go** is a Go implementation of the NDISAPI library, designed to interact seamlessly with the Windows Packet Filter driver. It offers Go developers a straightforward, safe, and efficient interface for filtering (inspecting and modifying) raw network packets at the NDIS (Network Driver Interface Specification) level of the Windows network stack. This library ensures minimal impact on network performance while providing powerful capabilities for building network applications such as firewalls, packet analyzers, VPNs, and more.

## Features

- **Seamless Integration**: Direct interaction with the Windows Packet Filter driver through a user-mode interface.
- **Packet Interception**: Capture inbound and outbound network packets at the data-link layer.
- **Packet Modification**: Inspect and modify network packets on the fly.
- **Packet Injection**: Inject custom packets into the network stack.
- **Multi-Adapter Support**: Interact with multiple network interfaces simultaneously.
- **High Performance**: Designed for minimal overhead, ensuring efficient network processing.
- **Concurrency**: `NdisApi` can send requests from several goroutines, and a packet filter can be started and closed from any of them. `StaticFilters` has no lock, so only use it from one goroutine at a time.

## Requirements

- **Operating System**: Windows 10 or later (64-bit).
  - Windows 7, 8 or 8.1 are not officially supported but should work on 64bit.
- **Go Version**: Go 1.18 or later
- **Windows Packet Filter Driver**: The driver must be installed on the system. This version of the library matches driver version 3.8.4.
  - Static filters require driver version 3.7.1 or later, because the driver structure that describes them has changed in that version. `driver.NewStaticFilters` returns an error for older drivers.
- **Permissions**: Administrator privileges are required to interact with network drivers and interfaces.

## Installation

1. **Install the Windows Packet Filter Driver**

   Download and install the Windows Packet Filter driver from the official website:

   - [Windows Packet Filter Driver](https://www.ntkernel.com/windows-packet-filter/)

2. **Install the NDISAPI-Go Package**

   Use `go get` to install the package:

   ```sh
   go get github.com/wiresock/ndisapi-go/v2
   ```

### Upgrading from v1

Add `/v2` to the import paths, for example `github.com/wiresock/ndisapi-go/v2/driver`. Code that uses v1 is not affected until then. These changes may need an edit:

- Static filters need driver version 3.7.1 or later, and `driver.NewStaticFilters` returns an error for older ones.
- `GetIntermediateBufferPoolSize` returns `(uint32, error)`.
- `NetworkAdapter.Close` and the `FilterNetworkAdapter`, `UnfilterNetworkAdapter` and `UpdateAdaptersFilterState` methods of the multi-interface filter return an error.
- A packet filter keeps running if its `Close` fails to restore the adapter.
- `AddFilterFront`, `AddFilterBack`, `InsertFilter` and `RemoveFilter` of `driver.StaticFilters` return an error instead of a `bool`. `StaticFilters.Close` and `RemoveFiltersIf` return an error as well.
- `ReadPacket` and `ReadPackets` return an error instead of a `bool`, which was `true` on failure. The error is `nil` if packets were read.
- `UniqueFilterID` and `ProcessID` are new in `driver.Filter`. `UniqueFilterID` must be unique among all filters in the driver, and its highest bit must not be set.
- A `driver.Filter` that only sets the protocol applies to both IPv4 and IPv6.
- `StaticFilters.LoadTable` returns an empty table instead of an error if the driver has no filters.
- The adapter indexes given to `StartFilter` of the multi-interface filter only apply until `Close`. They are added to the adapters set with `FilterNetworkAdapter`, and are no longer ignored if there are any.
- `NdisApiInterface` has the new method `DeleteStaticFilterById`, `RASLinkInfo` addresses are arrays, and the packets of `FastIOSection` have a new type.
- `NetworkAdapter.InternalName` has no NUL padding.
- The `UnsortedReadSendRequest` type is no longer exported. Use the methods that send and read unsorted packets.

## Usage
```go
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/wiresock/ndisapi-go/v2"
	"github.com/wiresock/ndisapi-go/v2/driver"
)

func main() {
	api, err := ndisapi.NewNdisApi()
	if err != nil {
		log.Panic(fmt.Errorf("failed to create NDIS API instance: %v", err))
	}
	defer api.Close()
	if !api.IsDriverLoaded() {
		log.Fatalf("windows packet filter driver is not installed")
	}
	adapters, err := api.GetTcpipBoundAdaptersInfo()
	if err != nil {
		log.Panic(err)
	}

	// New instance of static filters
	staticFilter, err := driver.NewStaticFilters(api, true, true)
	if err != nil {
		log.Panic(fmt.Errorf("failed to get static filter: %v", err))
	}
	// Remove the filters added below. Close would also remove those of other applications.
	defer staticFilter.RemoveFiltersIf(func(*driver.Filter) bool { return true })

	ctx := context.Background()
	filter, err := driver.NewQueuedMultiInterfacePacketFilter(
		ctx,
		api,
		adapters,
		func(handle ndisapi.Handle, buffer *ndisapi.IntermediateBuffer) (ndisapi.FilterAction, *ndisapi.Handle) {
			// Modify incoming packets here

			return ndisapi.FilterActionPass, nil
		},
		func(handle ndisapi.Handle, buffer *ndisapi.IntermediateBuffer) (ndisapi.FilterAction, *ndisapi.Handle) {
			// Modify outgoing packets here

			return ndisapi.FilterActionPass, nil
		})
	if err != nil {
		log.Panic(fmt.Errorf("failed to create queued_packet_filter: %v", err))
	}

	// Let incoming packets from this address pass without calling the function above
	if err := staticFilter.AddFilterBack(&driver.Filter{
		AdapterHandle: ndisapi.Handle{}, // empty handle applies to all adapters
		Action:        ndisapi.FilterActionPass,
		SourceAddress: net.IPNet{IP: net.ParseIP("192.168.1.100"), Mask: net.CIDRMask(32, 32)},
	}); err != nil {
		log.Panic(fmt.Errorf("failed to add static filter: %v", err))
	}

	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM)

	fmt.Printf("\n\nPacket filtering is started...\nPress Ctrl+C to stop.\n\n")
	if err := filter.StartFilter(); err != nil {
		log.Panic(err)
	}
	defer filter.Close()
	<-osSignals
}
```

### Static filter actions and observation copies

`FilterActionPassRedirect` and `FilterActionDropRedirect` static filters pass or drop the original packet in the driver, and deliver a copy of it to the application. This applies in every adapter mode, including the tunnel mode used by the packet filters of this library. Return `FilterActionDrop` from the packet callback for such copies, otherwise the copy is put back into the network flow. `IntermediateBuffer.FilterID` identifies the static filter that matched the packet.

### Working with the static filter list

- Conditions that are not set in a `driver.Filter` match any packet, so a filter that only sets the protocol applies to both IPv4 and IPv6. The driver stores it as two entries. Set an address such as `0.0.0.0/0` or `::/0` to select one IP version.
- The driver removes a filter with a `ProcessID` when that process exits. Call `StaticFilters.Sync` to drop such filters from the Go list. Adding, inserting and removing other filters works without it.
- `LoadTable` followed by `StoreTable` keeps all conditions, including those that a `driver.Filter` cannot express, such as address ranges, TCP flags and ICMP types.
- Filters are removed by their unique ID, which this library gives to every filter it stores. `RemoveFilter` fails for loaded filters of other applications that have no ID. Call `StoreTable` first to store them with one.
- A `UniqueFilterID` must be unique among all filters in the driver, including those of other applications. Adding a filter with an ID that is in use fails. An application can remove its filters with `RemoveFilterById` after a restart, before it adds them again. This returns `driver.ErrFilterNotFound` if the driver has no such filter.
- If another application adds a filter with the same ID later, `RemoveFilter` and `RemoveFilterById` fail, because the driver would remove both filters. To remove yours, call `LoadTable` and `StoreTable`, which gives every filter an ID of its own, find your filter in `Filters` by its conditions, and pass its position to `RemoveFilter`. Do not use `RemoveFilterById` in this case, because the other filter may be the one that has kept the ID.
- Before a filter is removed, its conditions are compared with what the driver has under its ID. The driver cannot do both in one step, so a filter that another application adds with the same ID at this very moment may be removed instead.

### Closing a packet filter

Call `Close` on a packet filter before closing the `NdisApi` instance, so that the adapter returns to its normal mode. If the instance was closed first, the traffic of the adapter is blocked until the filter is closed as well. The filter also closes itself when the context given to its constructor is canceled.

An adapter in the tunnel mode blocks its traffic if nobody reads its packets. So if the driver refuses to reset the mode, `Close` returns an error and the filter keeps running. The error may also come from a later step, when the adapter is not filtered any more, so a running filter does not prove that the adapter is filtered then. Call `Close` again to retry, but only while `GetFilterState` returns `FilterStateRunning`. `Close` also returns an error for a filter that has already stopped, for example because its context was canceled, and calling it again does not change that. If the adapter was removed, there is nothing to reset, and `Close` only stops the filter.

Use only one packet filter for an adapter at a time, also across applications. The driver has a single mode and packet event for each adapter, so a second filter would replace those of the first one.

Do not run `QueuedMultiInterfacePacketFilter` together with any other packet filter, even if they use different adapters and even if the other one belongs to another application. It reads with `ReadPacketsUnsorted`, which fetches the packets of all filtered adapters. Its callbacks would also get packets of the other filter's adapters, and the other filter would not see these packets. To filter several adapters, use a single multi-interface filter for all of them.

[ProxiFyre](https://github.com/wiresock/proxifyre) reads in the same way. It also sets every adapter that it does not filter back to the normal mode when it starts or stops and when the adapters change. So do not run any packet filter of this package while ProxiFyre is running.

## Documentation

Detailed documentation is available at [pkg.go.dev/github.com/wiresock/ndisapi-go/v2](https://pkg.go.dev/github.com/wiresock/ndisapi-go/v2).

## Examples

Additional examples are available in the `examples` directory:

- **Packet Sniffer**: Capture and display network packets in real-time.
- **Firewall**: Implement packet filtering based on custom rules.
- **Packet Modifier**: Intercept and modify packets before forwarding.
- **Packet Generator**: Create and inject custom packets into the network.

You can find these examples in the [examples](https://github.com/wiresock/ndisapi-go/tree/main/examples) directory of the repository.

## Contributing

Contributions are welcome! Please follow these steps:

1. **Fork the Repository**: Click on the 'Fork' button on the repository page.
2. **Create a Branch**: Create a new branch for your feature or bugfix.
3. **Commit Changes**: Make your changes and commit them with descriptive messages.
4. **Push to Branch**: Push your changes to your forked repository.
5. **Create Pull Request**: Open a pull request to the main repository.

Please ensure that your code adheres to the project's coding standards and includes appropriate tests.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

---

## Acknowledgments

- **Main Contributor and Maintainer**: [amir.devman@gmail.com](mailto:amir.devman@gmail.com). Thank you for your significant contributions to this project. Contact details will be updated later.
- **Windows Packet Filter Driver**: This project relies on the Windows Packet Filter driver developed by [NT Kernel Resources](https://www.ntkernel.com/). Special thanks for providing a powerful tool for network packet filtering.

## Support

If you encounter any issues or have questions, please open an issue on GitHub.

## Disclaimer

Use this library responsibly and ensure compliance with all applicable laws and regulations regarding network traffic interception and modification.
