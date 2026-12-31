//go:build windows

// Package winio holds the single system call through which this module talks to the driver,
// so that tests in any package of the module can replace the driver with a fake.
package winio

import "golang.org/x/sys/windows"

// DeviceIoControl issues a control request to the driver. Only tests may replace it.
var DeviceIoControl = windows.DeviceIoControl
