//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	A "github.com/wiresock/ndisapi-go/v2"
)

var (
	api    *A.NdisApi
	router *SocksLocalRouter
)

func main() {
	api, err := A.NewNdisApi()
	if err != nil {
		log.Println(fmt.Errorf("Failed to create NDIS API instance: %v", err))
		return
	}

	if !api.IsDriverLoaded() {
		log.Fatalln("windows packet filter driver is not installed")
	}

	// From here on, Ctrl+C must not end the program without closing the router.
	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM)

	router, err := setupProxyRouter(api)
	if err != nil {
		log.Fatalf("Failed to setup proxy router: %v", err)
	}

	// wait for interruption
	<-osSignals

	closeRouter(router)
	api.Close()
}

// closeRouter tries until it succeeds: if the program ends while the adapter is still filtered, nobody reads its
// packets any more, and its traffic is blocked. Ctrl+C ends the program anyway while this runs.
func closeRouter(router *SocksLocalRouter) {
	signal.Reset(os.Interrupt, syscall.SIGTERM)
	for {
		err := router.Close()
		if err == nil {
			return
		}
		log.Printf("Failed to close the router, trying again: %v", err)
		time.Sleep(time.Second)
	}
}

// settings is the content of config.json.
type settings struct {
	Proxies []struct {
		AppNames []string `json:"appNames"`
		Endpoint string   `json:"endpoint"`
	} `json:"proxies"`
}

// loadSettings reads and checks the configuration.
func loadSettings(path string) (*settings, error) {
	configFile, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("Failed to open config file: %v", err)
	}
	defer configFile.Close()

	var result settings
	if err := json.NewDecoder(configFile).Decode(&result); err != nil {
		return nil, fmt.Errorf("Failed to decode config file: %v", err)
	}
	for _, proxy := range result.Proxies {
		if _, _, _, err := parseProxy(proxy.Endpoint); err != nil {
			return nil, fmt.Errorf("Invalid endpoint %s in config file: %v", proxy.Endpoint, err)
		}
	}
	return &result, nil
}

func setupProxyRouter(api *A.NdisApi) (*SocksLocalRouter, error) {
	// A wrong configuration must be found before anything in the driver is changed.
	serviceSettings, err := loadSettings("config.json")
	if err != nil {
		return nil, err
	}

	router, err := NewSocksLocalRouter(api, true)
	if err != nil {
		return nil, fmt.Errorf("Failed to create SOCKS5 Local Router instance: %v", err)
	}
	if err := configureAndStart(router, serviceSettings); err != nil {
		closeRouter(router)
		return nil, err
	}
	log.Println("SOCKS5 local router has been started.")

	return router, nil
}

// configureAndStart adds the proxies to the router and starts it.
func configureAndStart(router *SocksLocalRouter, serviceSettings *settings) error {
	for _, appSettings := range serviceSettings.Proxies {
		proxyID, err := router.AddSocks5Proxy(&appSettings.Endpoint)
		if err != nil {
			return fmt.Errorf("Failed to add Socks5 proxy for endpoint %s: %v", appSettings.Endpoint, err)
		}

		for _, appName := range appSettings.AppNames {
			if err := router.AssociateProcessNameToProxy(appName, proxyID); err != nil {
				return fmt.Errorf("Failed to associate %s with proxy ID %d: %v", appName, proxyID, err)
			}
		}
	}

	if err := router.Start(); err != nil {
		return fmt.Errorf("Error starting filter: %s", err.Error())
	}

	return nil
}
