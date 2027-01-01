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

	router, err := setupProxyRouter(api)
	if err != nil {
		log.Fatalf("Failed to setup proxy router: %v", err)
	}

	// wait for interruption
	{
		osSignals := make(chan os.Signal, 1)
		signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM)
		<-osSignals
		signal.Stop(osSignals) // the next one ends the program, even if the router cannot be closed
	}

	closeRouter(router)
	api.Close()
}

// closeRouter tries until it succeeds: if the program ends while the adapter is still filtered, nobody reads its
// packets any more, and its traffic is blocked.
func closeRouter(router *SocksLocalRouter) {
	for {
		err := router.Close()
		if err == nil {
			return
		}
		log.Printf("Failed to close the router, trying again: %v", err)
		time.Sleep(time.Second)
	}
}

func setupProxyRouter(api *A.NdisApi) (*SocksLocalRouter, error) {
	router, err := NewSocksLocalRouter(api, true)
	if err != nil {
		return nil, fmt.Errorf("Failed to create SOCKS5 Local Router instance: %v", err)
	}
	if err := configureAndStart(router); err != nil {
		closeRouter(router) // removes the static filters
		return nil, err
	}
	log.Println("SOCKS5 local router has been started.")

	return router, nil
}

func configureAndStart(router *SocksLocalRouter) error {
	// Load configuration from JSON file
	configFilePath := "config.json"
	configFile, err := os.Open(configFilePath)
	if err != nil {
		return fmt.Errorf("Failed to open config file: %v", err)
	}
	defer configFile.Close()

	var serviceSettings struct {
		Proxies []struct {
			AppNames []string `json:"appNames"`
			Endpoint string   `json:"endpoint"`
		} `json:"proxies"`
	}

	if err := json.NewDecoder(configFile).Decode(&serviceSettings); err != nil {
		return fmt.Errorf("Failed to decode config file: %v", err)
	}

	// Add SOCKS5 proxies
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
