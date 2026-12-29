//go:build windows

package main

import "net"

func enableMulticastLoop(c *net.UDPConn) {}
