package main

import (
	"crypto/rand"
	"io"
	"net"
)

func randReader() io.Reader { return rand.Reader }

func dialUDP(addr string) (string, error) {
	c, err := net.Dial("udp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return "", nil
	}
	return ua.IP.String(), nil
}
