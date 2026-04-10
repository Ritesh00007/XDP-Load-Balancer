package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpf xdp_lb ./bpf/xdp_lb.c -- -I/usr/include/bpf -I/usr/include/x86_64-linux-gnu

func main() {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("failed to remove memlock limit: %v", err)
	}

	ifaceName := "lo" // Using loopback for testing
	if len(os.Args) > 1 {
		ifaceName = os.Args[1]
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		log.Fatalf("failed to get interface %s: %v", ifaceName, err)
	}

	objs := xdp_lbObjects{}
	if err := loadXdp_lbObjects(&objs, nil); err != nil {
		log.Fatalf("failed to load objects: %v", err)
	}
	defer objs.Close()

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpLbProg,
		Interface: iface.Index,
	})
	if err != nil {
		log.Fatalf("failed to attach XDP program: %v", err)
	}
	defer l.Close()

	fmt.Printf("XDP Load Balancer attached to %s\n", ifaceName)

	// Add a sample backend
	backendIP := net.ParseIP("127.0.0.1").To4()
	backendPort := uint16(8080)

	be := xdp_lbBackend{
		Ip:   uint32(backendIP[0]) | uint32(backendIP[1])<<8 | uint32(backendIP[2])<<16 | uint32(backendIP[3])<<24,
		Port: backendPort,
	}

	var zero uint32 = 0
	if err := objs.Backends.Update(zero, be, ebpf.UpdateAny); err != nil {
		log.Fatalf("failed to update backends map: %v", err)
	}

	var one uint32 = 1
	if err := objs.BackendCount.Update(zero, one, ebpf.UpdateAny); err != nil {
		log.Fatalf("failed to update backend_count map: %v", err)
	}

	fmt.Println("Backend added: 127.0.0.1:8080")
	fmt.Println("Press Ctrl+C to exit and detach.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	fmt.Println("Detaching XDP program...")
}
