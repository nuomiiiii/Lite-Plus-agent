//go:build windows

package monitoring

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetTcpTable  = iphlpapi.NewProc("GetTcpTable")
	procGetUdpTable  = iphlpapi.NewProc("GetUdpTable")
	procGetTcp6Table = iphlpapi.NewProc("GetTcp6Table")
	procGetUdp6Table = iphlpapi.NewProc("GetUdp6Table")
)

const (
	errorInsufficientBuffer = 122
	errorNoData             = 232
	maxIPHelperTableBytes   = 64 << 20
)

func platformConnectionsCount() (tcpCount, udpCount int, err error) {
	tcp4, err := countIPHelperTable(procGetTcpTable)
	if err != nil {
		return gopsutilConnectionsCount()
	}
	udp4, err := countIPHelperTable(procGetUdpTable)
	if err != nil {
		return gopsutilConnectionsCount()
	}
	tcp6, tcp6Err := countIPHelperTable(procGetTcp6Table)
	udp6, udp6Err := countIPHelperTable(procGetUdp6Table)
	if tcp6Err != nil || udp6Err != nil {
		if fallbackTCP, fallbackUDP, fbErr := gopsutilConnectionsCount(); fbErr == nil {
			return fallbackTCP, fallbackUDP, nil
		}
	}
	return tcp4 + tcp6, udp4 + udp6, nil
}

func countIPHelperTable(proc *windows.LazyProc) (int, error) {
	if err := proc.Find(); err != nil {
		return 0, err
	}
	var size uint32
	for attempt := 0; attempt < 3; attempt++ {
		if size == 0 {
			r1, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0)
			if r1 == 0 || r1 == errorNoData {
				return 0, nil
			}
			if r1 != errorInsufficientBuffer {
				return 0, syscall.Errno(r1)
			}
			if size < 4 {
				return 0, nil
			}
		}
		// Add 25% headroom so newly opened sockets between sizing and fetch
		// rarely trigger ERROR_INSUFFICIENT_BUFFER.
		alloc := uint64(size) + uint64(size)/4 + 1024
		if alloc > maxIPHelperTableBytes {
			alloc = maxIPHelperTableBytes
		}
		allocSize := uint32(alloc)
		buf := make([]byte, allocSize)
		r1, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&allocSize)), 0)
		if r1 == errorInsufficientBuffer {
			size = allocSize
			continue
		}
		if r1 == errorNoData {
			return 0, nil
		}
		if r1 != 0 {
			return 0, syscall.Errno(r1)
		}
		if allocSize < 4 {
			return 0, nil
		}
		return int(binary.LittleEndian.Uint32(buf[:4])), nil
	}
	return 0, syscall.Errno(errorInsufficientBuffer)
}
