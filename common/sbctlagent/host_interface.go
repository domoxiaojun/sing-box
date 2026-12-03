package sbctlagent

import (
	"io/fs"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var kernelInterfaceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)
var kernelBootID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type hostInterfaceSample struct {
	Name   string    `json:"name"`
	BootID string    `json:"boot_id"`
	Index  uint32    `json:"ifindex"`
	At     time.Time `json:"sampled_at"`
	RX     string    `json:"rx_bytes"`
	TX     string    `json:"tx_bytes"`
}

func observedHostInterface(name string) *hostInterfaceSample {
	if name == "" || runtime.GOOS != "linux" {
		return nil
	}
	return readHostInterface(os.DirFS("/"), name)
}

// sysfs names refer to the process network namespace. Nodes use host networking.
// Read ifindex on both sides of the counters so interface replacement cannot splice two devices.
func readHostInterface(files fs.FS, name string) *hostInterfaceSample {
	if !kernelInterfaceName.MatchString(name) {
		return nil
	}
	base := "sys/class/net/" + name + "/"
	read := func(path string) string {
		raw, err := fs.ReadFile(files, path)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(raw))
	}
	boot := read("proc/sys/kernel/random/boot_id")
	index := read(base + "ifindex")
	idx, err := strconv.ParseUint(index, 10, 32)
	if !kernelBootID.MatchString(boot) || err != nil || idx == 0 {
		return nil
	}
	rx, errRX := strconv.ParseUint(read(base+"statistics/rx_bytes"), 10, 64)
	tx, errTX := strconv.ParseUint(read(base+"statistics/tx_bytes"), 10, 64)
	if errRX != nil || errTX != nil || read(base+"ifindex") != index {
		return nil
	}
	return &hostInterfaceSample{Name: name, BootID: boot, Index: uint32(idx), At: time.Now().UTC(), RX: strconv.FormatUint(rx, 10), TX: strconv.FormatUint(tx, 10)}
}
