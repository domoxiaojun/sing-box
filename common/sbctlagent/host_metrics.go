package sbctlagent

import (
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type HostMetricsSample struct {
	SampledAt       string  `json:"sampled_at"`
	CPUPercent      float64 `json:"cpu_percent"`
	LoadAvg1        float64 `json:"load_avg_1"`
	MemUsedBytes    int64   `json:"mem_used_bytes"`
	MemTotalBytes   int64   `json:"mem_total_bytes"`
	MemPercent      float64 `json:"mem_percent"`
	DiskUsedBytes   int64   `json:"disk_used_bytes"`
	DiskTotalBytes  int64   `json:"disk_total_bytes"`
	DiskPercent     float64 `json:"disk_percent"`
	ProcessRSSBytes int64   `json:"process_rss_bytes"`
	OpenFDs         int     `json:"open_fds"`
	FDLimit         int     `json:"fd_limit"`
	Goroutines      int     `json:"goroutines"`
	UptimeSec       int64   `json:"uptime_sec"`
}

type hostMetricsSampler struct {
	diskPath  string
	startedAt time.Time

	mu        sync.Mutex
	hasCPU    bool
	prevTotal uint64
	prevIdle  uint64
}

func newHostMetricsSampler(diskPath string) *hostMetricsSampler {
	if strings.TrimSpace(diskPath) == "" {
		diskPath = "/"
	}
	return &hostMetricsSampler{
		diskPath:  diskPath,
		startedAt: time.Now(),
	}
}

func clampMetricPct(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return math.Round(v*10) / 10
}

func (m *hostMetricsSampler) Sample(waitForCPU bool) *HostMetricsSample {
	now := time.Now().UTC()
	sample := &HostMetricsSample{
		SampledAt:  now.Format(time.RFC3339),
		Goroutines: runtime.NumGoroutine(),
		UptimeSec:  int64(time.Since(m.startedAt).Seconds()),
	}

	if runtime.GOOS == "linux" {
		sample.CPUPercent = m.sampleLinuxCPU(waitForCPU)
		if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
			sample.LoadAvg1 = parseProcLoadavg(string(raw))
		}
		if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
			used, total, pct := parseProcMeminfo(string(raw))
			sample.MemUsedBytes = used
			sample.MemTotalBytes = total
			sample.MemPercent = pct
		}
		if raw, err := os.ReadFile("/proc/self/status"); err == nil {
			sample.ProcessRSSBytes = parseProcStatusRSS(string(raw))
		}
		if raw, err := os.ReadFile("/proc/uptime"); err == nil {
			if up := parseProcUptime(string(raw)); up > 0 {
				sample.UptimeSec = up
			}
		}
		if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
			sample.OpenFDs = len(entries)
		}
	} else {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		sample.ProcessRSSBytes = int64(ms.Sys)
		if entries, err := os.ReadDir("/dev/fd"); err == nil {
			sample.OpenFDs = len(entries)
		}
	}

	if total, used, pct, ok := sampleDiskUsage(m.diskPath); ok {
		sample.DiskTotalBytes = total
		sample.DiskUsedBytes = used
		sample.DiskPercent = pct
	}
	sample.FDLimit = sampleFDLimit()
	return sample
}

func (m *hostMetricsSampler) sampleLinuxCPU(waitForInitial bool) float64 {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	total, idle, ok := parseProcStat(string(raw))
	if !ok {
		return 0
	}

	m.mu.Lock()
	if !m.hasCPU {
		m.prevTotal = total
		m.prevIdle = idle
		m.hasCPU = true
		m.mu.Unlock()
		if !waitForInitial {
			return 0
		}
		time.Sleep(100 * time.Millisecond)
		raw2, err2 := os.ReadFile("/proc/stat")
		if err2 != nil {
			return 0
		}
		total2, idle2, ok2 := parseProcStat(string(raw2))
		if !ok2 {
			return 0
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		pct := computeCPUPercent(m.prevTotal, m.prevIdle, total2, idle2)
		m.prevTotal = total2
		m.prevIdle = idle2
		return pct
	}
	pct := computeCPUPercent(m.prevTotal, m.prevIdle, total, idle)
	m.prevTotal = total
	m.prevIdle = idle
	m.mu.Unlock()
	return pct
}

func computeCPUPercent(prevTotal, prevIdle, curTotal, curIdle uint64) float64 {
	if curTotal <= prevTotal {
		return 0
	}
	dt := curTotal - prevTotal
	var di uint64
	if curIdle >= prevIdle {
		di = curIdle - prevIdle
	}
	if di >= dt {
		return 0
	}
	return clampMetricPct(float64(dt-di) * 100 / float64(dt))
}

func parseProcStat(content string) (total uint64, idle uint64, ok bool) {
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, 0, false
		}
		var vals []uint64
		for _, f := range fields[1:] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			vals = append(vals, v)
			total += v
		}
		idle = vals[3]
		if len(vals) > 4 {
			idle += vals[4] // iowait
		}
		return total, idle, total > 0
	}
	return 0, 0, false
}

func parseProcLoadavg(content string) float64 {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return math.Round(v*100) / 100
}

func parseProcMeminfo(content string) (used int64, total int64, pct float64) {
	var memTotal, memAvail, memFree, buffers, cached int64
	var hasAvail bool
	for _, line := range strings.Split(content, "\n") {
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		valKB, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || valKB < 0 {
			continue
		}
		switch parts[0] {
		case "MemTotal:":
			memTotal = valKB * 1024
		case "MemAvailable:":
			memAvail = valKB * 1024
			hasAvail = true
		case "MemFree:":
			memFree = valKB * 1024
		case "Buffers:":
			buffers = valKB * 1024
		case "Cached:":
			cached = valKB * 1024
		}
	}
	if memTotal <= 0 {
		return 0, 0, 0
	}
	if !hasAvail {
		memAvail = memFree + buffers + cached
	}
	if memAvail > memTotal {
		memAvail = memTotal
	}
	if memAvail < 0 {
		memAvail = 0
	}
	used = memTotal - memAvail
	return used, memTotal, clampMetricPct(float64(used) * 100 / float64(memTotal))
}

func parseProcStatusRSS(content string) int64 {
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		valKB, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || valKB < 0 {
			return 0
		}
		return valKB * 1024
	}
	return 0
}

func parseProcUptime(content string) int64 {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return int64(v)
}

func sampleDiskUsage(path string) (total int64, used int64, pct float64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		if path != "/" {
			if err2 := syscall.Statfs("/", &st); err2 != nil {
				return 0, 0, 0, false
			}
		} else {
			return 0, 0, 0, false
		}
	}
	bsize := uint64(st.Bsize)
	if bsize == 0 || st.Blocks == 0 {
		return 0, 0, 0, false
	}
	totalU := st.Blocks * bsize
	var freeU uint64
	if st.Bfree <= st.Blocks {
		freeU = st.Bfree * bsize
	}
	usedU := totalU - freeU
	if totalU > math.MaxInt64 {
		totalU = math.MaxInt64
	}
	if usedU > math.MaxInt64 {
		usedU = math.MaxInt64
	}
	total = int64(totalU)
	used = int64(usedU)
	return total, used, clampMetricPct(float64(used) * 100 / float64(total)), true
}

func sampleFDLimit() int {
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err != nil {
		return 0
	}
	if rlim.Cur > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(rlim.Cur)
}
