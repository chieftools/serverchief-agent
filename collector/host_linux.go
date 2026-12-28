//go:build linux

package collector

import "syscall"

func systemUname() (Uname, error) {
	var name syscall.Utsname
	if err := syscall.Uname(&name); err != nil {
		return Uname{}, err
	}
	return Uname{
		Sysname: utsString(name.Sysname[:]),
		Release: utsString(name.Release[:]),
		Version: utsString(name.Version[:]),
		Machine: utsString(name.Machine[:]),
	}, nil
}

// utsString converts a NUL-terminated utsname field. The element type is
// int8 or uint8 depending on the architecture.
func utsString[T int8 | uint8](field []T) string {
	buffer := make([]byte, 0, len(field))
	for _, character := range field {
		if character == 0 {
			break
		}
		buffer = append(buffer, byte(character))
	}
	return string(buffer)
}

// systemThreads is the kernel's thread count. sysinfo(2) reports it in 16
// bits, so it wraps on a host with more than 65535 threads.
func systemThreads() (uint64, error) {
	var info syscall.Sysinfo_t
	if err := syscall.Sysinfo(&info); err != nil {
		return 0, err
	}
	return uint64(info.Procs), nil
}

func systemStatfs(path string) (FSStats, error) {
	var stats syscall.Statfs_t
	if err := syscall.Statfs(path, &stats); err != nil {
		return FSStats{}, err
	}
	return FSStats{
		SizeBytes:      uint64(stats.Blocks) * uint64(stats.Bsize),
		FreeBytes:      uint64(stats.Bfree) * uint64(stats.Bsize),
		AvailableBytes: uint64(stats.Bavail) * uint64(stats.Bsize),
		Files:          stats.Files,
		FilesFree:      stats.Ffree,
	}, nil
}
