package environment

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// GetMEMAmountInMBs reads meminfo file and returns MemTotal in megabytes
func GetMEMAmountInMBs() int {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer func() {
		_ = file.Close()
	}()
	scanner := bufio.NewScanner(file)

	var value int
	for scanner.Scan() {
		key, val, ok := strings.Cut(scanner.Text(), ":")
		if ok && strings.Contains(key, "MemTotal") {
			_, _ = fmt.Sscanf(val, "%d kB", &value)
			return value / 1024
		}
	}

	return 0
}
