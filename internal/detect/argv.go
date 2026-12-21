package detect

import (
	"strconv"
	"strings"
)

// DetectArgv scans a command line. The key for each argument is the flag it
// belongs to ("--token=x" or "--token x"), so keyed detection works on argv.
func (s Set) DetectArgv(args []string, fn func(location string, f Finding)) {
	for i, a := range args {
		key, val := "", a
		if strings.HasPrefix(a, "-") {
			if k, v, ok := strings.Cut(a, "="); ok {
				key, val = strings.TrimLeft(k, "-"), v
			} else {
				continue // bare flag: its value is the next arg
			}
		} else if i > 0 && strings.HasPrefix(args[i-1], "-") && !strings.Contains(args[i-1], "=") {
			key = strings.TrimLeft(args[i-1], "-")
		}
		for _, f := range s.Detect(key, val) {
			fn("arg["+strconv.Itoa(i)+"]", f)
		}
	}
}
