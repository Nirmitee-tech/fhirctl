package gwrun

import "errors"

// FreeSpace is not read on Windows, where the gateway does not run.
func FreeSpace(string) (uint64, error) { return 0, errors.New("not supported on Windows") }
