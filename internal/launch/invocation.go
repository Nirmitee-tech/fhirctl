package launch

import (
	"fmt"
	"strings"
)

// LauncherArgs is the fixed argument list the sudo launcher passes to the
// gateway (R-V3).
var LauncherArgs = []string{"gateway", "serve", "--stdio"}

// neverThroughLauncher are arguments refused by name with their own message.
var neverThroughLauncher = map[string]string{
	"--dev":     "--dev is never accepted through the launcher",
	"--config":  "--config is never accepted through the launcher; the config path is fixed at install",
	"--patient": "patients come only from a signed binding",
	"--binding": "bindings come only from the binding inbox",
	"--agent":   "the agent comes only from the caller's OS identity",
}

// CheckInvocation applies R-V3 to a gateway started through the launcher:
// args must equal fixed exactly, and no FHIRCTL_* variable outside allowedEnv
// may be set. environ is in os.Environ form. The error names the argument or
// the variable, never its value.
func CheckInvocation(args, fixed, environ, allowedEnv []string) error {
	for _, a := range args {
		name, _, _ := strings.Cut(a, "=")
		if msg, ok := neverThroughLauncher[name]; ok {
			return fmt.Errorf("launcher refused: %s", msg)
		}
	}
	if len(args) != len(fixed) {
		return fmt.Errorf("launcher refused: expected exactly the arguments %q, got %d arguments", fixed, len(args))
	}
	for i := range args {
		if args[i] != fixed[i] {
			return fmt.Errorf("launcher refused: argument %d is not in the fixed list %q", i+1, fixed)
		}
	}
	allowed := make(map[string]bool, len(allowedEnv))
	for _, n := range allowedEnv {
		allowed[n] = true
	}
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(strings.ToUpper(name), "FHIRCTL_") && !allowed[name] {
			return fmt.Errorf("launcher refused: %s is set; no FHIRCTL_ variable is accepted through the launcher", name)
		}
	}
	return nil
}

// Prepare is done by the launcher before it execs the gateway (R-V3): change
// to / and set the core file size limit to 0. Other resource limits and the
// signal settings belong to the gateway's start-up code.
func Prepare(v OS) error {
	if err := v.Chdir("/"); err != nil {
		return fmt.Errorf("launcher could not change to /: %v", err)
	}
	if err := v.NoCoreDumps(); err != nil {
		return fmt.Errorf("launcher could not turn off core files: %v", err)
	}
	return nil
}
