package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Nirmitee-tech/fhirctl/internal/patch"
)

// cmdPatchCheck applies a FHIRPath Patch to a resource in memory and says
// which element paths it changes. With --allow it refuses a patch that changes
// any path not listed. It never writes to a server or to the resource file.
func cmdPatchCheck(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("patch-check", flag.ContinueOnError)
	res := fs.String("resource", "", "JSON file holding the current resource")
	pf := fs.String("patch", "", "JSON file holding the patch (a Parameters resource)")
	allow := fs.String("allow", "", "comma-separated element paths the patch may change, such as Patient.telecom")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *res == "" || *pf == "" || fs.NArg() != 0 {
		return errors.New("patch-check needs --resource FILE and --patch FILE, and takes no other arguments")
	}
	rb, err := os.ReadFile(*res)
	if err != nil {
		return err
	}
	pb, err := os.ReadFile(*pf)
	if err != nil {
		return err
	}
	p, err := patch.Parse(pb)
	if err != nil {
		return err
	}
	var r *patch.Result
	if *allow == "" {
		r, err = p.Effect(rb)
	} else {
		var list patch.PathList
		for _, a := range strings.Split(*allow, ",") {
			if a = strings.TrimSpace(a); a != "" {
				list = append(list, a)
			}
		}
		r, err = p.Check(rb, list)
	}
	if r != nil {
		fmt.Fprintf(out, "Changes %d element path(s):\n", len(r.Changed))
		for _, c := range r.Changed {
			fmt.Fprintln(out, "  "+c)
		}
	}
	if err != nil {
		return err
	}
	if *allow != "" {
		fmt.Fprintln(out, "Allowed: every changed path is listed.")
	}
	return nil
}
