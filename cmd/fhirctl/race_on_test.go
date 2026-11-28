//go:build race

package main

// raceBuild is true when the tests run with -race; the gatewayfake binary is
// then built with -race too, so the processes it runs are checked as well.
const raceBuild = true
