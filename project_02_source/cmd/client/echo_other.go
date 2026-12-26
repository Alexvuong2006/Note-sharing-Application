//go:build !windows && !linux && !darwin

package main

import "os"

// disableEcho is not supported here, so the password stays visible while typing.
func disableEcho(*os.File) (restore func(), ok bool) { return func() {}, false }
