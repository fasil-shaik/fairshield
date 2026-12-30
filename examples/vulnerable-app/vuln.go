// DO NOT DEPLOY — Intentionally vulnerable Go test fixture
package main

import (
	"crypto/md5"
	"fmt"
	"os/exec"
	"unsafe"
)

func run(cmd string, name string, x int) {
	exec.Command("sh", "-c", cmd)
	_ = unsafe.Pointer(&x)
	_ = fmt.Sprintf("SELECT * FROM users WHERE name = %s", name)
	_ = md5.New()
}
