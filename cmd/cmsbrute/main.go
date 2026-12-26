package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) == 1 || (len(os.Args) > 1 && os.Args[1] == "--gui") {
		if runGUIMain() == 0 {
			return
		}
		if guiInitErr != nil {
			fmt.Fprintln(os.Stderr, "GUI gagal dibuat:", guiInitErr)
		}
		os.Exit(1)
	}
	os.Exit(runCLI(os.Args[1:]))
}
