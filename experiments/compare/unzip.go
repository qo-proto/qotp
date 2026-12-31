package main

import (
	"archive/zip"
	"os"
)

func unzip(path, dir string) error {
	z, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer z.Close()
	return os.CopyFS(dir, z)
}
