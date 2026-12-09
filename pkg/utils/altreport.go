package utils

import (
	"fmt"
	"os"
	"path/filepath"
)

// AltReportFileName returns the file name of a report in alternate report
// storage: "<kind>-<name>-<container>.json", or "<kind>-<name>.json" when
// container is empty.
func AltReportFileName(kind, name, container string) string {
	if container == "" {
		return fmt.Sprintf("%s-%s.json", kind, name)
	}
	return fmt.Sprintf("%s-%s-%s.json", kind, name, container)
}

// AltReportFilePath returns the path of a report file in alternate report
// storage and creates its parent directory.
//
// Reports of namespaced resources are stored in a subdirectory named after the
// namespace, "<dir>/<namespace>/<kind>-<name>[-<container>].json", so that
// resources with the same kind and name in different namespaces get separate
// files. Reports of cluster-scoped resources (empty namespace) are stored
// directly in dir.
func AltReportFilePath(dir, namespace, kind, name, container string) (string, error) {
	if namespace != "" {
		dir = filepath.Join(dir, namespace)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("failed to make directory %s: %w", dir, err)
	}
	return filepath.Join(dir, AltReportFileName(kind, name, container)), nil
}
