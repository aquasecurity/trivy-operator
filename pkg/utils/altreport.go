package utils

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// AltReportFileName returns the file name of a report in alternate report
// storage: "<kind>-<name>_<container>.json", or "<kind>-<name>.json" when
// container is empty.
//
// Kinds contain no "-", and "_" is not valid in workload or container names, so
// the name and the container cannot be confused: "app" with container "web-x"
// and "app-web" with container "x" get different files. (Resources without a
// container, such as RBAC objects, are matched by their exact path.)
func AltReportFileName(kind, name, container string) string {
	if container == "" {
		return fmt.Sprintf("%s-%s.json", kind, name)
	}
	return fmt.Sprintf("%s-%s_%s.json", kind, name, container)
}

// AltReportPath returns the path of a report file in alternate report storage.
//
// Reports of namespaced resources are stored in a subdirectory named after the
// namespace, "<dir>/<namespace>/<file name>", so that resources with the same
// kind and name in different namespaces get separate files. Reports of
// cluster-scoped resources (empty namespace) are stored directly in dir.
func AltReportPath(dir, namespace, kind, name, container string) string {
	if namespace != "" {
		dir = filepath.Join(dir, namespace)
	}
	return filepath.Join(dir, AltReportFileName(kind, name, container))
}

// AltReportFilePath returns AltReportPath and creates its parent directory.
func AltReportFilePath(dir, namespace, kind, name, container string) (string, error) {
	path := AltReportPath(dir, namespace, kind, name, container)
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return "", fmt.Errorf("failed to make directory %s: %w", parent, err)
	}
	return path, nil
}

// WriteAltReportFile writes a report file atomically: the content is written to
// a temporary file ".<name>.tmp-*" (mode 0600) in the same directory, which then
// replaces path. Readers never see a partly written report, also when the
// write fails midway. Readers ignore the temporary files; one can be left
// behind only if the process is killed during the write.
func WriteAltReportFile(path string, write func(w io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("failed to create file for %s: %w", path, err)
	}
	tmpName := tmp.Name()
	if err := write(tmp); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("failed to write %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("failed to write %s: %w", path, err)
	}
	return nil
}

// AltReportMeta returns metadata.labels and the modification time of a report
// file written to alternate report storage. The file holds either a report
// object or a list of report objects, in which case the labels of the first one
// are returned. Only the beginning of the file is read: decoding stops at
// "metadata".
func AltReportMeta(path string) (map[string]string, time.Time, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}

	dec := json.NewDecoder(f)
	tok, err := dec.Token()
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("reading %s: %w", path, err)
	}
	if tok == json.Delim('[') {
		if tok, err = dec.Token(); err != nil {
			return nil, time.Time{}, fmt.Errorf("reading %s: %w", path, err)
		}
	}
	if tok != json.Delim('{') {
		return nil, time.Time{}, fmt.Errorf("reading %s: not a report object", path)
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("reading %s: %w", path, err)
		}
		if key, _ := keyTok.(string); key == "metadata" {
			var meta struct {
				Labels map[string]string `json:"labels"`
			}
			if err := dec.Decode(&meta); err != nil {
				return nil, time.Time{}, fmt.Errorf("reading %s: %w", path, err)
			}
			return meta.Labels, info.ModTime(), nil
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, time.Time{}, fmt.Errorf("reading %s: %w", path, err)
		}
	}
	return nil, time.Time{}, fmt.Errorf("reading %s: no metadata", path)
}

// AltReportMissing reports whether err from AltReportMeta means that the report
// file does not exist.
func AltReportMissing(err error) bool {
	return errors.Is(err, os.ErrNotExist)
}
