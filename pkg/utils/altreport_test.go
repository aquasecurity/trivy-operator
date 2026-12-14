package utils

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAltReportFilePath(t *testing.T) {
	tests := []struct {
		name      string
		namespace string
		kind      string
		resource  string
		container string
		want      string
	}{
		{
			name:      "namespaced workload with container",
			namespace: "team-a",
			kind:      "CronJob",
			resource:  "backup",
			container: "backup",
			want:      filepath.Join("team-a", "CronJob-backup_backup.json"),
		},
		{
			name:      "same workload in another namespace",
			namespace: "team-b",
			kind:      "CronJob",
			resource:  "backup",
			container: "backup",
			want:      filepath.Join("team-b", "CronJob-backup_backup.json"),
		},
		{
			name:      "namespaced resource without container",
			namespace: "team-a",
			kind:      "Role",
			resource:  "reader",
			want:      filepath.Join("team-a", "Role-reader.json"),
		},
		{
			name:     "cluster-scoped resource has no namespace directory",
			kind:     "ClusterRole",
			resource: "admin",
			want:     "ClusterRole-admin.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			got, err := AltReportFilePath(dir, tt.namespace, tt.kind, tt.resource, tt.container)
			require.NoError(t, err)
			assert.Equal(t, filepath.Join(dir, tt.want), got)
			assert.DirExists(t, filepath.Dir(got))
		})
	}
}

func TestAltReportFileNameSeparatesNameAndContainer(t *testing.T) {
	// "app" with container "web-x" and "app-web" with container "x"
	assert.NotEqual(t,
		AltReportFileName("ReplicaSet", "app", "web-x"),
		AltReportFileName("ReplicaSet", "app-web", "x"))
}

func TestAltReportMeta(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
		return p
	}

	t.Run("report object", func(t *testing.T) {
		p := write("object.json", `{"apiVersion":"v1","kind":"VulnerabilityReport","metadata":{"name":"r","labels":{"a":"1"}},"report":{"x":[1,2,3]}}`)
		mtime := time.Now().Add(-time.Hour).Truncate(time.Second)
		require.NoError(t, os.Chtimes(p, mtime, mtime))
		labels, modTime, err := AltReportMeta(p)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"a": "1"}, labels)
		assert.True(t, modTime.Equal(mtime))
	})
	t.Run("list of report objects", func(t *testing.T) {
		p := write("list.json", `[{"metadata":{"labels":{"b":"2"}},"report":{}},{"metadata":{"labels":{"c":"3"}}}]`)
		labels, _, err := AltReportMeta(p)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"b": "2"}, labels)
	})
	t.Run("missing file", func(t *testing.T) {
		_, _, err := AltReportMeta(filepath.Join(dir, "missing.json"))
		require.Error(t, err)
		assert.True(t, AltReportMissing(err))
	})
	for name, content := range map[string]string{
		"empty":       "",
		"truncated":   `{"metadata":{"labels":{"a"`,
		"empty list":  `[]`,
		"no metadata": `{"checks":[]}`,
		"garbage":     `not json`,
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := AltReportMeta(write(name+".json", content))
			require.Error(t, err)
			assert.False(t, AltReportMissing(err))
		})
	}
}

func TestWriteAltReportFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	writeString := func(s string) func(io.Writer) error {
		return func(w io.Writer) error {
			_, err := io.WriteString(w, s)
			return err
		}
	}

	require.NoError(t, WriteAltReportFile(path, writeString(`{"v":1}`)))
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.JSONEq(t, `{"v":1}`, string(got))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// a failed write keeps the previous report and leaves no temporary file
	err = WriteAltReportFile(path, func(w io.Writer) error {
		_, _ = io.WriteString(w, `{"v":`)
		return errors.New("disk full")
	})
	require.Error(t, err)
	got, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.JSONEq(t, `{"v":1}`, string(got))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

func TestAltReportPathDoesNotCreateDirectories(t *testing.T) {
	dir := t.TempDir()
	p := AltReportPath(dir, "team-a", "CronJob", "backup", "backup")
	assert.Equal(t, filepath.Join(dir, "team-a", "CronJob-backup_backup.json"), p)
	assert.NoDirExists(t, filepath.Join(dir, "team-a"))
}
