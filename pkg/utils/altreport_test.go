package utils

import (
	"path/filepath"
	"testing"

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
			want:      filepath.Join("team-a", "CronJob-backup-backup.json"),
		},
		{
			name:      "same workload in another namespace",
			namespace: "team-b",
			kind:      "CronJob",
			resource:  "backup",
			container: "backup",
			want:      filepath.Join("team-b", "CronJob-backup-backup.json"),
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
