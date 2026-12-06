package trivy

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

// Configure the plugin-owned volumes before the scan job builder adds custom volumes.
func (c Config) configureScratchVolumes(spec *corev1.PodSpec) error {
	for i := range spec.Volumes {
		volume := &spec.Volumes[i]
		var key string
		switch volume.Name {
		case tmpVolumeName:
			key = "trivy.scanJobTmpEmptyDir"
		case scanResultVolumeName:
			key = "trivy.scanJobResultEmptyDir"
		default:
			continue
		}
		raw, configured := c.Data[key]
		if !configured {
			continue
		}
		source := &corev1.EmptyDirVolumeSource{}
		err := yaml.UnmarshalStrict([]byte(raw), source)
		if err != nil {
			err = fmt.Errorf("decoding %s: %w", key, err)
			return err
		}
		volume.EmptyDir = source
	}
	return nil
}
