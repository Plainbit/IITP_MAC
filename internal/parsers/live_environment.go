package parsers

import (
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

var suspiciousEnvKeys = map[string]string{
	"DYLD_INSERT_LIBRARIES": "라이브러리 인젝션",
	"DYLD_LIBRARY_PATH":     "라이브러리 경로 변조",
	"DYLD_FRAMEWORK_PATH":   "프레임워크 경로 변조",
	"LD_PRELOAD":            "라이브러리 프리로드",
	"BASH_ENV":              "Bash 환경 스크립트",
	"ENV":                   "쉘 환경 스크립트",
	"HTTP_PROXY":            "HTTP 프록시",
	"HTTPS_PROXY":           "HTTPS 프록시",
	"SOCKS_PROXY":           "SOCKS 프록시",
	"ALL_PROXY":             "전체 프록시",
}

func parseLiveEnvironment(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "environment")
	var arts []models.Artifact
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := parts[0]
		val := parts[1]

		reason, suspicious := suspiciousEnvKeys[key]
		if !suspicious && strings.HasPrefix(key, "DYLD_") {
			suspicious = true
			reason = "동적 링커 변수"
		}

		artifactType := "env_variable"
		if suspicious {
			artifactType = "env_variable_suspicious"
		}

		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "environment",
			ArtifactType: artifactType,
			Hostname:     hostname,
			Data: map[string]interface{}{
				"key":              key,
				"value":            val,
				"suspicious_reason": reason,
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}
