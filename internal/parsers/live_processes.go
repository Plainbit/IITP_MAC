package parsers

import (
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

func parseLiveProcesses(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "running_processes")
	var arts []models.Artifact
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "PID") {
			continue
		}
		// ps -eo pid,ppid,user,pcpu,pmem,comm
		// columns: PID PPID USER %CPU %MEM COMM
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		comm := strings.Join(fields[5:], " ")
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "running_processes",
			ArtifactType: "running_process",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"pid":            fields[0],
				"ppid":           fields[1],
				"username":       fields[2],
				"cpu_percent":    fields[3],
				"memory_percent": fields[4],
				"name":           comm,
				"exe":            comm,
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}
