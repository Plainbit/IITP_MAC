package analysis

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

// NetworkAnomalyAnalyzer detects suspicious network connections
type NetworkAnomalyAnalyzer struct{}

func (a *NetworkAnomalyAnalyzer) Name() string { return "network_anomaly" }

var c2Ports = map[int]bool{
	4444: true, 5555: true, 1337: true, 31337: true,
	8443: true, 9999: true, 1234: true,
}

var ircPorts = map[int]bool{
	6667: true, 6668: true, 6669: true, 6697: true,
}

var torPorts = map[int]bool{
	9050: true, 9150: true,
}

func (a *NetworkAnomalyAnalyzer) Analyze(artifacts []models.Artifact) []models.Artifact {
	// Count connections per PID for high-count detection
	pidConnCount := make(map[string]int)
	for _, art := range artifacts {
		if art.ArtifactType == "network_connection" || art.ArtifactType == "open_network_file" {
			pid := getString(art.Data, "pid")
			if pid != "" {
				pidConnCount[pid]++
			}
		}
	}

	for i, art := range artifacts {
		if art.ArtifactType != "network_connection" && art.ArtifactType != "open_network_file" {
			continue
		}

		var tags []string

		remotePort := getPort(art.Data, "remote_port")

		// An unbound or listening socket has no peer: netstat writes "*" and
		// lsof writes "*" for the foreign address, so neither is a host that
		// this Mac actually talked to.
		remoteHost := getString(art.Data, "remote_host")
		isExternal := remoteHost != "" &&
			!strings.HasPrefix(remoteHost, "127.") &&
			!strings.HasPrefix(remoteHost, "::1") &&
			remoteHost != "0.0.0.0" &&
			remoteHost != "::" &&
			remoteHost != "*"

		// Common C2 ports
		if remotePort > 0 && c2Ports[remotePort] && isExternal {
			tags = append(tags, fmt.Sprintf("c2_port:%d", remotePort))
		}

		// IRC ports to external IPs
		if remotePort > 0 && ircPorts[remotePort] && isExternal {
			tags = append(tags, "irc_connection")
		}

		// Tor ports (check both remote and local — Tor listens locally on SOCKS port)
		localPort := getPort(art.Data, "local_port")
		if (remotePort > 0 && torPorts[remotePort]) || (localPort > 0 && torPorts[localPort]) {
			tags = append(tags, "tor_connection")
		}

		// High connection count from single PID
		pid := getString(art.Data, "pid")
		if pid != "" && pidConnCount[pid] > 50 {
			tags = append(tags, "high_conn_count")
		}

		if len(tags) > 0 {
			artifacts[i].Tags = appendUnique(artifacts[i].Tags, tags...)
		}
	}

	return artifacts
}

func getPort(d map[string]interface{}, key string) int {
	v := getString(d, key)
	if v == "" {
		return 0
	}
	p, _ := strconv.Atoi(v)
	return p
}
