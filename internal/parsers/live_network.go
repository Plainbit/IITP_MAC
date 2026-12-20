package parsers

import (
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

func parseLiveNetwork(liveDir, hostname string) []models.Artifact {
	var all []models.Artifact
	all = append(all, parseNetworkConnections(liveDir, hostname)...)
	all = append(all, parseNetworkInterfaces(liveDir, hostname)...)
	all = append(all, parseRoutingTable(liveDir, hostname)...)
	all = append(all, parseDNSConfig(liveDir, hostname)...)
	all = append(all, parseARPCache(liveDir, hostname)...)
	all = append(all, parseOpenNetworkFiles(liveDir, hostname)...)
	return all
}

// tcpStates are the connection states netstat prints. The state column is
// empty for UDP and raw sockets, which shifts every column behind it one
// place left, so a state is recognised by name rather than by position --
// otherwise a UDP row stores the buffer size that landed there as its state.
var tcpStates = map[string]bool{
	"CLOSED": true, "LISTEN": true, "SYN_SENT": true, "SYN_RCVD": true,
	"ESTABLISHED": true, "CLOSE_WAIT": true, "FIN_WAIT_1": true,
	"CLOSING": true, "LAST_ACK": true, "FIN_WAIT_2": true, "TIME_WAIT": true,
}

// splitAddrPort separates the port from an endpoint as netstat and lsof write
// them: netstat puts it after a dot ("142.251.8.188.5228", "*.5353",
// "fe80::1%lo0.49152"), lsof after a colon ("10.0.0.1:49877", "[::1]:631").
// The address is returned whole when it carries no port, so a wildcard "*.*"
// never turns into a host named "*.*".
func splitAddrPort(addr, sep string) (host, port string) {
	i := strings.LastIndex(addr, sep)
	if i < 0 {
		return addr, ""
	}
	host, port = addr[:i], addr[i+1:]
	if port == "*" {
		return host, ""
	}
	if port == "" || strings.Trim(port, "0123456789") != "" {
		return addr, ""
	}
	return host, port
}

func parseNetworkConnections(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "network_connections")
	var arts []models.Artifact
	// netstat -anv prints several sections and each has its own columns:
	// Internet connections first, then UNIX domain sockets, registered kernel
	// control modules, kernel event sockets and kernel control sockets. Only
	// the first holds network connections -- read at these column positions,
	// the rest turn section titles, header rows and kernel module
	// registrations into connections that never existed.
	internet := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Active Internet connections") {
			internet = true
			continue
		}
		if strings.HasPrefix(line, "Active ") || strings.HasPrefix(line, "Registered ") ||
			strings.HasPrefix(line, "Current listen queue") {
			internet = false
			continue
		}
		if !internet || strings.HasPrefix(line, "Proto") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		state := ""
		if len(fields) > 5 && tcpStates[fields[5]] {
			state = fields[5]
		}
		localHost, localPort := splitAddrPort(fields[3], ".")
		remoteHost, remotePort := splitAddrPort(fields[4], ".")
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "network_connections",
			ArtifactType: "network_connection",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"protocol":    fields[0],
				"local_addr":  fields[3],
				"local_host":  localHost,
				"local_port":  localPort,
				"remote_addr": fields[4],
				"remote_host": remoteHost,
				"remote_port": remotePort,
				"status":      state,
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}

func parseNetworkInterfaces(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "network_interfaces")
	var arts []models.Artifact
	var current map[string]interface{}

	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, " ") {
			if current != nil {
				arts = append(arts, models.Artifact{
					Timestamp:    time.Now(),
					CollectorID:  "network_interfaces",
					ArtifactType: "network_interface",
					Hostname:     hostname,
					Data:         current,
					Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
				})
			}
			// New interface: "en0: flags=..."
			parts := strings.SplitN(line, ":", 2)
			current = map[string]interface{}{"name": strings.TrimSpace(parts[0])}
		} else if current != nil {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "ether ") {
				current["mac"] = strings.TrimPrefix(line, "ether ")
			} else if strings.HasPrefix(line, "inet ") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					current["ipv4"] = fields[1]
				}
			} else if strings.HasPrefix(line, "inet6 ") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					current["ipv6"] = fields[1]
				}
			}
		}
	}
	if current != nil {
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "network_interfaces",
			ArtifactType: "network_interface",
			Hostname:     hostname,
			Data:         current,
			Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}

func parseRoutingTable(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "routing_table")
	var arts []models.Artifact
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Routing") || strings.HasPrefix(line, "Destination") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "network_interfaces",
			ArtifactType: "routing_table_entry",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"destination": fields[0],
				"gateway":     fields[1],
				"flags":       fields[2],
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}

func parseDNSConfig(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "dns_config")
	if out == "" {
		return nil
	}
	return []models.Artifact{{
		Timestamp:    time.Now(),
		CollectorID:  "network_interfaces",
		ArtifactType: "dns_config_scutil",
		Hostname:     hostname,
		Data:         map[string]interface{}{"raw": out},
		Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
	}}
}

func parseARPCache(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "arp_cache")
	var arts []models.Artifact
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Format: hostname (ip) at mac [ether] on iface
		// or: ? (ip) at mac [ether] on iface
		data := map[string]interface{}{"raw": line}
		if idx := strings.Index(line, "("); idx >= 0 {
			data["hostname"] = strings.TrimSpace(line[:idx])
			end := strings.Index(line[idx:], ")")
			if end >= 0 {
				data["ip"] = line[idx+1 : idx+end]
			}
		}
		if idx := strings.Index(line, " at "); idx >= 0 {
			rest := line[idx+4:]
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				data["mac"] = fields[0]
			}
		}
		if idx := strings.Index(line, " on "); idx >= 0 {
			data["interface"] = strings.TrimSpace(line[idx+4:])
		}
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "arp_cache",
			ArtifactType: "arp_entry",
			Hostname:     hostname,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}

func parseOpenNetworkFiles(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "open_network_files")
	var arts []models.Artifact
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "COMMAND") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		// lsof puts both endpoints in NAME: "*:138", "[::1]:631",
		// "10.0.0.1:49877->1.2.3.4:443 (ESTABLISHED)".
		name := strings.Join(fields[8:], " ")
		endpoints, state := name, ""
		if i := strings.LastIndex(endpoints, " ("); i >= 0 && strings.HasSuffix(endpoints, ")") {
			state = endpoints[i+2 : len(endpoints)-1]
			endpoints = endpoints[:i]
		}
		local, remote := endpoints, ""
		if i := strings.Index(endpoints, "->"); i >= 0 {
			local, remote = endpoints[:i], endpoints[i+2:]
		}
		localHost, localPort := splitAddrPort(local, ":")
		remoteHost, remotePort := splitAddrPort(remote, ":")
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "open_files",
			ArtifactType: "open_network_file",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"command":     fields[0],
				"pid":         fields[1],
				"user":        fields[2],
				"fd":          fields[3],
				"type":        fields[4],
				"name":        name,
				"local_host":  localHost,
				"local_port":  localPort,
				"remote_host": remoteHost,
				"remote_port": remotePort,
				"status":      state,
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}
