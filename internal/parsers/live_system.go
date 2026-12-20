package parsers

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// bootSecRE pulls the boot epoch out of kern.boottime's "{ sec = N, usec = N }".
var bootSecRE = regexp.MustCompile(`sec\s*=\s*(\d+)`)

func parseLiveSystem(liveDir, hostname string) []models.Artifact {
	var all []models.Artifact
	all = append(all, parseSystemInfo(liveDir, hostname)...)
	all = append(all, parseGatekeeper(liveDir, hostname)...)
	all = append(all, parseSIP(liveDir, hostname)...)
	all = append(all, parseXProtect(liveDir, hostname)...)
	all = append(all, parseFirewall(liveDir, hostname)...)
	all = append(all, parseFirewallApps(liveDir, hostname)...)
	all = append(all, parseFileVault(liveDir, hostname)...)
	all = append(all, parseDiskutilAPFS(liveDir, hostname)...)
	all = append(all, parseSystemExtensions(liveDir, hostname)...)
	all = append(all, parseKernelExtensions(liveDir, hostname)...)
	all = append(all, parseSystemTimezone(liveDir, hostname)...)
	all = append(all, parseSpotlightIndexStatus(liveDir, hostname)...)
	return all
}

// parseSpotlightIndexStatus reads `mdutil -s -a`, which prints a volume path
// line followed by an indented status line:
//
//	/System/Volumes/Data:
//		Indexing enabled.
//
// The Spotlight index holds metadata for files that no longer exist, so
// switching indexing off (mdutil -i off) or erasing the store (mdutil -E)
// removes evidence of deleted files. Which volumes are indexed is therefore
// worth recording in its own right, and it also says how much the rest of
// the Spotlight evidence on this Mac can be relied on.
//
// The verdict is set only when a status line says one thing and not the
// other. "No index.", an error, or a wording this was not written against
// keeps the raw line with no verdict -- reporting indexing as switched off
// when the line never said so is a fabricated finding, the same trap
// securityPostureArtifact exists to avoid.
func parseSpotlightIndexStatus(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "spotlight_index_status")
	if out == "" {
		return nil
	}
	var arts []models.Artifact
	volume := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "/") && strings.HasSuffix(line, ":") {
			volume = strings.TrimSuffix(line, ":")
			continue
		}
		if volume == "" {
			continue
		}
		low := strings.ToLower(line)
		on, off := strings.Contains(low, "enabled"), strings.Contains(low, "disabled")
		data := map[string]interface{}{
			"volume":     volume,
			"raw":        line,
			"determined": on != off,
		}
		if on != off {
			data["enabled"] = on
		}
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "spotlight",
			ArtifactType: "spotlight_index_status",
			Hostname:     hostname,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, RequiresRoot: true, CollectedAt: nowStr()},
		})
		volume = ""
	}
	return arts
}

func readLive(liveDir, id string) string {
	data, _ := os.ReadFile(filepath.Join(liveDir, id+".txt"))
	return strings.TrimSpace(string(data))
}

// CollectedHostname is the examined Mac's own name as the collector
// recorded it -- the output of `hostname`, run on that Mac -- or "" when
// the collection holds no such record.
//
// It is what every row's hostname column must carry. os.Hostname() was used
// instead, which is the machine running the analyzer: harmless while the
// analyzer only ran on the Mac it collected from, wrong as soon as it did
// not. The 2026-11-18 collection, analyzed on a Windows PC, came out with
// 8,785,533 rows naming that PC and 51 naming the Mac.
//
// Empty rather than a guess when the record is missing. The collection
// directory's name carries the hostname too, but a directory can be
// renamed and a file the collector wrote cannot; and an empty field reads
// as unknown, where a wrong one reads as fact.
func CollectedHostname(collectionDir string) string {
	return readLive(filepath.Join(collectionDir, "files", "live"), "hostname")
}

// securityState reads a security-posture command's output and reports
// whether any verdict can be drawn from it. Every command behind the
// parsers below (csrutil/spctl/fdesetup/socketfilterfw/diskutil) prints a
// status line whenever it actually runs, so empty output means it did not
// run -- a missing file, a non-zero exit, or a cancelled context. The
// failure itself is recorded on the live_command artifact by
// command_collector.go; this is the read side of the same problem.
func securityState(liveDir, id string) (string, bool) {
	out := readLive(liveDir, id)
	return out, out != ""
}

// securityPostureArtifact builds one security-control artifact. When
// determined is false the verdict key is omitted entirely rather than
// stored as false, so nothing downstream can mistake "could not be read"
// for "found switched off" -- report.buildPCStatus renders it as 확인 불가,
// and antiforensic_analyzer's `art.Data["enabled"].(bool)` check simply
// doesn't match, instead of scoring a SIP-disabled finding that no evidence
// supports. Asserting a security control is off when the command that
// reports it never ran is a fabricated forensic finding, which is worse
// than a missing one.
func securityPostureArtifact(collectorID, artifactType, hostname, raw string, determined bool, key string, value bool) models.Artifact {
	data := map[string]interface{}{"determined": determined, "raw": raw}
	errMsg := ""
	if determined {
		data[key] = value
	} else {
		errMsg = "라이브 명령 출력이 없어 상태를 판정할 수 없음 (live_command 아티팩트의 error_message 참조)"
	}
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  collectorID,
		ArtifactType: artifactType,
		Hostname:     hostname,
		Data:         data,
		Metadata:     models.ArtifactMetadata{Success: determined, ErrorMessage: errMsg, CollectedAt: nowStr()},
	}
}

func parseSystemInfo(liveDir, hostname string) []models.Artifact {
	swVers := readLive(liveDir, "sw_vers")
	hwInfo := readLive(liveDir, "system_profiler_hw")
	unameOut := readLive(liveDir, "uname")
	hostnameOut := strings.TrimSpace(readLive(liveDir, "hostname"))

	if hostnameOut == "" {
		hostnameOut = hostname
	}

	data := map[string]interface{}{
		"hostname":       hostnameOut,
		"platform":       "darwin",
		"kernel_version": unameOut,
	}

	// sysctl -n kern.boottime prints the epoch and the Mac's own rendering of
	// it: "{ sec = 1757050000, usec = 0 } Sun Sep  5 10:26:40 2025". Both are
	// kept. The report is built later -- report_cmd.go re-parses the
	// collection, often on another machine in another timezone -- so a local
	// time worked out at that point would be the examiner's, not this Mac's,
	// and an elapsed uptime would count from the wrong end.
	if bootOut := readLive(liveDir, "boot_time"); bootOut != "" {
		if m := bootSecRE.FindStringSubmatch(bootOut); m != nil {
			data["boot_time_unix"] = m[1]
		}
		if i := strings.Index(bootOut, "}"); i >= 0 {
			data["boot_time"] = strings.TrimSpace(bootOut[i+1:])
		}
	}

	// Parse sw_vers: key: value lines
	for _, line := range strings.Split(swVers, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		switch key {
		case "ProductVersion":
			data["platform_version"] = val
		case "BuildVersion":
			data["build_version"] = val
		case "ProductName":
			data["product_name"] = val
		}
	}

	// Parse system_profiler for serial number and CPU info
	for _, line := range strings.Split(hwInfo, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		switch key {
		case "Serial Number (system)":
			data["serial_number"] = val
		case "Total Number of Cores":
			data["num_cpus"] = val
		case "Chip", "Processor Name":
			data["architecture"] = val
		}
	}

	return []models.Artifact{{
		Timestamp:    time.Now(),
		CollectorID:  "system_info",
		ArtifactType: "system_info",
		Hostname:     hostnameOut,
		Data:         data,
		Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
	}}
}

func parseGatekeeper(liveDir, hostname string) []models.Artifact {
	out, ok := securityState(liveDir, "gatekeeper_status")
	return []models.Artifact{securityPostureArtifact(
		"gatekeeper", "gatekeeper_status", hostname, out, ok,
		"enabled", strings.Contains(out, "assessments enabled"))}
}

func parseSIP(liveDir, hostname string) []models.Artifact {
	out, ok := securityState(liveDir, "sip_status")
	return []models.Artifact{securityPostureArtifact(
		"gatekeeper", "sip_status", hostname, out, ok,
		"enabled", strings.Contains(strings.ToLower(out), "enabled"))}
}

func parseXProtect(liveDir, hostname string) []models.Artifact {
	version := readLive(liveDir, "xprotect_version")
	if version == "" {
		return nil
	}
	return []models.Artifact{{
		Timestamp:    time.Now(),
		CollectorID:  "gatekeeper",
		ArtifactType: "xprotect_version",
		Hostname:     hostname,
		Data:         map[string]interface{}{"version": version},
		Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
	}}
}

func parseFirewall(liveDir, hostname string) []models.Artifact {
	globalState, ok := securityState(liveDir, "firewall_status")
	art := securityPostureArtifact(
		"firewall", "firewall_status", hostname, globalState, ok,
		"enabled", strings.Contains(strings.ToLower(globalState), "enabled"))
	art.Data["global_state"] = globalState

	// stealth/block-all come from their own separate commands, so each is
	// gated on its own output rather than on the global state's.
	if stealth, ok := securityState(liveDir, "firewall_stealth"); ok {
		art.Data["stealth_mode"] = strings.Contains(strings.ToLower(stealth), "enabled")
	}
	if blockAll, ok := securityState(liveDir, "firewall_blockall"); ok {
		art.Data["block_all"] = strings.Contains(strings.ToLower(blockAll), "enabled")
	}
	return []models.Artifact{art}
}

// firewallAppLineRe matches the "N : /path/to/App.app" line `socketfilterfw
// --listapps` prints for each app it has a firewall rule for; the
// allow/block verdict is a separate line right after it. A line that
// doesn't match keeps only its path with no permission field, rather than
// guessing allow/block from a line that isn't in the expected shape.
var firewallAppLineRe = regexp.MustCompile(`^\d+\s*:\s*(.+)$`)

// parseFirewallApps reads `socketfilterfw --listapps` output: one artifact
// per app the Application Firewall has a rule for, plus the allow/block
// verdict from the line immediately after when it's recognizable.
func parseFirewallApps(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "firewall_apps")
	lines := strings.Split(out, "\n")

	var artifacts []models.Artifact
	for i, line := range lines {
		m := firewallAppLineRe.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		data := map[string]interface{}{"path": strings.TrimSpace(m[1])}
		if i+1 < len(lines) {
			next := strings.ToLower(lines[i+1])
			switch {
			case strings.Contains(next, "allow incoming connections"):
				data["permission"] = "allow"
			case strings.Contains(next, "block incoming connections"):
				data["permission"] = "block"
			}
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "firewall",
			ArtifactType: "firewall_app",
			Hostname:     hostname,
			Data:         data,
			Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return artifacts
}

func parseFileVault(liveDir, hostname string) []models.Artifact {
	out, ok := securityState(liveDir, "filevault_status")
	return []models.Artifact{securityPostureArtifact(
		"filevault", "filevault_status", hostname, out, ok,
		"enabled", strings.Contains(out, "FileVault is On"))}
}

func parseDiskutilAPFS(liveDir, hostname string) []models.Artifact {
	out, ok := securityState(liveDir, "diskutil_apfs")
	return []models.Artifact{securityPostureArtifact(
		"filevault", "apfs_encryption", hostname, out, ok,
		"encrypted", strings.Contains(out, "FileVault:") && strings.Contains(out, "Yes"))}
}

func parseSystemExtensions(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "system_extensions")
	var arts []models.Artifact
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "---") || strings.HasPrefix(line, "enabled") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "extensions",
			ArtifactType: "system_extension",
			Hostname:     hostname,
			Data:         map[string]interface{}{"raw": line, "identifier": fields[len(fields)-1]},
			Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}

// parseSystemTimezone reads `readlink /etc/localtime`. /etc/localtime is a
// symlink to the configured zoneinfo file; the collector's generic file copy
// follows symlinks and stores the resolved tzdata bytes (still collected
// separately as raw evidence), so recovering the human-readable zone name
// needs the link target captured live, at collection time.
func parseSystemTimezone(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "localtime_link")
	if out == "" {
		return nil
	}
	tz := out
	if idx := strings.Index(out, "zoneinfo/"); idx >= 0 {
		tz = out[idx+len("zoneinfo/"):]
	}
	return []models.Artifact{{
		Timestamp:    time.Now(),
		CollectorID:  "system_config",
		ArtifactType: "system_timezone",
		Hostname:     hostname,
		Data:         map[string]interface{}{"timezone": tz, "link_target": out},
		Metadata:     models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
	}}
}

func parseKernelExtensions(liveDir, hostname string) []models.Artifact {
	out := readLive(liveDir, "kernel_extensions")
	var arts []models.Artifact
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Index") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		arts = append(arts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "extensions",
			ArtifactType: "kernel_extension",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"index": fields[0],
				"name":  fields[5],
			},
			Metadata: models.ArtifactMetadata{Success: true, CollectedAt: nowStr()},
		})
	}
	return arts
}
