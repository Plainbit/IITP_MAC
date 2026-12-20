package models

import "time"

// Artifact represents a collected forensic artifact
type Artifact struct {
	Timestamp    time.Time              `json:"timestamp"`
	CollectorID  string                 `json:"collector_id"`
	ArtifactType string                 `json:"artifact_type"`
	Hostname     string                 `json:"hostname"`
	Data         map[string]interface{} `json:"data"`
	Metadata     ArtifactMetadata       `json:"metadata"`
	Tags         []string               `json:"tags,omitempty"`
	EventTime    *time.Time             `json:"event_time,omitempty"`
}

// ArtifactMetadata contains collection metadata
type ArtifactMetadata struct {
	Success      bool   `json:"success"`
	ErrorMessage string `json:"error_message,omitempty"`
	RequiresRoot bool   `json:"requires_root"`
	SourcePath   string `json:"source_path,omitempty"`
	FileHash     string `json:"file_hash,omitempty"`
	CollectedAt  string `json:"collected_at"`
}

// CollectionResult represents the result of a collector
type CollectionResult struct {
	CollectorID string
	Artifacts   []Artifact
	Error       error
	Duration    time.Duration
	StartedAt   time.Time
}
